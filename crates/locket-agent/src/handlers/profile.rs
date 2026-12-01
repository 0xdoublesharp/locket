//! Agent RPC for switching the active project profile.

use std::io;
use std::path::{Path, PathBuf};

use locket_core::{PROJECT_CONFIG_SCHEMA_VERSION, ProfileName, ProjectConfig, privacy_alias};
use locket_platform::PolicyFileDocument;
use locket_store::{AuditWrite, ProfileRecord, Store};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::envelope::{ErrorEnvelope, RequestEnvelope, ResponseEnvelope, SuccessEnvelope};
use crate::keys::{KeyError, StoreFileIdentity, master_key_array, unwrap_audit_key_with_master};
use crate::server::{AgentSocketState, UserVerificationAudit, current_unix_nanos};
use crate::{GrantBinding, PeerIdentity};

const SWITCH_VERIFICATION: &str = "dangerous_profile_switch";

/// Request payload for `SetActiveProfile`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SetActiveProfileRequest {
    /// Project `locket.toml` path to update.
    pub config_path: PathBuf,
    /// Store path used to validate profiles and write audit metadata.
    pub store_path: PathBuf,
    /// Project id whose active profile is changing.
    pub project_id: String,
    /// Requested profile name.
    pub profile_name: String,
    /// Typed confirmation for dangerous-profile switches.
    #[serde(default)]
    pub confirmation: Option<String>,
    /// Privacy mode for response labels.
    #[serde(default)]
    pub privacy_redact_names: bool,
    /// Optional assertion of the trusted-root hash calculated by the agent.
    #[serde(default)]
    pub root_hash: Option<String>,
}

/// Response payload for `SetActiveProfile`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct SetActiveProfileResponse {
    /// Whether `locket.toml` changed.
    pub changed: bool,
    /// Newly active profile id.
    pub profile_id: String,
    /// Newly active profile name.
    pub profile_name: String,
    /// Privacy-aware label for the newly active profile.
    pub profile_label: String,
    /// Whether the newly active profile is marked dangerous.
    pub dangerous: bool,
    /// Prior active profile id.
    pub prior_profile_id: String,
    /// Prior active profile name.
    pub prior_profile_name: String,
    /// Privacy-aware label for the prior active profile.
    pub prior_profile_label: String,
    /// Number of live project grants revoked after a successful switch.
    pub live_grants_revoked: u32,
}

#[derive(Debug, thiserror::Error)]
enum SetActiveProfileError {
    #[error("invalid profile name")]
    InvalidProfileName,
    #[error("profile not found")]
    ProfileNotFound,
    #[error("confirmation did not match")]
    ConfirmationFailed,
    #[error("unlock required")]
    UnlockRequired,
    #[error("profile switch requires the original live local process")]
    PeerUnavailable,
    #[error("selected project folder is not trusted")]
    ProjectNotTrusted,
    #[error("could not read profile switch verification policy")]
    VerificationPolicy,
    #[error("local user verification failed")]
    UserVerification(Box<ResponseEnvelope>),
    #[error("{0}")]
    MetadataInvalid(String),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Store(#[from] locket_store::StoreError),
    #[error(transparent)]
    StoreIdentity(#[from] crate::keys::StoreIdentityError),
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error(transparent)]
    PolicyFile(#[from] locket_platform::PolicyFileError),
}

impl SetActiveProfileError {
    fn error_name(&self) -> &'static str {
        match self {
            Self::InvalidProfileName => "InvalidProfileName",
            Self::ProfileNotFound => "ProfileNotFound",
            Self::ConfirmationFailed => "ConfirmationFailed",
            Self::UnlockRequired => "UnlockRequired",
            Self::ProjectNotTrusted => "ProjectNotTrusted",
            Self::UserVerification(_) => "UserVerificationFailed",
            Self::MetadataInvalid(_) | Self::Io(_) | Self::PolicyFile(_) => "MetadataInvalid",
            Self::Key(_) => "AuditIntegrityFailed",
            Self::PeerUnavailable | Self::VerificationPolicy | Self::StoreIdentity(_) => {
                "AccessDenied"
            }
            Self::Store(error) => match error.locket_error() {
                locket_core::LocketError::StorageBusy => "StorageBusy",
                locket_core::LocketError::SchemaNewerThanBinary => "SchemaNewerThanBinary",
                locket_core::LocketError::AuditIntegrityFailed => "AuditIntegrityFailed",
                locket_core::LocketError::MetadataInvalid => "MetadataInvalid",
                _ => "CorruptDb",
            },
        }
    }
}

/// Handles a `SetActiveProfile` request.
pub async fn handle_set_active_profile(
    request: &RequestEnvelope,
    state: &AgentSocketState,
    now_unix_nanos: i128,
    peer: Option<PeerIdentity>,
) -> ResponseEnvelope {
    let payload: SetActiveProfileRequest = match serde_json::from_value(request.payload.clone()) {
        Ok(payload) => payload,
        Err(_) => {
            return error_response(request, "ProtocolError", "invalid SetActiveProfile payload");
        }
    };
    match set_active_profile(request, &payload, state, now_unix_nanos, peer).await {
        Ok(response) => success_response(request, response),
        Err(SetActiveProfileError::UserVerification(response)) => *response,
        Err(error) => error_response(request, error.error_name(), error.to_string()),
    }
}

async fn set_active_profile(
    envelope: &RequestEnvelope,
    request: &SetActiveProfileRequest,
    state: &AgentSocketState,
    now_unix_nanos: i128,
    peer: Option<PeerIdentity>,
) -> Result<SetActiveProfileResponse, SetActiveProfileError> {
    let binding =
        peer.and_then(PeerIdentity::live_binding).ok_or(SetActiveProfileError::PeerUnavailable)?;
    let session = state.session_gate.lock().await;
    if !session.is_empty() {
        return Err(SetActiveProfileError::UnlockRequired);
    }
    if super::mutations::is_shared_project_id(&request.project_id) {
        return Err(SetActiveProfileError::MetadataInvalid(
            "switching environments requires a project folder with locket.toml".into(),
        ));
    }
    let profile_name = ProfileName::new(request.profile_name.clone())
        .map_err(|_| SetActiveProfileError::InvalidProfileName)?;
    let (store, store_identity, generation) = {
        let cache = state.unlock_cache.lock().await;
        let entry =
            cache.lookup(&request.project_id).ok_or(SetActiveProfileError::UnlockRequired)?;
        let (store, identity) =
            state.open_store(&request.store_path, entry.store_identity.as_ref(), false)?;
        let generation = entry.unlock_generation();
        drop(cache);
        (store, identity, generation)
    };
    let change = ProfileSwitch::prepare(&store, request, &profile_name)?;
    if change.prior.id == change.target.id {
        return Ok(response_payload(
            false,
            &change.prior,
            &change.target,
            request.privacy_redact_names,
            0,
        ));
    }

    if change.target.dangerous
        && request.confirmation.as_deref() != Some(change.target.name.as_str())
    {
        return Err(SetActiveProfileError::ConfirmationFailed);
    }
    let (session, verification) = if change.requires_verification(state, &store)? {
        let project = store
            .get_project(&request.project_id)?
            .map_or_else(|| request.project_id.clone(), |project| project.name);
        // A native lock must be able to evict the vault during the OS prompt.
        drop(session);
        let audit = state
            .verify_local_user(
                envelope,
                SWITCH_VERIFICATION,
                format!(
                    "switch Locket project {project} to dangerous profile {}",
                    change.target.name
                ),
            )
            .await
            .map_err(|response| SetActiveProfileError::UserVerification(Box::new(response)))?;
        (state.session_gate.lock().await, Some(audit))
    } else {
        (session, None)
    };
    if !session.is_empty() {
        return Err(SetActiveProfileError::UnlockRequired);
    }
    let now_unix_nanos = if verification.is_some() { current_unix_nanos() } else { now_unix_nanos };
    let authorization = SwitchAuthorization { binding, store_identity, generation, verification };
    let revoked =
        change.commit(store, state, &request.store_path, authorization, now_unix_nanos).await?;
    state.publish_status_snapshot(now_unix_nanos).await;
    drop(session);
    Ok(response_payload(true, &change.prior, &change.target, request.privacy_redact_names, revoked))
}

struct SwitchAuthorization {
    binding: GrantBinding,
    store_identity: StoreFileIdentity,
    generation: u64,
    verification: Option<UserVerificationAudit>,
}

struct ProfileSwitch {
    path: PathBuf,
    root_hash: [u8; 32],
    document: PolicyFileDocument,
    prior: ProfileRecord,
    target: ProfileRecord,
}

impl ProfileSwitch {
    async fn commit(
        &self,
        mut store: Store,
        state: &AgentSocketState,
        store_path: &Path,
        authorization: SwitchAuthorization,
        now_unix_nanos: i128,
    ) -> Result<u32, SetActiveProfileError> {
        let SwitchAuthorization { binding, store_identity, generation, verification } =
            authorization;
        let project_id = &self.target.project_id;
        let cache = state.unlock_cache.lock().await;
        let live_unlock = || {
            cache
                .lookup(project_id)
                .filter(|entry| entry.unlock_generation() == generation)
                .ok_or(SetActiveProfileError::UnlockRequired)
        };
        let master_key = master_key_array(live_unlock()?.key_bytes())?;
        let audit_key = unwrap_audit_key_with_master(&store, project_id, &master_key)?;
        drop(master_key);
        let mut grants = state.grants.lock().await;
        let live_grants_to_revoke = grants.count_for_project(project_id);
        let candidate = self.document.rendered_source()?;
        // Write the audit first and compensate for a saved file if the database commit fails.
        let mut file_saved = false;
        let committed = store.with_atomic_write(|store| {
            self.require_current(store, state, verification.is_some())?;
            live_unlock()?;
            if !binding.matches_live_process() {
                return Err(SetActiveProfileError::PeerUnavailable);
            }
            if !store_identity.matches(store_path) {
                return Err(crate::keys::StoreIdentityError::Mismatch.into());
            }
            self.append_audit(
                store,
                u32::try_from(live_grants_to_revoke).unwrap_or(u32::MAX),
                audit_key.as_ref(),
                i64::try_from(now_unix_nanos).unwrap_or(i64::MAX),
                &verification.unwrap_or_else(UserVerificationAudit::not_required),
            )?;
            if let Err(error) = self.document.save() {
                file_saved = locket_platform::open_regular_file(&self.path)
                    .and_then(io::read_to_string)
                    .is_ok_and(|text| text == candidate);
                return Err(SetActiveProfileError::from(error));
            }
            file_saved = true;
            live_unlock()?;
            if !binding.matches_live_process() {
                return Err(SetActiveProfileError::PeerUnavailable);
            }
            Ok(())
        });
        if let Err(error) = committed {
            if file_saved && self.document.restore_if_current(&candidate).is_err() {
                grants.revoke_for_project(project_id);
                return Err(SetActiveProfileError::MetadataInvalid(
                    "profile switch has a partial outcome; reload the project before retrying"
                        .into(),
                ));
            }
            return Err(error);
        }
        Ok(u32::try_from(grants.revoke_for_project(project_id)).unwrap_or(u32::MAX))
    }

    fn prepare(
        store: &Store,
        request: &SetActiveProfileRequest,
        profile_name: &ProfileName,
    ) -> Result<Self, SetActiveProfileError> {
        let (root, root_hash) = canonical_project_root(&request.config_path)?;
        if !store.project_root_is_trusted(&request.project_id, &root_hash)? {
            return Err(SetActiveProfileError::ProjectNotTrusted);
        }
        if let Some(asserted) = &request.root_hash
            && !asserted.eq_ignore_ascii_case(&root_hash_hex(&root_hash))
        {
            return Err(SetActiveProfileError::MetadataInvalid(
                "root hash does not match the selected project folder".to_owned(),
            ));
        }
        let path = root.join("locket.toml");
        let mut document = PolicyFileDocument::read(&path)?;
        document.require_current_source()?;
        let config: ProjectConfig = (*document).clone().try_into().map_err(|_| {
            SetActiveProfileError::MetadataInvalid("invalid project configuration".to_owned())
        })?;
        if config.schema_version != PROJECT_CONFIG_SCHEMA_VERSION {
            return Err(SetActiveProfileError::MetadataInvalid(format!(
                "unsupported locket.toml schema_version {}; supported {}",
                config.schema_version, PROJECT_CONFIG_SCHEMA_VERSION
            )));
        }
        if config.project_id.as_str() != request.project_id {
            return Err(SetActiveProfileError::MetadataInvalid(
                "project_id does not match locket.toml".to_owned(),
            ));
        }
        let prior = store
            .get_profile_by_name(&request.project_id, config.default_profile.as_str())?
            .ok_or(SetActiveProfileError::ProfileNotFound)?;
        let target = store
            .get_profile_by_name(&request.project_id, profile_name.as_str())?
            .ok_or(SetActiveProfileError::ProfileNotFound)?;
        document
            .as_table_mut()
            .ok_or_else(|| {
                SetActiveProfileError::MetadataInvalid("invalid project configuration".into())
            })?
            .insert("default_profile".to_owned(), toml::Value::String(target.name.clone()));
        Ok(Self { path, root_hash, document, prior, target })
    }

    fn requires_verification(
        &self,
        state: &AgentSocketState,
        store: &Store,
    ) -> Result<bool, SetActiveProfileError> {
        if !self.target.dangerous {
            return Ok(false);
        }
        state
            .verification_required(Some(store), &self.target.project_id, &[SWITCH_VERIFICATION])
            .map_err(|()| SetActiveProfileError::VerificationPolicy)
    }

    fn require_current(
        &self,
        store: &Store,
        state: &AgentSocketState,
        verified: bool,
    ) -> Result<(), SetActiveProfileError> {
        let project_id = &self.target.project_id;
        let (_, hash) = canonical_project_root(&self.path)?;
        if hash != self.root_hash || !store.project_root_is_trusted(project_id, &hash)? {
            return Err(SetActiveProfileError::ProjectNotTrusted);
        }
        self.document.require_current_source()?;
        for profile in [&self.prior, &self.target] {
            if store.get_profile_by_name(project_id, &profile.name)?.as_ref() != Some(profile) {
                return Err(SetActiveProfileError::MetadataInvalid(
                    "profile changed; review it before retrying".to_owned(),
                ));
            }
        }
        if !verified && self.requires_verification(state, store)? {
            return Err(SetActiveProfileError::VerificationPolicy);
        }
        Ok(())
    }

    fn append_audit(
        &self,
        store: &mut Store,
        live_grants_revoked: u32,
        audit_key: &[u8],
        timestamp: i64,
        verification: &UserVerificationAudit,
    ) -> Result<(), SetActiveProfileError> {
        let mut metadata = json!({
            "schema_version": 1,
            "action": "PROFILE_CHANGE",
            "status": "SUCCESS",
            "operation": "use",
            "command": "agent set-active-profile",
            "project_id": self.target.project_id,
            "prior_profile_id": self.prior.id,
            "prior_profile_name": self.prior.name,
            "new_profile_id": self.target.id,
            "new_profile_name": self.target.name,
            "new_profile_dangerous": self.target.dangerous,
            "live_grants_revoked": live_grants_revoked,
            "root_hash": root_hash_hex(&self.root_hash),
            "user_verification": verification,
        });
        if self.target.dangerous {
            metadata["confirmation_source"] = json!("typed");
        }
        store.append_audit(
            audit_key,
            &AuditWrite {
                project_id: &self.target.project_id,
                profile_id: Some(self.target.id.as_str()),
                action: "PROFILE_CHANGE",
                status: "SUCCESS",
                secret_name: None,
                command: Some("agent set-active-profile"),
                metadata_json: &metadata,
                timestamp,
            },
        )?;
        Ok(())
    }
}

fn canonical_project_root(path: &Path) -> Result<(PathBuf, [u8; 32]), SetActiveProfileError> {
    if path.file_name() != Some(std::ffi::OsStr::new("locket.toml")) {
        return Err(SetActiveProfileError::MetadataInvalid(
            "profile switch requires a project locket.toml".to_owned(),
        ));
    }
    let root = path.parent().ok_or(SetActiveProfileError::ProjectNotTrusted)?.canonicalize()?;
    let root_hash = Sha256::digest(root.to_string_lossy().as_bytes()).into();
    Ok((root, root_hash))
}

fn root_hash_hex(bytes: &[u8; 32]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(64);
    for &byte in bytes {
        encoded.push(char::from(HEX[usize::from(byte >> 4)]));
        encoded.push(char::from(HEX[usize::from(byte & 15)]));
    }
    encoded
}

fn response_payload(
    changed: bool,
    prior_profile: &ProfileRecord,
    new_profile: &ProfileRecord,
    redact_names: bool,
    live_grants_revoked: u32,
) -> SetActiveProfileResponse {
    SetActiveProfileResponse {
        changed,
        profile_id: new_profile.id.clone(),
        profile_name: new_profile.name.clone(),
        profile_label: profile_label(new_profile, redact_names),
        dangerous: new_profile.dangerous,
        prior_profile_id: prior_profile.id.clone(),
        prior_profile_name: prior_profile.name.clone(),
        prior_profile_label: profile_label(prior_profile, redact_names),
        live_grants_revoked,
    }
}

fn profile_label(profile: &ProfileRecord, redact_names: bool) -> String {
    if redact_names { privacy_alias("profile", &profile.id) } else { profile.name.clone() }
}

fn success_response<T: Serialize>(request: &RequestEnvelope, payload: T) -> ResponseEnvelope {
    let payload = serde_json::to_value(payload).unwrap_or(serde_json::Value::Null);
    ResponseEnvelope::Success(SuccessEnvelope::new(request.id.clone(), payload))
}

fn error_response(
    request: &RequestEnvelope,
    error: &str,
    message: impl Into<String>,
) -> ResponseEnvelope {
    ResponseEnvelope::Error(ErrorEnvelope::new(request.id.clone(), error, message, false))
}
