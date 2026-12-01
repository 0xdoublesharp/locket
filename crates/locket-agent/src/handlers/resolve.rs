//! Typed payloads for the `ResolveReference` agent RPC.
//!
//! `ResolveReference` resolves an authorized `lk://` reference into a
//! plaintext value plus metadata. The reference resolver enforces the
//! deprecated-version grace contract, so pinned `lk://...@vN` URIs may
//! return graced versions while unpinned references must not. See
//! `docs/specs/agent.md` and `docs/specs/runtime.md`.
//!
//! The handler requires a live grant and a live unlock-cache entry
//! before it touches the store. It returns only typed envelopes and
//! never includes secret values in error metadata.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use locket_core::{LkReferenceUri, LocketError, SecretVersion};
use locket_crypto::{
    EncryptedSecretValue, KeyPurpose, KeyWrapAad, KeyWrapPurpose, decrypt_secret_value_v1,
    key_wrap_aad_v1, secret_blob_aad_v1,
};
use locket_store::{
    AuditWrite, CommandPolicyIndexRecord, SecretRecord, SecretVersionRecord, Store,
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use zeroize::Zeroizing;

use crate::envelope::{ErrorEnvelope, RequestEnvelope, ResponseEnvelope};
use crate::grant::{ExecutionScope, GrantAction, GrantBinding, GrantValidation, PolicyRevision};
use crate::keys::{master_key_array, unwrap_audit_key_with_master, unwrap_profile_key_with_master};

/// Wire `error` value used when the caller lacks a grant.
const ERROR_GRANT_REQUIRED: &str = "GrantRequired";
const ERROR_UNLOCK_REQUIRED: &str = "UnlockRequired";
const ERROR_INVALID_REFERENCE: &str = "InvalidReference";
const ERROR_PROFILE_NOT_FOUND: &str = "ProfileNotFound";
const ERROR_SECRET_NOT_FOUND: &str = "SecretNotFound";
const ERROR_SECRET_DELETED: &str = "SecretDeleted";
const ERROR_SECRET_VERSION_EXPIRED: &str = "SecretVersionExpired";
const ERROR_POLICY_NOT_FOUND: &str = "PolicyNotFound";
const ERROR_ACCESS_DENIED: &str = "AccessDenied";
const ERROR_CORRUPT_DB: &str = "CorruptDb";

/// Redacted denial message returned to clients.
const GRANT_REQUIRED_MESSAGE: &str =
    "live grant required to resolve lk:// references; request a grant before retrying";
const UNLOCK_REQUIRED_MESSAGE: &str =
    "unlock required to resolve lk:// references; unlock the project before retrying";

/// Request payload for `ResolveReference`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResolveRequest {
    /// `lk://` reference to resolve. The agent re-parses this string;
    /// no client-side parsing is trusted.
    pub reference: String,
    /// Project id whose unlock-cache entry and store rows are used.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<String>,
    /// Profile id authorized by the live grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub profile_id: Option<String>,
    /// Command policy whose allow-list authorizes this reference.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_name: Option<String>,
    /// Path to the user-scoped `store.db`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub store_path: Option<String>,
    /// Live grant id authorizing reference resolution.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub grant_id: Option<String>,
    /// Current process binding for the grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<GrantBinding>,
}

/// Response payload for `ResolveReference` once the grant table is
/// wired.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ResolveResponse {
    /// Plaintext value for the resolved reference.
    pub value: String,
    /// Version selected by the resolver. Stable for the duration of
    /// the caller's grant.
    pub version: u32,
    /// Profile id whose value was selected.
    pub profile_id: String,
}

struct ReferenceGrant {
    revision: PolicyRevision,
    confirm_dangerous: bool,
}

/// Handler for `ResolveReference`.
#[cfg(test)]
pub async fn handle_resolve(
    request: &RequestEnvelope,
    state: &crate::server::AgentSocketState,
    now_unix_nanos: i128,
) -> ResponseEnvelope {
    prepare_resolve(request, state, now_unix_nanos, &mut None).await
}

/// Prepares a value response and the authorization used for its delivery.
#[allow(clippy::too_many_lines)]
pub async fn prepare_resolve(
    request: &RequestEnvelope,
    state: &crate::server::AgentSocketState,
    now_unix_nanos: i128,
    delivery: &mut Option<crate::server::SecretDelivery>,
) -> ResponseEnvelope {
    let Ok(typed) = serde_json::from_value::<ResolveRequest>(request.payload.clone()) else {
        return protocol_error(request, "invalid ResolveReference payload");
    };
    let Ok(parsed) = LkReferenceUri::parse(&typed.reference) else {
        return typed_error(
            request,
            ERROR_INVALID_REFERENCE,
            "invalid lk:// reference",
            LocketError::InvalidReference,
        );
    };
    let Some(project_id) = typed.project_id.as_deref() else {
        return protocol_error(request, "ResolveReference requires project_id");
    };
    let Some(profile_id) = typed.profile_id.as_deref() else {
        return protocol_error(request, "ResolveReference requires profile_id");
    };
    let Some(policy_name) = typed.policy_name.as_deref() else {
        return protocol_error(request, "ResolveReference requires policy_name");
    };
    let Some(store_path) = typed.store_path.as_deref() else {
        return protocol_error(request, "ResolveReference requires store_path");
    };

    let cache = state.unlock_cache.lock().await;
    let entry = cache.lookup(project_id);
    let grant = if let Some(grant_id) = typed.grant_id.as_deref() {
        let grants = state.grants.lock().await;
        // Accept a live `PrepareExec` grant in addition to the narrower
        // `ResolveReference` grant: `PrepareExec` is the umbrella the
        // trusted CLI execution path acquires up front, and reissuing a
        // narrower grant for each `lk://` resolution is redundant.
        let validation = grants.validate_any_for_policy(
            grant_id,
            project_id,
            profile_id,
            &[GrantAction::ResolveReference, GrantAction::PrepareExec],
            policy_name,
            now_unix_nanos,
            typed.binding.as_ref(),
        );
        if validation == GrantValidation::Valid {
            grants.policy_revision(grant_id).zip(grants.get(grant_id)).map(|(revision, record)| {
                ReferenceGrant {
                    revision: revision.clone(),
                    confirm_dangerous: record.confirm_dangerous,
                }
            })
        } else {
            None
        }
    } else {
        None
    };
    let Some(grant) = grant else {
        let key = entry.map(|entry| Zeroizing::new(entry.key_bytes().to_vec()));
        drop(cache);
        crate::audit_deny::try_append_grant_denial(
            state,
            project_id,
            profile_id,
            Some(Path::new(store_path)),
            key.as_ref().map(|key| key.as_slice()),
            GrantAction::ResolveReference,
            0,
            now_unix_nanos,
            "agent",
        )
        .await;
        return grant_required(request);
    };

    let Some(entry) = entry else {
        drop(cache);
        crate::degraded_audit::record_locked_refusal(
            "RESOLVE_REFERENCE",
            Some(project_id),
            "agent.ResolveReference",
            Some(Path::new(store_path)),
            now_unix_nanos,
        );
        return typed_error(
            request,
            ERROR_UNLOCK_REQUIRED,
            UNLOCK_REQUIRED_MESSAGE,
            LocketError::UnlockRequired,
        );
    };

    let (store, store_identity) =
        match state.open_store(Path::new(store_path), entry.store_identity.as_ref(), false) {
            Ok(opened) => opened,
            Err(error) => return crate::server::store_open_error(request, &error),
        };
    let Some(delivery_store_path) = store.connection().path().map(PathBuf::from) else {
        return corrupt_db().into_response(request);
    };

    // An unqualified reference may decrypt from the Global Vault: through a
    // project link, or as one of the policy's `shared_secrets`. Only the
    // vault the selected secret lives in is used, and only while unlocked.
    let shared_candidates = if parsed.source().is_none() {
        let linked = store
            .resolve_active_secret_link(project_id, profile_id, parsed.key().as_str())
            .ok()
            .flatten()
            .map(|resolved| resolved.target_secret.project_id);
        let global = global_vault(&store).ok().flatten().map(|(project, _)| project);
        linked.into_iter().chain(global).collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let shared_unlocks = shared_candidates
        .iter()
        .filter_map(|shared_id| {
            let entry = cache.lookup(shared_id)?;
            if entry.store_identity.as_ref().is_some_and(|pin| pin != &store_identity) {
                return None;
            }
            Some((shared_id.as_str(), entry.key_bytes()))
        })
        .collect::<Vec<_>>();

    let result = resolve_reference(
        &parsed,
        project_id,
        profile_id,
        policy_name,
        store,
        entry.key_bytes(),
        &shared_unlocks,
        now_unix_nanos,
        typed.binding.as_ref(),
        &grant,
    );
    match result {
        Ok(resolved) => {
            let Ok(payload) = serde_json::to_value(resolved.response) else {
                return protocol_error(request, "failed to serialize ResolveReference response");
            };
            *delivery = crate::server::SecretDelivery::authorize_reference(
                &cache,
                resolved.shared_project_id.as_deref(),
                crate::server::ReferenceDeliveryAuthorization {
                    project_id: project_id.to_owned(),
                    revision: grant.revision,
                    store_path: delivery_store_path,
                    store_identity,
                },
            );
            if delivery.is_none() {
                return typed_error(
                    request,
                    ERROR_UNLOCK_REQUIRED,
                    UNLOCK_REQUIRED_MESSAGE,
                    LocketError::UnlockRequired,
                );
            }
            drop(cache);
            ResponseEnvelope::Success(crate::envelope::SuccessEnvelope::new(
                request.id.clone(),
                payload,
            ))
        }
        Err(error) => typed_error(request, error.error, error.message, error.kind),
    }
}

fn protocol_error(request: &RequestEnvelope, message: &str) -> ResponseEnvelope {
    ResponseEnvelope::Error(ErrorEnvelope::new(request.id.clone(), "ProtocolError", message, false))
}

fn grant_required(request: &RequestEnvelope) -> ResponseEnvelope {
    typed_error(request, ERROR_GRANT_REQUIRED, GRANT_REQUIRED_MESSAGE, LocketError::GrantRequired)
}

fn typed_error(
    request: &RequestEnvelope,
    error: &'static str,
    message: impl Into<String>,
    _kind: LocketError,
) -> ResponseEnvelope {
    ResponseEnvelope::Error(ErrorEnvelope::new(request.id.clone(), error, message, false))
}

#[derive(Debug)]
pub struct ResolveFailure {
    error: &'static str,
    message: &'static str,
    kind: LocketError,
}

impl ResolveFailure {
    const fn new(error: &'static str, message: &'static str, kind: LocketError) -> Self {
        Self { error, message, kind }
    }

    pub fn into_response(self, request: &RequestEnvelope) -> ResponseEnvelope {
        typed_error(request, self.error, self.message, self.kind)
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_reference(
    parsed: &LkReferenceUri,
    project_id: &str,
    authorized_profile_id: &str,
    policy_name: &str,
    mut store: Store,
    master_key: &[u8],
    shared_unlocks: &[(&str, &[u8])],
    now_unix_nanos: i128,
    binding: Option<&GrantBinding>,
    grant: &ReferenceGrant,
) -> Result<ResolvedReference, ResolveFailure> {
    let master_key = master_key_array(master_key).map_err(|_| corrupt_db())?;
    match resolve_reference_inner(
        &store,
        project_id,
        authorized_profile_id,
        policy_name,
        parsed,
        &master_key,
        shared_unlocks,
        now_unix_nanos,
        binding,
        grant,
    ) {
        Ok(resolved) => {
            append_resolve_reference_audit(
                &mut store,
                project_id,
                authorized_profile_id,
                policy_name,
                parsed,
                &master_key,
                now_unix_nanos,
                ResolveAuditOutcome::Success(&resolved.audit),
            )?;
            Ok(resolved)
        }
        Err(error) => {
            append_resolve_reference_audit(
                &mut store,
                project_id,
                authorized_profile_id,
                policy_name,
                parsed,
                &master_key,
                now_unix_nanos,
                ResolveAuditOutcome::Failure(&error),
            )?;
            Err(error)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_reference_inner(
    store: &Store,
    project_id: &str,
    authorized_profile_id: &str,
    policy_name: &str,
    parsed: &LkReferenceUri,
    master_key: &locket_crypto::KeyBytes,
    shared_unlocks: &[(&str, &[u8])],
    now_unix_nanos: i128,
    binding: Option<&GrantBinding>,
    grant: &ReferenceGrant,
) -> Result<ResolvedReference, ResolveFailure> {
    let policy_shared = authorize_reference_revision(
        store,
        project_id,
        policy_name,
        parsed,
        binding,
        &grant.revision,
    )?;
    // The URI now names the policy's effective profile. The grant must
    // authorize that same stored profile before a secret is selected.
    let profile = authorized_reference_profile(
        store,
        project_id,
        parsed.profile().as_str(),
        authorized_profile_id,
        grant.confirm_dangerous,
    )?;
    let (secret, linked_target) = if policy_shared {
        (select_policy_shared_secret(store, parsed)?, true)
    } else {
        select_secret(store, project_id, &profile.id, parsed)?
    };
    if super::secrets::secret_has_expired(store, &secret.id, now_unix_nanos)
        .map_err(|_| corrupt_db())?
    {
        return Err(ResolveFailure::new(
            "MetadataInvalid",
            super::secrets::SECRET_EXPIRED_MESSAGE,
            LocketError::MetadataInvalid,
        ));
    }
    let version_number = parsed.version().map_or(secret.current_version, SecretVersion::get);
    let version = store
        .get_secret_version(&secret.id, version_number)
        .map_err(|_| corrupt_db())?
        .ok_or_else(|| {
        ResolveFailure::new(
            ERROR_SECRET_NOT_FOUND,
            "secret version not found",
            LocketError::SecretNotFound,
        )
    })?;
    validate_version(&secret, &version, parsed.version().is_some(), now_unix_nanos)?;
    let (decrypt_project, decrypt_profile, decrypt_master, source_label) = if linked_target {
        let Some((_, shared_key)) =
            shared_unlocks.iter().find(|(shared_id, _)| *shared_id == secret.project_id)
        else {
            return Err(ResolveFailure::new(
                ERROR_UNLOCK_REQUIRED,
                "unlock the Global Vault before resolving a linked secret",
                LocketError::UnlockRequired,
            ));
        };
        let target_master = master_key_array(shared_key).map_err(|_| corrupt_db())?;
        (
            secret.project_id.as_str(),
            secret.profile_id.as_str(),
            target_master,
            if policy_shared { GLOBAL_VAULT_SOURCE } else { "shared-link" }.to_owned(),
        )
    } else {
        (project_id, profile.id.as_str(), Zeroizing::new(*master_key), secret.source.clone())
    };
    let value = decrypt_secret(
        store,
        decrypt_project,
        decrypt_profile,
        &secret,
        version.version,
        &decrypt_master,
    )
    .map_err(|_| corrupt_db())?;
    let audit = ResolveAuditDetails {
        profile_id: profile.id.clone(),
        source: source_label,
        version: version.version,
        grace_until: version.grace_until,
    };
    Ok(ResolvedReference {
        response: ResolveResponse {
            value: value.to_string(),
            version: version.version,
            profile_id: profile.id,
        },
        audit,
        shared_project_id: linked_target.then_some(secret.project_id),
    })
}

struct ResolvedReference {
    response: ResolveResponse,
    audit: ResolveAuditDetails,
    shared_project_id: Option<String>,
}

struct ResolveAuditDetails {
    profile_id: String,
    source: String,
    version: u32,
    grace_until: Option<i64>,
}

#[derive(Clone, Copy)]
enum ResolveAuditOutcome<'a> {
    Success(&'a ResolveAuditDetails),
    Failure(&'a ResolveFailure),
}

#[allow(clippy::too_many_arguments)]
fn append_resolve_reference_audit(
    store: &mut Store,
    project_id: &str,
    authorized_profile_id: &str,
    policy_name: &str,
    parsed: &LkReferenceUri,
    master_key: &locket_crypto::KeyBytes,
    timestamp: i128,
    outcome: ResolveAuditOutcome<'_>,
) -> Result<(), ResolveFailure> {
    let audit_key =
        unwrap_audit_key_with_master(store, project_id, master_key).map_err(|_| corrupt_db())?;
    let timestamp = i64::try_from(timestamp).map_err(|_| corrupt_db())?;
    // Pre-seed `profile_id` and `source` so the audit-store
    // `RESOLVE_REFERENCE` required-fields validator (audit.rs) accepts
    // both SUCCESS and FAILURE rows. SUCCESS overwrites with the resolved
    // profile/source; FAILURE keeps the caller's authorized profile and
    // either the explicit URI source or an empty string when the URI did
    // not pin one.
    let initial_source =
        parsed.source().map(|source| source.as_str().to_owned()).unwrap_or_default();
    let mut metadata = Map::from_iter([
        ("schema_version".to_owned(), json!(1)),
        ("action".to_owned(), json!("RESOLVE_REFERENCE")),
        ("project_id".to_owned(), json!(project_id)),
        ("policy".to_owned(), json!(policy_name)),
        ("profile_name".to_owned(), json!(parsed.profile().as_str())),
        ("secret_name".to_owned(), json!(parsed.key().as_str())),
        ("profile_id".to_owned(), json!(authorized_profile_id)),
        ("source".to_owned(), json!(initial_source)),
    ]);
    if let Some(version) = parsed.version() {
        metadata.insert("selected_version".to_owned(), json!(version.get()));
    }
    let (status, profile_id) = match outcome {
        ResolveAuditOutcome::Success(details) => {
            metadata.insert("status".to_owned(), json!("SUCCESS"));
            metadata.insert("profile_id".to_owned(), json!(details.profile_id));
            metadata.insert("source".to_owned(), json!(details.source));
            metadata.insert("selected_version".to_owned(), json!(details.version));
            if let Some(grace_until) = details.grace_until {
                metadata.insert("grace_until".to_owned(), json!(grace_until));
            }
            ("SUCCESS", Some(details.profile_id.as_str()))
        }
        ResolveAuditOutcome::Failure(error) => {
            metadata.insert("status".to_owned(), json!("FAILURE"));
            metadata.insert("failure_reason".to_owned(), json!(error.error));
            metadata.insert("exit_code".to_owned(), json!(error.kind.exit_code()));
            ("FAILURE", None)
        }
    };
    let metadata = Value::Object(metadata);
    let audit = AuditWrite {
        project_id,
        profile_id,
        action: "RESOLVE_REFERENCE",
        status,
        secret_name: Some(parsed.key().as_str()),
        command: None,
        metadata_json: &metadata,
        timestamp,
    };
    store.append_audit(audit_key.as_ref(), &audit).map_err(|_| corrupt_db())?;
    Ok(())
}

fn authorized_reference_profile(
    store: &Store,
    project_id: &str,
    profile_name: &str,
    authorized_profile_id: &str,
    confirm_dangerous: bool,
) -> Result<locket_store::ProfileRecord, ResolveFailure> {
    let profile = store
        .get_profile_by_name(project_id, profile_name)
        .map_err(|_| corrupt_db())?
        .ok_or_else(|| {
            ResolveFailure::new(
                ERROR_PROFILE_NOT_FOUND,
                "profile not found",
                LocketError::ProfileNotFound,
            )
        })?;
    if profile.id != authorized_profile_id {
        return Err(ResolveFailure::new(
            ERROR_ACCESS_DENIED,
            "live grant does not authorize the referenced profile",
            LocketError::AccessDenied,
        ));
    }
    if profile.dangerous && !confirm_dangerous {
        return Err(ResolveFailure::new(
            "ConfirmationFailed",
            "dangerous profile requires explicit confirmation; request a new grant",
            LocketError::ConfirmationFailed,
        ));
    }
    Ok(profile)
}

fn authorize_reference_revision(
    store: &Store,
    project_id: &str,
    policy_name: &str,
    reference: &LkReferenceUri,
    binding: Option<&GrantBinding>,
    revision: &PolicyRevision,
) -> Result<bool, ResolveFailure> {
    let approved = approved_policy_document(store, project_id, policy_name)?;
    if &approved.revision != revision {
        return Err(ResolveFailure::new(
            ERROR_GRANT_REQUIRED,
            "policy approval changed; request a new grant",
            LocketError::GrantRequired,
        ));
    }
    authorize_policy_reference_context(
        &approved,
        reference.key().as_str(),
        binding,
        reference.profile().as_str(),
    )
}

fn authorize_policy_reference_context(
    approved: &ApprovedPolicyDocument,
    secret_name: &str,
    binding: Option<&GrantBinding>,
    profile_name: &str,
) -> Result<bool, ResolveFailure> {
    let policy_name = approved.revision.name.as_str();
    let root = &approved.revision.root;
    let parsed = &approved.document;
    let cwd = approved
        .execution_directory(binding.and_then(|binding| binding.execution.as_ref()))
        .ok_or_else(reference_access_denied)?;
    let relative = cwd.strip_prefix(root).map_err(|_| reference_access_denied())?;
    let relative = if relative.as_os_str().is_empty() { Path::new(".") } else { relative };
    if effective_policy_profile_name(parsed, root, cwd, approved.default_profile.as_deref())
        != Some(profile_name)
    {
        return Err(reference_access_denied());
    }
    let effective =
        parsed.effective_command(policy_name, root, cwd).ok_or_else(reference_access_denied)?;
    let argv = match &effective.command {
        locket_core::CommandSpec::Argv(argv) => Some(argv.as_slice()),
        locket_core::CommandSpec::Shell(_) => None,
    };
    // As in `locket run`, a denied name in either list refuses every reference.
    let denied = |names| !parsed.denied_secrets(policy_name, argv, relative, names).is_empty();
    if denied(&effective.allowed_secrets) || denied(&effective.shared_secrets) {
        return Err(reference_access_denied());
    }
    if effective.allowed_secrets.iter().any(|name| name.as_str() == secret_name) {
        return Ok(false);
    }
    if effective.shared_secrets.iter().any(|name| name.as_str() == secret_name) {
        return Ok(true);
    }
    Err(reference_access_denied())
}

pub struct ApprovedPolicyDocument {
    pub document: locket_core::PolicyDocument,
    pub revision: PolicyRevision,
    pub default_profile: Option<String>,
}

impl ApprovedPolicyDocument {
    pub fn execution_directory<'a>(
        &'a self,
        scope: Option<&'a ExecutionScope>,
    ) -> Option<&'a Path> {
        let Some(scope) = scope else { return Some(&self.revision.root) };
        (scope.policy_name == self.revision.name
            && scope.cwd.starts_with(&self.revision.root)
            && scope.cwd.canonicalize().ok().as_ref() == Some(&scope.cwd)
            && scope.cwd.is_dir())
        .then_some(scope.cwd.as_path())
    }
}

pub fn approved_policy_document(
    store: &Store,
    project_id: &str,
    policy_name: &str,
) -> Result<ApprovedPolicyDocument, ResolveFailure> {
    let Some(policy) =
        store.get_command_policy_index(project_id, policy_name).map_err(|_| corrupt_db())?
    else {
        return Err(ResolveFailure::new(
            ERROR_POLICY_NOT_FOUND,
            "command policy not found",
            LocketError::PolicyNotFound,
        ));
    };
    let source_path = crate::policies::indexed_policy_source_path(&policy);
    let source_digest = policy.normalized_json.get("source_digest").and_then(Value::as_str);
    let (Some(path), Some(expected_digest)) = (source_path, source_digest) else {
        return Err(ResolveFailure::new(
            ERROR_ACCESS_DENIED,
            "command policy needs local approval; run `locket policy refresh <name>` in the project directory",
            LocketError::AccessDenied,
        ));
    };
    let source = crate::policies::TrustedPolicySource::read(store, project_id, path)
        .ok_or_else(policy_configuration_changed)?;
    if source.approved_digest(&policy) != Some(expected_digest) {
        return Err(policy_configuration_changed());
    }
    let default_profile = source.default_profile().map(str::to_owned);
    Ok(ApprovedPolicyDocument {
        document: source.document,
        revision: PolicyRevision {
            name: policy.name,
            root: source.root,
            digest: expected_digest.to_owned(),
        },
        default_profile,
    })
}

pub fn read_policy_source(path: &Path) -> Option<toml::Value> {
    let mut source = String::new();
    locket_platform::open_regular_file(path).ok()?.read_to_string(&mut source).ok()?;
    toml::from_str(&source).ok()
}

pub fn matches_policy_approval(
    document: &toml::Value,
    policy: &CommandPolicyIndexRecord,
    expected_digest: &str,
) -> bool {
    document.get("project_id").and_then(toml::Value::as_str) == Some(policy.project_id.as_str())
        && locket_core::policy::policy_source_digest(document, &policy.name).ok().as_deref()
            == Some(expected_digest)
        && document
            .get("commands")
            .and_then(|commands| commands.get(&policy.name))
            .and_then(|command| serde_json::to_value(command).ok())
            .as_ref()
            == Some(&policy.policy_json)
}

const fn policy_configuration_changed() -> ResolveFailure {
    ResolveFailure::new(
        ERROR_ACCESS_DENIED,
        "command configuration changed; review locket.toml and run `locket policy refresh <name>` before resolving references",
        LocketError::AccessDenied,
    )
}

pub fn effective_policy_profile_name<'a>(
    document: &'a locket_core::PolicyDocument,
    root: &Path,
    cwd: &Path,
    default_profile: Option<&'a str>,
) -> Option<&'a str> {
    document
        .path_scope_for(root, cwd)
        .and_then(|scope| scope.profile.as_ref())
        .map(locket_core::ProfileName::as_str)
        .or(default_profile)
}

/// A policy launch the approved `locket.toml` authorizes for one profile.
pub struct ApprovedRunScope {
    /// Live grant TTL from the effective command policy.
    pub ttl_seconds: u64,
    /// Approved revision of the policy: the `source_digest` stored at approval.
    pub policy_digest: String,
}

/// Checks that `scope` names an approved policy whose effective profile for
/// `scope.cwd` is `profile_id`, and returns its approved revision.
///
/// # Errors
///
/// Returns `()` when the policy is missing, unapproved, changed since
/// approval, outside the project root, or bound to another profile, or when
/// a dangerous profile lacks explicit confirmation.
pub fn approved_run_scope(
    store: &Store,
    project_id: &str,
    profile_id: &str,
    scope: &crate::grant::ExecutionScope,
    confirm_dangerous: bool,
) -> Result<ApprovedRunScope, ()> {
    let approved =
        approved_policy_document(store, project_id, &scope.policy_name).map_err(|_| ())?;
    let cwd = approved.execution_directory(Some(scope)).ok_or(())?;
    let root = &approved.revision.root;
    let document = &approved.document;
    let policy = document.effective_command(&scope.policy_name, root, cwd).ok_or(())?;
    let profile = store
        .list_profiles(project_id)
        .map_err(|_| ())?
        .into_iter()
        .find(|profile| profile.id == profile_id)
        .ok_or(())?;
    let expected_profile =
        effective_policy_profile_name(document, root, cwd, approved.default_profile.as_deref())
            .ok_or(())?;
    if profile.name != expected_profile || (profile.dangerous && !confirm_dangerous) {
        return Err(());
    }
    Ok(ApprovedRunScope {
        ttl_seconds: policy.ttl.as_secs(),
        policy_digest: approved.revision.digest,
    })
}

const fn reference_access_denied() -> ResolveFailure {
    ResolveFailure::new(
        ERROR_ACCESS_DENIED,
        "command or directory policy does not authorize the reference",
        LocketError::AccessDenied,
    )
}

/// Audit `source` of a value served from the policy's `shared_secrets`.
const GLOBAL_VAULT_SOURCE: &str = "@shared";

/// The Global Vault project and its `default` profile, which serve a
/// policy's `shared_secrets`, chosen as `locket run` chooses them.
fn global_vault(
    store: &Store,
) -> Result<Option<(String, locket_store::ProfileRecord)>, locket_store::StoreError> {
    let locket_store::ProjectSelectorResolution::Found(project) =
        store.resolve_project_selector(GLOBAL_VAULT_SOURCE)?
    else {
        return Ok(None);
    };
    if project.name != GLOBAL_VAULT_SOURCE || !super::mutations::is_shared_project_id(&project.id) {
        return Ok(None);
    }
    Ok(store.get_profile_by_name(&project.id, "default")?.map(|profile| (project.id, profile)))
}

/// Selects one of the policy's `shared_secrets` from the Global Vault. Only
/// an unqualified reference names one: a `source` would pick a project row
/// the policy does not allow.
fn select_policy_shared_secret(
    store: &Store,
    parsed: &LkReferenceUri,
) -> Result<SecretRecord, ResolveFailure> {
    if parsed.source().is_some() {
        return Err(reference_access_denied());
    }
    let not_found = || {
        ResolveFailure::new(ERROR_SECRET_NOT_FOUND, "secret not found", LocketError::SecretNotFound)
    };
    let (project_id, profile) =
        global_vault(store).map_err(|_| corrupt_db())?.ok_or_else(not_found)?;
    if profile.dangerous {
        return Err(ResolveFailure::new(
            ERROR_ACCESS_DENIED,
            "the Global Vault default profile is marked dangerous",
            LocketError::AccessDenied,
        ));
    }
    // The Global Vault holds no links of its own; take its effective local
    // row under the same precedence rule as every other read.
    store
        .resolve_effective_secret(&project_id, &profile.id, parsed.key().as_str())
        .map_err(|_| corrupt_db())?
        .filter(|effective| !effective.linked)
        .map(|effective| effective.secret)
        .ok_or_else(not_found)
}

fn select_secret(
    store: &Store,
    project_id: &str,
    profile_id: &str,
    parsed: &LkReferenceUri,
) -> Result<(SecretRecord, bool), ResolveFailure> {
    if let Some(source) = parsed.source() {
        let secret = store
            .get_secret_by_source(project_id, profile_id, parsed.key().as_str(), source.as_str())
            .map_err(|_| corrupt_db())?
            .ok_or_else(|| {
                ResolveFailure::new(
                    ERROR_SECRET_NOT_FOUND,
                    "secret not found",
                    LocketError::SecretNotFound,
                )
            })?;
        if secret.state == "deleted" {
            return Err(ResolveFailure::new(
                ERROR_SECRET_DELETED,
                "secret source is deleted",
                LocketError::SecretDeleted,
            ));
        }
        return Ok((secret, false));
    }

    // One precedence rule for reveal, resolve, run and import.
    let effective = store
        .resolve_effective_secret(project_id, profile_id, parsed.key().as_str())
        .map_err(|_| corrupt_db())?
        .ok_or_else(|| {
            ResolveFailure::new(
                ERROR_SECRET_NOT_FOUND,
                "secret not found",
                LocketError::SecretNotFound,
            )
        })?;
    Ok((effective.secret, effective.linked))
}

pub(super) fn version_is_resolvable(
    version: &SecretVersionRecord,
    pinned: bool,
    now_unix_nanos: i128,
) -> bool {
    version.state == "current"
        || (pinned
            && version.state == "deprecated"
            && version.grace_until.is_some_and(|until| i128::from(until) > now_unix_nanos))
}

fn validate_version(
    secret: &SecretRecord,
    version: &SecretVersionRecord,
    pinned: bool,
    now_unix_nanos: i128,
) -> Result<(), ResolveFailure> {
    if secret.state == "deleted" {
        return Err(ResolveFailure::new(
            ERROR_SECRET_DELETED,
            "secret source is deleted",
            LocketError::SecretDeleted,
        ));
    }
    if version_is_resolvable(version, pinned, now_unix_nanos) {
        return Ok(());
    }
    Err(ResolveFailure::new(
        ERROR_SECRET_VERSION_EXPIRED,
        "secret version is expired",
        LocketError::SecretVersionExpired,
    ))
}

fn decrypt_secret(
    store: &Store,
    project_id: &str,
    profile_id: &str,
    secret: &SecretRecord,
    version: u32,
    master_key: &locket_crypto::KeyBytes,
) -> Result<zeroize::Zeroizing<String>, locket_crypto::CryptoError> {
    let profile_secret_key = unwrap_profile_key_with_master(
        store,
        project_id,
        profile_id,
        master_key,
        KeyPurpose::ProfileSecret,
    )
    .map_err(|_| locket_crypto::CryptoError::DecryptionFailed)?;
    let blob = store
        .get_blob(&secret.id, version)
        .map_err(|_| locket_crypto::CryptoError::DecryptionFailed)?
        .ok_or(locket_crypto::CryptoError::DecryptionFailed)?;
    let value_aad = secret_blob_aad_v1(&locket_crypto::SecretBlobAad::new(
        project_id,
        profile_id,
        &secret.id,
        &secret.name,
        version,
    ))?;
    let wrap_aad = key_wrap_aad_v1(&KeyWrapAad::new(
        project_id,
        &secret.id,
        Some(profile_id),
        version,
        KeyWrapPurpose::SecretDek,
    ))?;
    let encrypted = EncryptedSecretValue {
        encrypted_dek: blob.encrypted_dek,
        ciphertext: blob.ciphertext,
        value_nonce: blob.value_nonce,
        aad_schema_version: blob.aad_schema_version,
    };
    decrypt_secret_value_v1(&profile_secret_key, &encrypted, &value_aad, &wrap_aad)
}

const fn corrupt_db() -> ResolveFailure {
    ResolveFailure::new(ERROR_CORRUPT_DB, "reference resolution failed", LocketError::CorruptDb)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::panic)]

    use super::{ERROR_GRANT_REQUIRED, ResolveRequest, ResolveResponse, handle_resolve};
    use crate::PROTOCOL_VERSION;
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::grant::{GrantAction, GrantBinding, GrantRecord, GrantRecordFields, PolicyRevision};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use crate::unlock_cache::{UnlockEntry, UnlockMethod};
    use locket_core::LocketError;
    use locket_crypto::{
        HkdfWrapInfo, KeyPurpose, KeyWrapAad, KeyWrapPurpose, SecretBlobAad,
        derive_wrapping_key_v1, encrypt_secret_value_v1, key_wrap_aad_v1, secret_blob_aad_v1,
        secret_fingerprint_v1, wrap_key_material_v1,
    };
    use locket_store::{
        KeyRecord, SecretBlobRecord, SecretFingerprintRecord, SecretRecord, SecretVersionRecord,
        Store,
    };
    use serde_json::json;
    use std::path::PathBuf;
    use std::time::Duration;
    use tempfile::{TempDir, tempdir};

    const PROJECT_ID: &str = "lk_proj_resolve";
    const PROFILE_ID: &str = "lk_prof_dev";
    const PROFILE_NAME: &str = "dev";
    const SECRET_ID: &str = "lk_sec_resolve";
    const SECRET_NAME: &str = "DATABASE_URL";
    const GRANT_ID: &str = "lk_grant_resolve";
    const POLICY_NAME: &str = "deploy";

    struct ResolveFixture {
        directory: TempDir,
        store_path: PathBuf,
        master_key: locket_crypto::KeyBytes,
        profile_secret_key: locket_crypto::KeyBytes,
        profile_fingerprint_key: locket_crypto::KeyBytes,
        expected_value: String,
    }

    fn resolve_request(fixture: &ResolveFixture) -> ResolveRequest {
        ResolveRequest {
            reference: format!("lk://{PROFILE_NAME}/{SECRET_NAME}"),
            project_id: Some(PROJECT_ID.to_owned()),
            profile_id: Some(PROFILE_ID.to_owned()),
            policy_name: Some(POLICY_NAME.to_owned()),
            store_path: Some(fixture.store_path.display().to_string()),
            grant_id: Some(GRANT_ID.to_owned()),
            binding: Some(GrantBinding::new(std::process::id(), "0")),
        }
    }

    fn test_grant_record(expires_at_unix_nanos: i128) -> GrantRecord {
        GrantRecord::new(GrantRecordFields {
            grant_id: GRANT_ID.to_owned(),
            project_id: PROJECT_ID.to_owned(),
            profile_id: PROFILE_ID.to_owned(),
            action: GrantAction::ResolveReference,
            binding: GrantBinding::new(std::process::id(), "0"),
            issued_at_unix_nanos: 0,
            ttl_seconds: 30,
            expires_at_unix_nanos,
        })
    }

    fn fixture_policy_revision(
        fixture: &ResolveFixture,
        policy_name: &str,
    ) -> Result<PolicyRevision, Box<dyn std::error::Error>> {
        let store = Store::open(&fixture.store_path)?;
        let index = store
            .get_command_policy_index(PROJECT_ID, policy_name)?
            .ok_or("fixture policy is missing")?;
        Ok(PolicyRevision {
            name: index.name,
            root: fixture.directory.path().canonicalize()?,
            digest: index.normalized_json["source_digest"].as_str().unwrap_or_default().to_owned(),
        })
    }

    fn authorize_policy_reference(
        store: &Store,
        project_id: &str,
        policy_name: &str,
        secret_name: &str,
    ) -> Result<(), super::ResolveFailure> {
        let approved = super::approved_policy_document(store, project_id, policy_name)?;
        super::authorize_policy_reference_context(&approved, secret_name, None, PROFILE_NAME)
            .map(|_| ())
    }

    fn build_fixture() -> Result<ResolveFixture, Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let store_path = directory.path().join("store.db");
        let mut store = Store::open(&store_path)?;
        store.initialize_schema()?;
        store.insert_project_if_absent(PROJECT_ID, "resolve-test", 1)?;
        store.insert_profile_if_absent(PROFILE_ID, PROJECT_ID, PROFILE_NAME, false, 1)?;
        let root = directory.path().canonicalize()?;
        let root_hash = fixture_root_hash(&root);
        store.trust_project_root(PROJECT_ID, &root_hash, root.to_str(), 1)?;
        insert_policy_index(&mut store, directory.path(), POLICY_NAME, &[SECRET_NAME])?;

        let master_key = [7_u8; 32];
        let audit_key = [10_u8; 32];
        let profile_secret_key = [8_u8; 32];
        let profile_fingerprint_key = [9_u8; 32];
        insert_wrapped_project_key(
            &store,
            "lk_key_project_audit",
            KeyPurpose::Audit,
            &master_key,
            &audit_key,
        )?;
        insert_wrapped_profile_key(
            &store,
            "lk_key_profile_secret",
            KeyPurpose::ProfileSecret,
            &master_key,
            &profile_secret_key,
        )?;
        insert_wrapped_profile_key(
            &store,
            "lk_key_profile_fingerprint",
            KeyPurpose::ProfileFingerprint,
            &master_key,
            &profile_fingerprint_key,
        )?;

        let expected_value = "resolved test value".to_owned();
        insert_encrypted_secret(
            &mut store,
            SECRET_ID,
            "user-local",
            &profile_secret_key,
            &profile_fingerprint_key,
            &expected_value,
        )?;
        Ok(ResolveFixture {
            directory,
            store_path,
            master_key,
            profile_secret_key,
            profile_fingerprint_key,
            expected_value,
        })
    }

    fn fixture_root_hash(root: &std::path::Path) -> [u8; 32] {
        use sha2::{Digest as _, Sha256};
        Sha256::digest(root.to_string_lossy().as_bytes()).into()
    }

    #[test]
    fn removing_project_root_trust_disables_existing_policy_approval()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let store = Store::open(&fixture.store_path)?;
        let cwd = fixture.directory.path().canonicalize()?;
        let scope = crate::grant::ExecutionScope { policy_name: POLICY_NAME.to_owned(), cwd };
        assert!(authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME).is_ok());
        assert!(super::approved_run_scope(&store, PROJECT_ID, PROFILE_ID, &scope, false).is_ok());

        assert!(store.untrust_project_root(PROJECT_ID, &fixture_root_hash(&scope.cwd))?);
        assert!(store.get_command_policy_index(PROJECT_ID, POLICY_NAME)?.is_some());
        assert!(authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME).is_err());
        assert!(super::approved_run_scope(&store, PROJECT_ID, PROFILE_ID, &scope, false).is_err());
        Ok(())
    }

    #[tokio::test]
    async fn run_grant_uses_the_approved_profile_and_working_directory()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let source = format!(
            "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='{PROFILE_NAME}'\n[commands.{POLICY_NAME}]\nargv=['pnpm','deploy']\nttl='30s'\n"
        );
        install_source_policy(&fixture, &source, &[])?;
        let state = AgentSocketState::locked("test")
            .with_canonical_store_path(fixture.store_path.clone())
            .with_daemon_user_verification(true);
        let local = locket_platform::current_process_binding()?;
        let binding = GrantBinding::new(local.pid, local.process_start_time)
            .with_execution(POLICY_NAME, fixture.directory.path().canonicalize()?);
        let peer = crate::PeerIdentity::new(state.daemon_uid, Some(binding.pid), 1);
        let mut request = RequestEnvelope::new(
            "run",
            AgentMethod::RequestGrant,
            json!({
                "project_id": PROJECT_ID, "profile_id": PROFILE_ID, "action": "RunPolicy",
                "policy_name": POLICY_NAME, "ttl_seconds": 60, "binding": binding,
            }),
        );
        let response = crate::dispatch_with_peer(&request, &state, Some(peer)).await;
        let ResponseEnvelope::Success(response) = response else {
            return Err(format!("{response:?}").into());
        };
        assert_eq!(response.payload["binding"], serde_json::to_value(&binding)?);
        assert_eq!(response.payload["ttl_seconds"], 30);

        request.payload["binding"]["execution"]["cwd"] = json!(fixture.directory.path().parent());
        assert_eq!(
            error_code(crate::dispatch_with_peer(&request, &state, Some(peer)).await)?,
            "AccessDenied"
        );
        Ok(())
    }

    #[test]
    fn approved_run_scope_refuses_a_default_profile_changed_after_approval()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        Store::open(&fixture.store_path)?.insert_profile_if_absent(
            "lk_prof_prod",
            PROJECT_ID,
            "prod",
            false,
            1,
        )?;
        let approved = format!(
            "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='{PROFILE_NAME}'\n[commands.{POLICY_NAME}]\nargv=['pnpm','deploy']\n"
        );
        install_source_policy(&fixture, &approved, &[])?;
        let store = Store::open(&fixture.store_path)?;
        let scope = crate::grant::ExecutionScope {
            policy_name: POLICY_NAME.to_owned(),
            cwd: fixture.directory.path().canonicalize()?,
        };
        assert!(super::approved_run_scope(&store, PROJECT_ID, PROFILE_ID, &scope, false).is_ok());

        let moved = approved.replace(&format!("'{PROFILE_NAME}'"), "'prod'");
        std::fs::write(fixture.directory.path().join("locket.toml"), moved)?;
        assert!(
            super::approved_run_scope(&store, PROJECT_ID, "lk_prof_prod", &scope, false).is_err()
        );
        assert!(super::approved_run_scope(&store, PROJECT_ID, PROFILE_ID, &scope, false).is_err());
        assert!(super::approved_policy_document(&store, PROJECT_ID, POLICY_NAME).is_err());
        Ok(())
    }

    #[test]
    fn reference_authorization_requires_an_approved_profile()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let store = Store::open(&fixture.store_path)?;
        assert!(authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME).is_ok());
        let approved = super::approved_policy_document(&store, PROJECT_ID, POLICY_NAME)
            .map_err(|failure| failure.message)?;
        let result =
            super::authorize_policy_reference_context(&approved, SECRET_NAME, None, "staging");
        assert!(matches!(result, Err(error) if error.kind == LocketError::AccessDenied));

        let incomplete = format!(
            "schema_version=1\nproject_id='{PROJECT_ID}'\n[commands.{POLICY_NAME}]\nargv=['pnpm','deploy']\nrequired_secrets=['{SECRET_NAME}']\n"
        );
        install_source_policy(&fixture, &incomplete, &[SECRET_NAME])?;
        let result = authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME);
        assert!(matches!(result, Err(error) if error.kind == LocketError::AccessDenied));
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_policy_shared_name_never_resolves_to_the_project_row()
    -> Result<(), Box<dyn std::error::Error>> {
        // The project holds a local `DATABASE_URL`, but the policy takes that
        // name from the Global Vault, which this store does not have.
        let fixture = build_fixture()?;
        let source = format!(
            "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='{PROFILE_NAME}'\n[commands.{POLICY_NAME}]\nargv=['pnpm','deploy']\nshared_secrets=['{SECRET_NAME}']\n"
        );
        install_source_policy(&fixture, &source, &[])?;
        let unqualified =
            resolve_with_fixture(&fixture, format!("lk://{PROFILE_NAME}/{SECRET_NAME}"), 1).await?;
        assert_eq!(error_code(unqualified)?, "SecretNotFound");
        let qualified = resolve_with_fixture(
            &fixture,
            format!("lk://{PROFILE_NAME}/{SECRET_NAME}?source=user-local"),
            1,
        )
        .await?;
        assert_eq!(error_code(qualified)?, "AccessDenied");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn agent_reference_enforces_command_acl() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        for acl in [
            "allow_commands=['another-command']",
            "allow_argv=[['pnpm','other']]",
            "allow_paths=['apps/api/**']",
        ] {
            let source = format!(
                "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='{PROFILE_NAME}'\n[commands.{POLICY_NAME}]\nargv=['pnpm','deploy']\nrequired_secrets=['{SECRET_NAME}']\n[secrets.{SECRET_NAME}]\n{acl}\n"
            );
            install_source_policy(&fixture, &source, &[SECRET_NAME])?;
            let state = unlocked_state(&fixture).await?;
            let response = handle_resolve(
                &RequestEnvelope::new(
                    "acl",
                    AgentMethod::ResolveReference,
                    serde_json::to_value(resolve_request(&fixture))?,
                ),
                &state,
                1,
            )
            .await;
            assert_eq!(error_code(response)?, "AccessDenied");
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn agent_reference_honors_bound_path_scope() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let api = fixture.directory.path().join("apps/api");
        std::fs::create_dir_all(&api)?;
        let api = api.canonicalize()?;
        let source = format!(
            "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='staging'\n[commands.{POLICY_NAME}]\nargv=['pnpm','deploy']\n[paths.'apps/api']\nprofile='{PROFILE_NAME}'\nrequired_secrets=['{SECRET_NAME}']\n[secrets.{SECRET_NAME}]\nallow_argv=[['pnpm','deploy']]\nallow_paths=['apps/api/**']\n"
        );
        install_source_policy(&fixture, &source, &[])?;
        let state = unlocked_state(&fixture).await?;
        let binding = serde_json::from_value(
            json!({"pid": std::process::id(), "process_start_time":"0", "execution":{"policy_name":POLICY_NAME,"cwd":api}}),
        )?;
        let mut grant = test_grant_record(i128::MAX);
        grant.binding = binding;
        state
            .grants
            .lock()
            .await
            .insert_policy_grant_for_tests(grant, fixture_policy_revision(&fixture, POLICY_NAME)?);
        let mut request = serde_json::to_value(resolve_request(&fixture))?;
        request["binding"]["execution"] = json!({"policy_name":POLICY_NAME,"cwd":api});
        let response = handle_resolve(
            &RequestEnvelope::new("path", AgentMethod::ResolveReference, request.clone()),
            &state,
            1,
        )
        .await;
        assert_eq!(resolve_payload(response)?.value, fixture.expected_value);
        request["binding"]["execution"]["cwd"] = json!(fixture.directory.path());
        let response = handle_resolve(
            &RequestEnvelope::new("changed-path", AgentMethod::ResolveReference, request),
            &state,
            1,
        )
        .await;
        assert_eq!(error_code(response)?, "GrantRequired");
        Ok(())
    }

    fn install_source_policy(
        fixture: &ResolveFixture,
        source: &str,
        allowed: &[&str],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let path = fixture.directory.path().join("locket.toml");
        std::fs::write(&path, source)?;
        let document: toml::Value = toml::from_str(source)?;
        let digest = locket_core::policy::policy_source_digest(&document, POLICY_NAME)?;
        let mut store = Store::open(&fixture.store_path)?;
        store.upsert_command_policy_index(
            PROJECT_ID,
            POLICY_NAME,
            &serde_json::to_value(&document["commands"][POLICY_NAME])?,
            &json!({"allowed_secrets":allowed,"source_path":path,"source_digest":digest}),
            2,
            None,
        )?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn expiry_lock_audit_uses_wrapped_project_audit_key()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let state = unlocked_state(&fixture).await?;
        let entry = UnlockEntry::new(
            fixture.master_key.to_vec(),
            0,
            Duration::from_secs(1),
            UnlockMethod::Passphrase,
        )
        .with_audit_context(crate::unlock_cache::UnlockAuditContext {
            store_path: fixture.store_path.clone(),
            profile_id: Some(PROFILE_ID.into()),
        });
        state.unlock_cache.lock().await.insert(PROJECT_ID.into(), entry);
        tokio::time::advance(Duration::from_secs(2)).await;
        state.expire_unlocks(2_000_000_000).await?;
        let verification = Store::open(&fixture.store_path)?
            .verify_audit_chain_read_only(PROJECT_ID, &[10; 32])?;
        assert_eq!(verification.rows_verified, 1);
        assert!(verification.hmac_ok, "expiry LOCK HMAC must verify with the project audit key");
        assert!(state.unlock_cache.lock().await.is_empty());
        assert!(state.grants.lock().await.is_empty());
        Ok(())
    }

    #[test]
    fn legacy_policy_index_requires_explicit_source_refresh()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let mut store = Store::open(&fixture.store_path)?;
        let policy = store
            .get_command_policy_index(PROJECT_ID, POLICY_NAME)?
            .ok_or("missing fixture policy")?;
        for normalized in [
            json!({"allowed_secrets":[SECRET_NAME]}),
            json!({"allowed_secrets":[SECRET_NAME],"source_path":fixture.directory.path().join("locket.toml")}),
        ] {
            store.upsert_command_policy_index(
                PROJECT_ID,
                POLICY_NAME,
                &policy.policy_json,
                &normalized,
                2,
                None,
            )?;
            let result = authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME);
            let Err(failure) = result else {
                return Err("unbound permissions must not authorize references".into());
            };
            assert_eq!(failure.error, "AccessDenied");
            assert!(failure.message.contains("locket policy refresh"));
        }
        Ok(())
    }

    /// Measures the production authorization path with synthetic metadata only.
    /// Run explicitly before/after tuning with `--ignored --nocapture`.
    #[test]
    #[ignore = "manual authorization latency measurement"]
    #[allow(clippy::print_stderr)] // Explicit metadata-only benchmark output.
    fn policy_authorization_latency() -> Result<(), Box<dyn std::error::Error>> {
        use std::fmt::Write as _;
        let fixture = build_fixture()?;
        let mut source = format!(
            "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='{PROFILE_NAME}'\n[commands.{POLICY_NAME}]\nargv=['pnpm','deploy']\nrequired_secrets=['{SECRET_NAME}']\n"
        );
        for index in 0..32 {
            write!(
                source,
                "[commands.task{index}]\nargv=['node','task{index}.js']\noptional_secrets=['TOKEN_{index}']\n[secrets.TOKEN_{index}]\nallow_commands=['task{index}']\n[paths.'apps/task{index}']\noptional_secrets=['TOKEN_{index}']\n"
            )?;
        }
        install_source_policy(&fixture, &source, &[SECRET_NAME])?;
        let store = Store::open(&fixture.store_path)?;
        for _ in 0..10 {
            assert!(
                authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME).is_ok()
            );
        }
        let mut micros = Vec::new();
        for _ in 0..7 {
            let start = std::time::Instant::now();
            for _ in 0..100 {
                assert!(
                    authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME)
                        .is_ok()
                );
            }
            micros.push(start.elapsed().as_micros() / 100);
        }
        micros.sort_unstable();
        eprintln!(
            "policy_authorization: commands=33 paths=32 acls=32 batches=7 iterations=100 median_us={}",
            micros[3]
        );
        Ok(())
    }

    #[test]
    fn source_bound_policy_index_cannot_outlive_durable_authorization()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let path = fixture.directory.path().join("locket.toml");
        let prefix = format!(
            "schema_version=1\nproject_id=\"{PROJECT_ID}\"\nname=\"test\"\ndefault_profile=\"dev\"\n[commands.{POLICY_NAME}]\nargv=[\"pnpm\",\"deploy\"]\n"
        );
        std::fs::write(&path, format!("{prefix}required_secrets=[\"{SECRET_NAME}\"]\n"))?;
        let original_source = std::fs::read_to_string(&path)?;
        let document: toml::Value = toml::from_str(&original_source)?;
        let digest = locket_core::policy::policy_source_digest(&document, POLICY_NAME)?;
        let mut store = Store::open(&fixture.store_path)?;
        store.upsert_command_policy_index(
            PROJECT_ID,
            POLICY_NAME,
            &json!({"argv":["pnpm","deploy"],"required_secrets":[SECRET_NAME]}),
            &json!({"allowed_secrets":[SECRET_NAME],"source_path":path,"source_digest":digest}),
            2,
            None,
        )?;
        assert!(authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME).is_ok());
        std::fs::write(
            &path,
            format!("{original_source}\n[paths.api]\nrequired_secrets=[\"API_TOKEN\"]\n"),
        )?;
        assert!(authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME).is_err());
        std::fs::write(&path, &prefix)?;
        assert!(authorize_policy_reference(&store, PROJECT_ID, POLICY_NAME, SECRET_NAME).is_err());
        assert!(store.get_command_policy_index(PROJECT_ID, POLICY_NAME)?.is_some());
        Ok(())
    }

    fn insert_policy_index(
        store: &mut Store,
        root: &std::path::Path,
        policy_name: &str,
        allowed_secrets: &[&str],
    ) -> Result<(), Box<dyn std::error::Error>> {
        let source_path = root.join("locket.toml");
        let mut source = if source_path.try_exists()? {
            toml::from_str::<toml::Value>(&std::fs::read_to_string(&source_path)?)?
        } else {
            toml::Value::try_from(
                json!({"schema_version":1,"project_id":PROJECT_ID,"default_profile":PROFILE_NAME,"commands":{}}),
            )?
        };
        let raw_policy = json!({"argv":["pnpm","deploy"],"required_secrets":allowed_secrets});
        source["commands"]
            .as_table_mut()
            .ok_or("missing commands")?
            .insert(policy_name.into(), toml::Value::try_from(&raw_policy)?);
        std::fs::write(&source_path, toml::to_string(&source)?)?;
        store.upsert_command_policy_index(
            PROJECT_ID,
            policy_name,
            &raw_policy,
            &json!({
                "schema_version": 1,
                "name": policy_name,
                "allowed_secrets": allowed_secrets,
                "source_path": source_path,
                "source_digest": locket_core::policy::policy_source_digest(&source, policy_name)?,
            }),
            1,
            None,
        )?;
        Ok(())
    }

    fn insert_wrapped_project_key(
        store: &Store,
        key_id: &str,
        purpose: KeyPurpose,
        master_key: &locket_crypto::KeyBytes,
        key_material: &locket_crypto::KeyBytes,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let wrapping_key =
            derive_wrapping_key_v1(master_key, &HkdfWrapInfo::new(PROJECT_ID, None, purpose))?;
        let aad = key_wrap_aad_v1(&KeyWrapAad::new(
            PROJECT_ID,
            key_id,
            None,
            0,
            KeyWrapPurpose::from(purpose),
        ))?;
        let wrapped = wrap_key_material_v1(&wrapping_key, key_material, &aad)?;
        store.insert_key(&KeyRecord {
            id: key_id.to_owned(),
            project_id: PROJECT_ID.to_owned(),
            profile_id: None,
            purpose: purpose.as_str().to_owned(),
            wrapped_material: wrapped.ciphertext,
            nonce: wrapped.nonce,
            created_at: 1,
        })?;
        Ok(())
    }

    fn insert_wrapped_profile_key(
        store: &Store,
        key_id: &str,
        purpose: KeyPurpose,
        master_key: &locket_crypto::KeyBytes,
        key_material: &locket_crypto::KeyBytes,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let wrapping_key = derive_wrapping_key_v1(
            master_key,
            &HkdfWrapInfo::new(PROJECT_ID, Some(PROFILE_ID), purpose),
        )?;
        let aad = key_wrap_aad_v1(&KeyWrapAad::new(
            PROJECT_ID,
            key_id,
            Some(PROFILE_ID),
            0,
            KeyWrapPurpose::from(purpose),
        ))?;
        let wrapped = wrap_key_material_v1(&wrapping_key, key_material, &aad)?;
        store.insert_key(&KeyRecord {
            id: key_id.to_owned(),
            project_id: PROJECT_ID.to_owned(),
            profile_id: Some(PROFILE_ID.to_owned()),
            purpose: purpose.as_str().to_owned(),
            wrapped_material: wrapped.ciphertext,
            nonce: wrapped.nonce,
            created_at: 1,
        })?;
        Ok(())
    }

    fn insert_encrypted_secret(
        store: &mut Store,
        secret_id: &str,
        source: &str,
        profile_secret_key: &locket_crypto::KeyBytes,
        profile_fingerprint_key: &locket_crypto::KeyBytes,
        value: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let value_aad = secret_blob_aad_v1(&SecretBlobAad::new(
            PROJECT_ID,
            PROFILE_ID,
            secret_id,
            SECRET_NAME,
            1,
        ))?;
        let wrap_aad = key_wrap_aad_v1(&KeyWrapAad::new(
            PROJECT_ID,
            secret_id,
            Some(PROFILE_ID),
            1,
            KeyWrapPurpose::SecretDek,
        ))?;
        let encrypted = encrypt_secret_value_v1(profile_secret_key, value, &value_aad, &wrap_aad)?;
        let fingerprint = secret_fingerprint_v1(profile_fingerprint_key, value)?;
        let secret = SecretRecord {
            id: secret_id.to_owned(),
            project_id: PROJECT_ID.to_owned(),
            profile_id: PROFILE_ID.to_owned(),
            name: SECRET_NAME.to_owned(),
            source: source.to_owned(),
            origin: "manual".to_owned(),
            current_version: 1,
            state: "active".to_owned(),
            created_at: 1,
            updated_at: 1,
            last_rotated_at: None,
            deleted_at: None,
        };
        let version = SecretVersionRecord {
            secret_id: secret_id.to_owned(),
            version: 1,
            source: source.to_owned(),
            origin: "manual".to_owned(),
            state: "current".to_owned(),
            created_at: 1,
            deprecated_at: None,
            grace_until: None,
            purged_at: None,
        };
        let blob = SecretBlobRecord {
            secret_id: secret_id.to_owned(),
            version: 1,
            encrypted_dek: encrypted.encrypted_dek,
            ciphertext: encrypted.ciphertext,
            value_nonce: encrypted.value_nonce,
            aad_schema_version: 1,
            created_at: 1,
        };
        let fingerprint = SecretFingerprintRecord {
            secret_id: secret_id.to_owned(),
            version: 1,
            fingerprint: fingerprint.to_vec(),
            created_at: 1,
        };
        store.create_active_secret(&secret, &version, &blob, &fingerprint)?;
        Ok(())
    }

    fn rotate_encrypted_secret(
        store: &mut Store,
        version_number: u32,
        value: &str,
        grace_until: Option<i64>,
        profile_secret_key: &locket_crypto::KeyBytes,
        profile_fingerprint_key: &locket_crypto::KeyBytes,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let secret = store
            .get_secret_by_source(PROJECT_ID, PROFILE_ID, SECRET_NAME, "user-local")?
            .ok_or("missing secret to rotate")?;
        let value_aad = secret_blob_aad_v1(&SecretBlobAad::new(
            PROJECT_ID,
            PROFILE_ID,
            &secret.id,
            SECRET_NAME,
            version_number,
        ))?;
        let wrap_aad = key_wrap_aad_v1(&KeyWrapAad::new(
            PROJECT_ID,
            &secret.id,
            Some(PROFILE_ID),
            version_number,
            KeyWrapPurpose::SecretDek,
        ))?;
        let encrypted = encrypt_secret_value_v1(profile_secret_key, value, &value_aad, &wrap_aad)?;
        let fingerprint = secret_fingerprint_v1(profile_fingerprint_key, value)?;
        let version = SecretVersionRecord {
            secret_id: secret.id.clone(),
            version: version_number,
            source: secret.source.clone(),
            origin: "manual".to_owned(),
            state: "current".to_owned(),
            created_at: 2,
            deprecated_at: None,
            grace_until: None,
            purged_at: None,
        };
        let blob = SecretBlobRecord {
            secret_id: secret.id.clone(),
            version: version_number,
            encrypted_dek: encrypted.encrypted_dek,
            ciphertext: encrypted.ciphertext,
            value_nonce: encrypted.value_nonce,
            aad_schema_version: 1,
            created_at: 2,
        };
        let fingerprint = SecretFingerprintRecord {
            secret_id: secret.id.clone(),
            version: version_number,
            fingerprint: fingerprint.to_vec(),
            created_at: 2,
        };
        store.rotate_secret(&secret, &version, &blob, &fingerprint, 2, grace_until)?;
        Ok(())
    }

    async fn unlocked_state(
        fixture: &ResolveFixture,
    ) -> Result<AgentSocketState, Box<dyn std::error::Error>> {
        unlocked_state_for_policy(fixture, POLICY_NAME).await
    }

    async fn unlocked_state_for_policy(
        fixture: &ResolveFixture,
        policy_name: &str,
    ) -> Result<AgentSocketState, Box<dyn std::error::Error>> {
        let state = AgentSocketState::locked("test-version");
        state.grants.lock().await.insert_policy_grant_for_tests(
            test_grant_record(i128::MAX),
            fixture_policy_revision(fixture, policy_name)?,
        );
        state.unlock_cache.lock().await.insert(
            PROJECT_ID.to_owned(),
            UnlockEntry::new(
                fixture.master_key.to_vec(),
                0,
                Duration::from_secs(60),
                UnlockMethod::Passphrase,
            ),
        );
        Ok(state)
    }

    async fn resolve_with_fixture(
        fixture: &ResolveFixture,
        reference: impl Into<String>,
        now_unix_nanos: i128,
    ) -> Result<ResponseEnvelope, Box<dyn std::error::Error>> {
        let state = unlocked_state(fixture).await?;
        let mut request = resolve_request(fixture);
        request.reference = reference.into();
        let envelope = RequestEnvelope::new(
            "req-resolve-fixture",
            AgentMethod::ResolveReference,
            serde_json::to_value(request)?,
        );
        Ok(handle_resolve(&envelope, &state, now_unix_nanos).await)
    }

    fn error_code(response: ResponseEnvelope) -> Result<String, Box<dyn std::error::Error>> {
        let ResponseEnvelope::Error(error) = response else {
            return Err("expected error envelope".into());
        };
        Ok(error.error)
    }

    fn resolve_payload(
        response: ResponseEnvelope,
    ) -> Result<ResolveResponse, Box<dyn std::error::Error>> {
        let ResponseEnvelope::Success(success) = response else {
            return Err(format!("expected success envelope, got {response:?}").into());
        };
        Ok(serde_json::from_value(success.payload)?)
    }

    fn resolve_audit_metadata(
        fixture: &ResolveFixture,
    ) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
        let store = Store::open(&fixture.store_path)?;
        let mut statement = store.connection().prepare(
            "SELECT action, status, secret_name, command, metadata_json
             FROM audit_log
             WHERE project_id = ?1
             ORDER BY sequence",
        )?;
        let rows = statement
            .query_map([PROJECT_ID], |row| {
                let action: String = row.get(0)?;
                let status: String = row.get(1)?;
                let secret_name: Option<String> = row.get(2)?;
                let command: Option<String> = row.get(3)?;
                let metadata: String = row.get(4)?;
                Ok((action, status, secret_name, command, metadata))
            })?
            .collect::<Result<Vec<_>, _>>()?;
        rows.into_iter()
            .map(|(action, status, secret_name, command, metadata)| {
                let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
                assert_eq!(action, "RESOLVE_REFERENCE");
                assert_eq!(metadata["action"], "RESOLVE_REFERENCE");
                assert_eq!(metadata["status"], status);
                assert_eq!(secret_name.as_deref(), Some(SECRET_NAME));
                assert!(command.is_none());
                Ok(metadata)
            })
            .collect()
    }

    #[test]
    fn resolve_request_round_trips_through_json() -> Result<(), serde_json::Error> {
        let request = ResolveRequest {
            reference: "lk://dev/DATABASE_URL@v3".to_owned(),
            project_id: Some(PROJECT_ID.to_owned()),
            profile_id: Some(PROFILE_ID.to_owned()),
            policy_name: Some(POLICY_NAME.to_owned()),
            store_path: Some("/tmp/store.db".to_owned()),
            grant_id: Some(GRANT_ID.to_owned()),
            binding: Some(GrantBinding::new(123, "start")),
        };

        let value = serde_json::to_value(&request)?;
        let decoded: ResolveRequest = serde_json::from_value(value.clone())?;

        assert_eq!(decoded, request);
        assert_eq!(value["reference"], "lk://dev/DATABASE_URL@v3");
        assert_eq!(value["policy_name"], POLICY_NAME);
        Ok(())
    }

    #[test]
    fn resolve_response_round_trips_through_json() -> Result<(), serde_json::Error> {
        let response = ResolveResponse {
            value: "resolved test value".to_owned(),
            version: 7,
            profile_id: "profile-prod".to_owned(),
        };

        let value = serde_json::to_value(&response)?;
        let decoded: ResolveResponse = serde_json::from_value(value)?;

        assert_eq!(decoded, response);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_returns_grant_required_error() -> Result<(), Box<dyn std::error::Error>>
    {
        let fixture = build_fixture()?;
        let state = AgentSocketState::locked("test-version");
        let envelope = RequestEnvelope::new(
            "req-resolve",
            AgentMethod::ResolveReference,
            serde_json::to_value(resolve_request(&fixture))?,
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        let ResponseEnvelope::Error(error) = response else {
            panic!("expected error envelope");
        };
        assert_eq!(error.v, PROTOCOL_VERSION);
        assert_eq!(error.id, "req-resolve");
        assert_eq!(error.error, ERROR_GRANT_REQUIRED);
        assert!(!error.retryable);
        assert_ne!(error.message, "");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_rejects_malformed_payload_with_protocol_error() {
        let state = AgentSocketState::locked("test-version");
        let envelope = RequestEnvelope::new(
            "req-bad",
            AgentMethod::ResolveReference,
            json!({"reference": 1234}),
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        let ResponseEnvelope::Error(error) = response else {
            panic!("expected error envelope");
        };
        assert_eq!(error.error, "ProtocolError");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_returns_value_with_live_grant_and_unlock()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let state = unlocked_state(&fixture).await?;
        let envelope = RequestEnvelope::new(
            "req-ok",
            AgentMethod::ResolveReference,
            serde_json::to_value(resolve_request(&fixture))?,
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        let payload = resolve_payload(response)?;
        assert!(payload.value == fixture.expected_value, "resolved value mismatch");
        assert_eq!(payload.version, 1);
        assert_eq!(payload.profile_id, PROFILE_ID);
        let audits = resolve_audit_metadata(&fixture)?;
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0]["status"], "SUCCESS");
        assert_eq!(audits[0]["policy"], POLICY_NAME);
        assert_eq!(audits[0]["profile_id"], PROFILE_ID);
        assert_eq!(audits[0]["profile_name"], PROFILE_NAME);
        assert_eq!(audits[0]["secret_name"], SECRET_NAME);
        assert_eq!(audits[0]["source"], "user-local");
        assert_eq!(audits[0]["selected_version"], 1);
        assert!(audits[0].get("value").is_none());
        Ok(())
    }

    #[tokio::test]
    async fn pinned_store_rejects_clones_without_decryption_or_audit()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let copied = fixture.directory.path().join("copied.db");
        std::fs::copy(&fixture.store_path, &copied)?;
        for use_canonical_store in [false, true] {
            let mut state = AgentSocketState::locked("test");
            if use_canonical_store {
                state = state.with_canonical_store_path(fixture.store_path.clone());
            }
            state.seed_master_key(PROJECT_ID, &fixture.master_key)?;
            let unlock = RequestEnvelope::new(
                "unlock",
                AgentMethod::Unlock,
                json!({
                    "project_id": PROJECT_ID,
                    "ttl_seconds": 60,
                    "audit": {"store_path": fixture.store_path, "profile_id": PROFILE_ID},
                }),
            );
            assert!(matches!(crate::dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));
            let pathless_unlock = RequestEnvelope::new(
                "unlock-again",
                AgentMethod::Unlock,
                json!({"project_id": PROJECT_ID, "ttl_seconds": 60}),
            );
            assert!(matches!(
                crate::dispatch(&pathless_unlock, &state).await,
                ResponseEnvelope::Success(_)
            ));
            let binding = crate::tests::test_process_binding();
            {
                let mut grants = state.grants.lock().await;
                for (id, action) in [
                    (GRANT_ID, GrantAction::ResolveReference),
                    ("reveal", GrantAction::Reveal),
                    ("export", GrantAction::Export),
                ] {
                    let mut grant = test_grant_record(i128::MAX);
                    grant.grant_id = id.to_owned();
                    grant.action = action;
                    grant.binding = binding.clone();
                    grant.observed_peer_pid = Some(binding.pid);
                    if action == GrantAction::ResolveReference {
                        grants.insert_policy_grant_for_tests(
                            grant,
                            fixture_policy_revision(&fixture, POLICY_NAME)?,
                        );
                    } else {
                        grants.insert(grant);
                    }
                }
            }
            let mut reference = resolve_request(&fixture);
            reference.binding = Some(binding);
            let original = RequestEnvelope::new(
                "resolve",
                AgentMethod::ResolveReference,
                serde_json::to_value(&reference)?,
            );
            assert_eq!(
                resolve_payload(
                    crate::tests::dispatch_as_current_process(&original, &state).await
                )?
                .value,
                fixture.expected_value
            );
            reference.store_path = Some(copied.display().to_string());
            let resolve_clone = RequestEnvelope::new(
                "cloned-resolve",
                AgentMethod::ResolveReference,
                serde_json::to_value(&reference)?,
            );
            let reveal_clone = RequestEnvelope::new(
                "cloned-reveal",
                AgentMethod::Reveal,
                json!({
                    "project_id": PROJECT_ID, "profile_id": PROFILE_ID, "secret_name": SECRET_NAME,
                    "store_path": copied, "grant_id": "reveal", "binding": reference.binding,
                }),
            );
            let export_clone = RequestEnvelope::new(
                "cloned-export",
                AgentMethod::ExportBundle,
                json!({
                    "project_id": PROJECT_ID, "profile_id": PROFILE_ID, "store_path": copied,
                    "scope": "active-profile", "recipient_descriptor": "unused", "include_audit": false,
                    "grant_id": "export", "binding": reference.binding,
                }),
            );
            for request in [resolve_clone, reveal_clone, export_clone] {
                assert_eq!(
                    error_code(crate::tests::dispatch_as_current_process(&request, &state).await)?,
                    "AccessDenied"
                );
            }
        }
        let rows = Store::open(&copied)?.list_exportable_audit_rows(PROJECT_ID)?;
        assert_eq!(rows, []);
        Ok(())
    }

    #[tokio::test]
    async fn grant_mint_and_use_require_the_kernel_observed_pid()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let state =
            AgentSocketState::locked("test").with_canonical_store_path(fixture.store_path.clone());
        state.seed_master_key(PROJECT_ID, &fixture.master_key)?;
        let unlock = RequestEnvelope::new(
            "unlock",
            AgentMethod::Unlock,
            json!({"project_id": PROJECT_ID, "ttl_seconds": 60}),
        );
        assert!(matches!(crate::dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));
        let binding = locket_platform::current_process_binding()?;
        let pid = binding.pid;
        let peer = crate::PeerIdentity::new(state.daemon_uid, Some(pid), 1);
        let other = crate::PeerIdentity::new(state.daemon_uid, Some(pid ^ 1), 2);
        let no_pid = crate::PeerIdentity::new(state.daemon_uid, None, 3);
        let mint = RequestEnvelope::new(
            "mint",
            AgentMethod::RequestGrant,
            json!({
                "project_id": PROJECT_ID, "profile_id": PROFILE_ID, "action": "ResolveReference",
                "policy_name": POLICY_NAME,
                "ttl_seconds": 30, "binding": {"pid": pid, "process_start_time": binding.process_start_time},
            }),
        );
        for denied in [None, Some(no_pid), Some(other)] {
            assert_eq!(
                error_code(crate::dispatch_with_peer(&mint, &state, denied).await)?,
                "AccessDenied"
            );
        }
        let mut stale_mint = mint.clone();
        stale_mint.payload["binding"]["process_start_time"] = json!("wrong-start");
        assert_eq!(
            error_code(crate::dispatch_with_peer(&stale_mint, &state, Some(peer)).await)?,
            "AccessDenied"
        );
        assert!(state.grants.lock().await.is_empty());
        let ResponseEnvelope::Success(grant) =
            crate::dispatch_with_peer(&mint, &state, Some(peer)).await
        else {
            return Err("valid peer could not mint a grant".into());
        };
        let mut request = resolve_request(&fixture);
        request.grant_id = grant.payload["grant_id"].as_str().map(str::to_owned);
        request.binding = Some(GrantBinding::new(pid, binding.process_start_time));
        let resolve = RequestEnvelope::new(
            "resolve",
            AgentMethod::ResolveReference,
            serde_json::to_value(&request)?,
        );
        for denied in [None, Some(no_pid), Some(other)] {
            assert_eq!(
                error_code(crate::dispatch_with_peer(&resolve, &state, denied).await)?,
                "GrantRequired"
            );
        }
        let mut stale_resolve = resolve.clone();
        stale_resolve.payload["binding"]["process_start_time"] = json!("wrong-start");
        assert_eq!(
            error_code(crate::dispatch_with_peer(&stale_resolve, &state, Some(peer)).await)?,
            "GrantRequired"
        );
        let new_connection = crate::PeerIdentity::new(state.daemon_uid, Some(pid), 4);
        assert_eq!(
            resolve_payload(
                crate::dispatch_with_peer(&resolve, &state, Some(new_connection)).await
            )?
            .value,
            fixture.expected_value
        );
        Ok(())
    }

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[tokio::test]
    async fn prepared_child_grant_is_capped_and_cannot_be_used_by_issuer()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::process::{Command, Stdio};

        let fixture = build_fixture()?;
        let source = format!(
            "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='{PROFILE_NAME}'\n\
             [commands.{POLICY_NAME}]\nargv=['deploy']\nrequired_secrets=['{SECRET_NAME}']\nttl='120s'\n"
        );
        crate::prepare_exec::install_approved_policy_fixture(
            &mut Store::open(&fixture.store_path)?,
            fixture.directory.path(),
            &source,
        )?;
        let state = AgentSocketState::locked("child grant fixture")
            .with_canonical_store_path(fixture.store_path.clone());
        state.seed_master_key(PROJECT_ID, &fixture.master_key)?;
        let unlock = RequestEnvelope::new(
            "unlock",
            AgentMethod::Unlock,
            json!({"project_id": PROJECT_ID, "ttl_seconds": 60}),
        );
        assert!(matches!(crate::dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));
        let mut child =
            Command::new("/bin/cat").stdin(Stdio::piped()).stdout(Stdio::null()).spawn()?;
        let result = async {
            let child_pid = child.id();
            let live = locket_platform::process_binding_for_pid(child_pid)?;
            let binding = GrantBinding::new(child_pid, live.process_start_time)
                .with_execution(POLICY_NAME, fixture.directory.path().canonicalize()?);
            let issuer = crate::PeerIdentity::new(state.daemon_uid, Some(std::process::id()), 1);
            let delegate = crate::PeerIdentity::new(state.daemon_uid, Some(child_pid), 2);
            let prepare = RequestEnvelope::new(
                "prepare",
                AgentMethod::PrepareExec,
                json!({
                    "project_id": PROJECT_ID, "profile_id": PROFILE_ID,
                    "policy_name": POLICY_NAME, "binding": binding,
                }),
            );
            for bad in [
                binding.clone().with_execution("wrong-policy", fixture.directory.path().to_owned()),
                binding.clone().with_execution(POLICY_NAME, PathBuf::from(".")),
                GrantBinding::new(child_pid, "wrong-start")
                    .with_execution(POLICY_NAME, fixture.directory.path().to_owned()),
            ] {
                let mut request = prepare.clone();
                request.payload["binding"] = serde_json::to_value(bad)?;
                assert_eq!(
                    error_code(crate::dispatch_with_peer(&request, &state, Some(issuer)).await)?,
                    "AccessDenied"
                );
            }
            assert!(state.grants.lock().await.is_empty());
            let ResponseEnvelope::Success(prepared) =
                crate::dispatch_with_peer(&prepare, &state, Some(issuer)).await
            else {
                return Err("live child handoff was rejected".into());
            };
            assert_eq!(prepared.payload["ttl_seconds"], 60);
            let mut resolve = resolve_request(&fixture);
            resolve.grant_id = prepared.payload["grant_id"].as_str().map(str::to_owned);
            resolve.binding = Some(binding);
            let request = RequestEnvelope::new(
                "child-read",
                AgentMethod::ResolveReference,
                serde_json::to_value(resolve)?,
            );
            let denied = crate::dispatch_with_peer(&request, &state, Some(issuer)).await;
            assert!(!serde_json::to_string(&denied)?.contains(&fixture.expected_value));
            assert_eq!(error_code(denied)?, "GrantRequired");
            let value =
                resolve_payload(crate::dispatch_with_peer(&request, &state, Some(delegate)).await)?;
            assert_eq!(value.value, fixture.expected_value);

            let revoke = RequestEnvelope::new(
                "parent-revoke",
                AgentMethod::RevokeGrant,
                json!({"grant_id": prepared.payload["grant_id"]}),
            );
            let reconnected = crate::PeerIdentity::new(state.daemon_uid, issuer.pid, 3);
            assert!(matches!(
                crate::dispatch_with_peer(&revoke, &state, Some(reconnected)).await,
                ResponseEnvelope::Success(_)
            ));
            assert!(state.grants.lock().await.is_empty());
            Ok(())
        }
        .await;
        drop(child.stdin.take());
        assert!(child.wait()?.success());
        result
    }

    #[tokio::test]
    async fn resolve_refuses_expired_secret_before_decryption()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let store = Store::open(&fixture.store_path)?;
        store.set_secret_expiry_policy(
            SECRET_ID,
            locket_store::SecretExpiryPolicy { expires_at: Some(5), rotate_after_days: None },
            2,
        )?;
        let state = unlocked_state(&fixture).await?;
        let request = RequestEnvelope::new(
            "expired",
            AgentMethod::ResolveReference,
            serde_json::to_value(resolve_request(&fixture))?,
        );
        let response = handle_resolve(&request, &state, 5).await;
        assert!(matches!(response, ResponseEnvelope::Error(error)
            if error.error == "MetadataInvalid" && error.message.contains("secret has expired")));
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_requires_caller_policy_name() -> Result<(), Box<dyn std::error::Error>>
    {
        let fixture = build_fixture()?;
        let state = unlocked_state(&fixture).await?;
        let mut request = resolve_request(&fixture);
        request.policy_name = None;
        let envelope = RequestEnvelope::new(
            "req-missing-policy-name",
            AgentMethod::ResolveReference,
            serde_json::to_value(request)?,
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        assert_eq!(error_code(response)?, "ProtocolError");
        Ok(())
    }

    #[tokio::test]
    async fn resolve_requires_explicit_project_profile_policy_and_store_selectors()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let state = unlocked_state(&fixture).await?;
        let valid = serde_json::to_value(resolve_request(&fixture))?;
        for field in ["project_id", "profile_id", "policy_name", "store_path"] {
            let mut payload = valid.clone();
            payload.as_object_mut().ok_or("expected request object")?.remove(field);
            let request =
                RequestEnvelope::new("missing-selector", AgentMethod::ResolveReference, payload);
            let response = handle_resolve(&request, &state, 1).await;
            assert!(matches!(response, ResponseEnvelope::Error(error)
                if error.error == "ProtocolError" && error.message.contains(field)));
        }
        assert_eq!(resolve_audit_metadata(&fixture)?, Vec::<serde_json::Value>::new());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_returns_policy_not_found_for_unknown_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let state = unlocked_state(&fixture).await?;
        let mut request = resolve_request(&fixture);
        request.policy_name = Some("missing-policy".to_owned());
        let envelope = RequestEnvelope::new(
            "req-missing-policy",
            AgentMethod::ResolveReference,
            serde_json::to_value(request)?,
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        assert_eq!(error_code(response)?, "PolicyNotFound");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_denies_secret_not_allowed_by_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let mut store = Store::open(&fixture.store_path)?;
        insert_policy_index(
            &mut store,
            fixture.directory.path(),
            "deny-database",
            &["OTHER_SECRET"],
        )?;
        let state = unlocked_state_for_policy(&fixture, "deny-database").await?;
        let mut request = resolve_request(&fixture);
        request.policy_name = Some("deny-database".to_owned());
        let envelope = RequestEnvelope::new(
            "req-policy-denied",
            AgentMethod::ResolveReference,
            serde_json::to_value(request)?,
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        assert_eq!(error_code(response)?, "AccessDenied");
        let audits = resolve_audit_metadata(&fixture)?;
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0]["status"], "FAILURE");
        assert_eq!(audits[0]["failure_reason"], "AccessDenied");
        assert_eq!(audits[0]["exit_code"], LocketError::AccessDenied.exit_code());
        assert_eq!(audits[0]["policy"], "deny-database");
        assert_eq!(audits[0]["secret_name"], SECRET_NAME);
        assert!(audits[0].get("value").is_none());
        Ok(())
    }

    async fn issue_reference_grant(
        state: &AgentSocketState,
        method: AgentMethod,
        binding: &GrantBinding,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let mut payload = json!({
            "project_id": PROJECT_ID, "profile_id": PROFILE_ID,
            "action": "ResolveReference", "ttl_seconds": 30, "binding": binding,
        });
        if method == AgentMethod::PrepareExec {
            payload["policy_name"] = json!(POLICY_NAME);
        }
        if method == AgentMethod::RequestGrantBatch {
            payload = json!({"grants": [payload]});
        }
        let request = RequestEnvelope::new("issue", method, payload);
        let result = crate::tests::dispatch_as_current_process(&request, state).await;
        let ResponseEnvelope::Success(success) = result else {
            return Err(format!("fixture grant was denied: {result:?}").into());
        };
        let grant = if method == AgentMethod::RequestGrantBatch {
            &success.payload["grants"][0]
        } else {
            &success.payload
        };
        assert!(grant.get("policy_revision").is_none());
        Ok(grant["grant_id"].as_str().ok_or("fixture grant_id missing")?.to_owned())
    }

    #[tokio::test]
    async fn reference_grants_require_confirmation_after_profile_becomes_dangerous()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let state = unlocked_state(&fixture).await?;
        let request = RequestEnvelope::new(
            "resolve-dangerous-profile",
            AgentMethod::ResolveReference,
            serde_json::to_value(resolve_request(&fixture))?,
        );
        let store = Store::open(&fixture.store_path)?;
        assert!(store.set_profile_dangerous(PROJECT_ID, PROFILE_NAME, true)?);
        assert_eq!(error_code(handle_resolve(&request, &state, 1).await)?, "ConfirmationFailed");
        let audits = resolve_audit_metadata(&fixture)?;
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0]["status"], "FAILURE");
        Ok(())
    }

    #[tokio::test]
    async fn reference_grants_require_reissue_after_policy_reapproval()
    -> Result<(), Box<dyn std::error::Error>> {
        for method in
            [AgentMethod::RequestGrant, AgentMethod::RequestGrantBatch, AgentMethod::PrepareExec]
        {
            let fixture = build_fixture()?;
            let state = unlocked_state(&fixture)
                .await?
                .with_canonical_store_path(fixture.store_path.clone());
            let root = fixture.directory.path().canonicalize()?;
            let binding =
                crate::tests::test_process_binding().with_execution(POLICY_NAME, root.clone());
            let mut reference = resolve_request(&fixture);
            reference.binding = Some(binding.clone());
            reference.grant_id = Some(issue_reference_grant(&state, method, &binding).await?);
            let request =
                |reference: &ResolveRequest| -> Result<RequestEnvelope, serde_json::Error> {
                    Ok(RequestEnvelope::new(
                        "resolve",
                        AgentMethod::ResolveReference,
                        serde_json::to_value(reference)?,
                    ))
                };
            assert!(matches!(
                crate::tests::dispatch_as_current_process(&request(&reference)?, &state).await,
                ResponseEnvelope::Success(_)
            ));

            let source = std::fs::read_to_string(root.join("locket.toml"))?;
            let mut document: toml::Value = toml::from_str(&source)?;
            document["commands"][POLICY_NAME]
                .as_table_mut()
                .ok_or("fixture command is not a table")?
                .insert("ttl".into(), toml::Value::String("30s".into()));
            crate::prepare_exec::install_approved_policy_fixture(
                &mut Store::open(&fixture.store_path)?,
                &root,
                &toml::to_string(&document)?,
            )?;
            let rejection =
                crate::tests::dispatch_as_current_process(&request(&reference)?, &state).await;
            assert!(
                matches!(rejection, ResponseEnvelope::Error(error)
                if error.error == "GrantRequired" && error.message.contains("policy approval changed")),
                "{method:?} grant should require reissue"
            );

            reference.grant_id = Some(issue_reference_grant(&state, method, &binding).await?);
            assert!(matches!(
                crate::tests::dispatch_as_current_process(&request(&reference)?, &state).await,
                ResponseEnvelope::Success(_)
            ));
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_honors_pinned_current_version() -> Result<(), Box<dyn std::error::Error>>
    {
        let fixture = build_fixture()?;
        let version_two_value = "resolved test value v2";
        let mut store = Store::open(&fixture.store_path)?;
        rotate_encrypted_secret(
            &mut store,
            2,
            version_two_value,
            Some(5),
            &fixture.profile_secret_key,
            &fixture.profile_fingerprint_key,
        )?;

        let unpinned = resolve_with_fixture(&fixture, "lk://dev/DATABASE_URL", 1).await?;
        let unpinned = resolve_payload(unpinned)?;
        assert_eq!(unpinned.version, 2);
        assert_eq!(unpinned.value, version_two_value);

        let pinned = resolve_with_fixture(&fixture, "lk://dev/DATABASE_URL@v2", 1).await?;
        let pinned = resolve_payload(pinned)?;
        assert_eq!(pinned.version, 2);
        assert_eq!(pinned.value, version_two_value);
        let grace =
            resolve_payload(resolve_with_fixture(&fixture, "lk://dev/DATABASE_URL@v1", 4).await?)?;
        assert_eq!(grace.value, fixture.expected_value);
        let denied = resolve_with_fixture(&fixture, "lk://dev/DATABASE_URL@v1", 5).await?;
        assert!(!serde_json::to_string(&denied)?.contains(&fixture.expected_value));
        assert_eq!(error_code(denied)?, "SecretVersionExpired");
        let audit = resolve_audit_metadata(&fixture)?;
        assert_eq!(audit[2]["grace_until"], 5);
        assert_eq!(audit[3]["failure_reason"], "SecretVersionExpired");

        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_pinned_missing_version_does_not_fallback()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let response = resolve_with_fixture(&fixture, "lk://dev/DATABASE_URL@v99", 1).await?;

        assert_eq!(error_code(response)?, "SecretNotFound");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_accepts_prepare_exec_grant_id_returned_by_handle_prepare_exec()
    -> Result<(), Box<dyn std::error::Error>> {
        // The trusted CLI execution path receives a `PrepareExec`
        // grant_id on the `PrepareExecResponse`; the follow-up
        // `ResolveReference` call must accept that umbrella grant
        // without a separate `RequestGrant(ResolveReference)`.
        use crate::prepare_exec::{PrepareExecRequest, PrepareExecResponse, handle_prepare_exec};

        let fixture = build_fixture()?;
        let source = std::fs::read_to_string(fixture.directory.path().join("locket.toml"))?;
        crate::prepare_exec::install_approved_policy_fixture(
            &mut Store::open(&fixture.store_path)?,
            fixture.directory.path(),
            &source,
        )?;
        let state = AgentSocketState::locked("test-version")
            .with_canonical_store_path(fixture.store_path.clone());
        // Mirror the `unlocked_state` helper but skip pre-seeding the
        // `ResolveReference` grant — we want the only live grant to be
        // the one minted by `handle_prepare_exec`.
        state.unlock_cache.lock().await.insert(
            PROJECT_ID.to_owned(),
            UnlockEntry::new(
                fixture.master_key.to_vec(),
                0,
                Duration::from_secs(60),
                UnlockMethod::Passphrase,
            ),
        );

        let binding = crate::tests::test_process_binding();
        let prepare_request = PrepareExecRequest {
            policy_name: POLICY_NAME.to_owned(),
            profile_id: PROFILE_ID.to_owned(),
            project_id: PROJECT_ID.to_owned(),
            confirm_dangerous: false,
            binding: Some(binding.clone()),
        };
        let prepare_envelope = RequestEnvelope::new(
            "req-prepare-resolve",
            AgentMethod::PrepareExec,
            serde_json::to_value(&prepare_request)?,
        );
        let prepare_response =
            handle_prepare_exec(&prepare_envelope, &state, 1, Some(binding.pid)).await;
        let ResponseEnvelope::Success(prepare_success) = prepare_response else {
            return Err("PrepareExec must succeed for the test fixture".into());
        };
        let prepare_decoded: PrepareExecResponse = serde_json::from_value(prepare_success.payload)?;
        assert!(
            prepare_decoded.grant_id.starts_with("lk_grant_"),
            "expected lk_grant_-prefixed grant_id, got {}",
            prepare_decoded.grant_id
        );
        // Only the umbrella PrepareExec grant exists at this point;
        // there is no separately-requested ResolveReference grant.
        assert_eq!(state.grants.lock().await.len(), 1);

        let mut resolve_req = resolve_request(&fixture);
        resolve_req.binding = Some(binding);
        resolve_req.grant_id = Some(prepare_decoded.grant_id.clone());
        let resolve_envelope = RequestEnvelope::new(
            "req-resolve-with-prepare-grant",
            AgentMethod::ResolveReference,
            serde_json::to_value(resolve_req)?,
        );
        let resolve_response = handle_resolve(&resolve_envelope, &state, 2).await;
        let payload = resolve_payload(resolve_response)?;
        assert_eq!(payload.value, fixture.expected_value);
        assert_eq!(payload.profile_id, PROFILE_ID);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_denies_profile_outside_live_grant()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let store = Store::open(&fixture.store_path)?;
        store.insert_profile_if_absent("lk_prof_prod", PROJECT_ID, "prod", false, 1)?;
        let source = format!(
            "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='prod'\n[commands.{POLICY_NAME}]\nargv=['pnpm','deploy']\nrequired_secrets=['{SECRET_NAME}']\n"
        );
        install_source_policy(&fixture, &source, &[SECRET_NAME])?;
        let state = unlocked_state(&fixture).await?;
        let mut request = resolve_request(&fixture);
        request.reference = "lk://prod/DATABASE_URL".to_owned();
        let envelope = RequestEnvelope::new(
            "req-profile-denied",
            AgentMethod::ResolveReference,
            serde_json::to_value(request)?,
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        assert_eq!(error_code(response)?, "AccessDenied");
        let audits = resolve_audit_metadata(&fixture)?;
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0]["status"], "FAILURE");
        assert_eq!(audits[0]["failure_reason"], "AccessDenied");
        assert_eq!(audits[0]["profile_name"], "prod");
        assert!(audits[0].get("value").is_none());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_uses_precedence_unless_source_is_explicit()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let machine_value = "resolved machine-local test value";
        let mut store = Store::open(&fixture.store_path)?;
        insert_encrypted_secret(
            &mut store,
            "lk_sec_resolve_machine",
            "machine-local",
            &fixture.profile_secret_key,
            &fixture.profile_fingerprint_key,
            machine_value,
        )?;

        let implicit = resolve_with_fixture(&fixture, "lk://dev/DATABASE_URL", 1).await?;
        assert_eq!(resolve_payload(implicit)?.value, machine_value);

        let explicit =
            resolve_with_fixture(&fixture, "lk://dev/DATABASE_URL?source=user-local", 1).await?;
        assert_eq!(resolve_payload(explicit)?.value, fixture.expected_value);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_requires_unlock_after_grant() -> Result<(), Box<dyn std::error::Error>>
    {
        let fixture = build_fixture()?;
        let state = AgentSocketState::locked("test-version");
        state.grants.lock().await.insert_policy_grant_for_tests(
            test_grant_record(i128::MAX),
            fixture_policy_revision(&fixture, POLICY_NAME)?,
        );
        let envelope = RequestEnvelope::new(
            "req-locked",
            AgentMethod::ResolveReference,
            serde_json::to_value(resolve_request(&fixture))?,
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        let ResponseEnvelope::Error(error) = response else {
            return Err("expected unlock-required error".into());
        };
        assert_eq!(error.error, "UnlockRequired");

        let degraded_log = fixture
            .store_path
            .parent()
            .ok_or("store path should have parent")?
            .join(locket_platform::DEGRADED_AUDIT_LOG_FILENAME);
        let body = std::fs::read_to_string(&degraded_log)?;
        let row: serde_json::Value =
            serde_json::from_str(body.lines().next().ok_or("expected degraded audit row")?)?;
        assert_eq!(row["action"], "RESOLVE_REFERENCE");
        assert_eq!(row["status"], "DENIED_LOCKED");
        assert_eq!(row["command"], "agent.ResolveReference");
        assert_eq!(row["project_id"], PROJECT_ID);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_rejects_invalid_lk_reference() {
        let state = AgentSocketState::locked("test-version");
        let envelope = RequestEnvelope::new(
            "req-invalid",
            AgentMethod::ResolveReference,
            json!({ "reference": "not-a-reference" }),
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        let ResponseEnvelope::Error(error) = response else {
            panic!("expected error envelope");
        };
        assert_eq!(error.error, "InvalidReference");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_rejects_missing_profile() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let source = format!(
            "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='missing'\n[commands.{POLICY_NAME}]\nargv=['pnpm','deploy']\nrequired_secrets=['{SECRET_NAME}']\n"
        );
        install_source_policy(&fixture, &source, &[SECRET_NAME])?;
        let response = resolve_with_fixture(&fixture, "lk://missing/DATABASE_URL", 1).await?;

        assert_eq!(error_code(response)?, "ProfileNotFound");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_rejects_missing_secret() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let mut store = Store::open(&fixture.store_path)?;
        insert_policy_index(
            &mut store,
            fixture.directory.path(),
            "allow-missing",
            &["MISSING_KEY"],
        )?;
        let state = unlocked_state_for_policy(&fixture, "allow-missing").await?;
        let mut request = resolve_request(&fixture);
        request.reference = "lk://dev/MISSING_KEY".to_owned();
        request.policy_name = Some("allow-missing".to_owned());
        let envelope = RequestEnvelope::new(
            "req-missing-secret",
            AgentMethod::ResolveReference,
            serde_json::to_value(request)?,
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        assert_eq!(error_code(response)?, "SecretNotFound");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_rejects_deleted_secret() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let store = Store::open(&fixture.store_path)?;
        store
            .connection()
            .execute("UPDATE secrets SET state = 'deleted' WHERE id = ?1", [&SECRET_ID])?;
        let response =
            resolve_with_fixture(&fixture, "lk://dev/DATABASE_URL?source=user-local", 1).await?;

        assert_eq!(error_code(response)?, "SecretDeleted");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_rejects_expired_secret_version()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let store = Store::open(&fixture.store_path)?;
        store.connection().execute(
            "UPDATE secret_versions SET state = 'deprecated', grace_until = 0 WHERE secret_id = ?1 AND version = 1",
            [&SECRET_ID],
        )?;
        let response = resolve_with_fixture(&fixture, "lk://dev/DATABASE_URL@v1", 1).await?;

        assert_eq!(error_code(response)?, "SecretVersionExpired");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_resolve_maps_store_open_failure_to_corrupt_db()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = build_fixture()?;
        let state = unlocked_state(&fixture).await?;
        let mut request = resolve_request(&fixture);
        request.store_path = Some(
            fixture
                .store_path
                .parent()
                .ok_or("fixture store path missing parent")?
                .display()
                .to_string(),
        );
        let envelope = RequestEnvelope::new(
            "req-corrupt",
            AgentMethod::ResolveReference,
            serde_json::to_value(request)?,
        );

        let response = handle_resolve(&envelope, &state, 1).await;
        assert_eq!(error_code(response)?, "CorruptDb");
        Ok(())
    }
}
