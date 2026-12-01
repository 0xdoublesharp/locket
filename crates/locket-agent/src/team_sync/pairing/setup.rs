use std::{path::Path, sync::Arc};

use ed25519_dalek::SigningKey;
use locket_core::{
    DeviceId, MemberId, TeamId,
    team_join::{Code, DeliveryHint, GrantedProfile, display_name},
};
use locket_crypto::{KeyBytes, KeyPurpose, generate_key};
use locket_platform::{
    LocalDevicePrivateKeyStorage, MasterKeyStore, MemoryMasterKeyStore,
    WrappedLocalFileDevicePrivateKeyStorage,
};
use locket_store::{AuditWrite, DeviceRecord, Store, TeamRecord};
use x25519_dalek::{PublicKey, StaticSecret};

use super::super::{Result, identity, load_key, nanos, reject, snapshot, transport};
use super::{confirmed_folder, create_invite, delivery};

/// Reports whether the local device is eligible to invite teammates to `project`.
///
/// # Errors
/// Returns an error if team, device, or trust-anchor metadata cannot be read.
pub fn can_invite(store: &Store, project: &str) -> Result<bool> {
    let Some(team) = store.get_team_by_project(project)? else {
        return Ok(snapshot::anchor(store, project)?.is_none());
    };
    let Some(device) = store.get_active_local_device(project)? else {
        return Ok(false);
    };
    let owner = store
        .get_active_team_member_by_device(&team.id, &device.id)?
        .is_some_and(|member| member.role == "owner");
    Ok(owner
        && match snapshot::anchor(store, project)? {
            Some((id, pinned)) => id == team.id && pinned == identity(&device)?,
            None => true,
        })
}

/// Values shown in the verification prompt and checked again before writing.
#[derive(PartialEq, Eq)]
pub struct DesktopInviteContext {
    project: String,
    project_name: String,
    team_name: String,
    team_id: Option<String>,
    label: String,
    role: String,
    profiles: Vec<GrantedProfile>,
    delivery: DeliveryHint,
    folder: Option<std::path::PathBuf>,
    configure_folder: bool,
    manual: bool,
    allow_automatic_dangerous: bool,
}

/// Resolve the grant and delivery details for local user verification.
/// # Errors
/// Rejects invalid ownership, grant, or delivery settings.
pub fn prepare_desktop_invite(
    store: &Store,
    store_path: &Path,
    project: &str,
    label: &str,
    role: &str,
    profile_ids: &[locket_core::ProfileId],
    confirm_dangerous: bool,
    folder: Option<&Path>,
    manual: bool,
    allow_automatic_dangerous: bool,
) -> Result<DesktopInviteContext> {
    if !can_invite(store, project)? {
        return Err(reject("only the local team owner can invite teammates"));
    }
    let metadata = store.get_project(project)?.ok_or_else(|| reject("project missing"))?;
    let team = store.get_team_by_project(project)?;
    let display_label = display_name(label);
    if display_label.trim().is_empty() {
        return Err(reject("invalid invite label"));
    }
    let now = i64::try_from(crate::server::current_unix_nanos() / 1_000_000_000)
        .map_err(|_| reject("clock unavailable"))?;
    super::owner::check_recipient_name(
        store,
        project,
        team.as_ref().map(|team| team.id.as_str()),
        &display_label,
    )?;
    super::owner::check_pending_invite_name(store, project, &display_label, now)?;
    let mut profiles: Vec<_> = store
        .list_profiles(project)?
        .into_iter()
        .filter(|profile| profile_ids.iter().any(|id| id.as_str() == profile.id))
        .map(|profile| GrantedProfile {
            id: profile.id,
            name: profile.name,
            dangerous: profile.dangerous,
        })
        .collect();
    if profiles.len() != profile_ids.len() || profiles.is_empty() {
        return Err(reject("select distinct profiles from this project"));
    }
    if profiles.iter().any(|profile| profile.dangerous) && !confirm_dangerous {
        return Err(reject("confirm sharing dangerous profiles separately"));
    }
    profiles.sort_by(|a, b| a.id.cmp(&b.id));
    let (hint, current_folder) = delivery(store, project)?;
    let (delivery, folder, configure_folder) = match (hint, current_folder, folder) {
        (DeliveryHint::Manual, None, Some(selected)) => {
            let root = key_root(store_path)?;
            (DeliveryHint::Folder, Some(confirmed_folder(selected, store_path, root)?), true)
        }
        (hint, current, None) => (hint, current, false),
        _ => return Err(reject("The delivery backend changed. Refresh and try again.")),
    };
    let delivery =
        if manual && delivery == DeliveryHint::Folder { DeliveryHint::Manual } else { delivery };
    Ok(DesktopInviteContext {
        project: project.into(),
        project_name: metadata.name.clone(),
        team_name: team.as_ref().map_or(metadata.name, |team| team.name.clone()),
        team_id: team.map(|team| team.id),
        label: display_name(label),
        role: role.into(),
        profiles,
        delivery,
        folder,
        configure_folder,
        manual,
        allow_automatic_dangerous,
    })
}

fn format_expiry_minutes(expiry: i64) -> String {
    let hours = expiry / 60;
    let minutes = expiry % 60;
    let hour_unit = if hours == 1 { "hour" } else { "hours" };
    let minute_unit = if minutes == 1 { "minute" } else { "minutes" };
    match (hours, minutes) {
        (0, _) => format!("{minutes} {minute_unit}"),
        (_, 0) => format!("{hours} {hour_unit}"),
        _ => format!("{hours} {hour_unit} {minutes} {minute_unit}"),
    }
}

#[cfg(test)]
#[test]
fn invite_expiry_uses_hours_and_remaining_minutes() {
    for (minutes, expected) in [
        (30, "30 minutes"),
        (60, "1 hour"),
        (61, "1 hour 1 minute"),
        (90, "1 hour 30 minutes"),
        (1440, "24 hours"),
    ] {
        assert_eq!(format_expiry_minutes(minutes), expected);
    }
}

impl DesktopInviteContext {
    pub fn verification_reason(&self, expiry: i64) -> String {
        let profiles = self.profiles.iter().map(GrantedProfile::prompt_label).collect::<Vec<_>>();
        let automatic = if self.configure_folder && self.allow_automatic_dangerous {
            ", and allow future automatic delivery of dangerous profiles through this folder"
        } else {
            ""
        };
        let expiry = format_expiry_minutes(expiry);
        format!(
            "invite {} to Locket project {} (team {}) as {} with profiles {} (code expires in {expiry}){automatic}",
            self.label,
            display_name(&self.project_name),
            display_name(&self.team_name),
            self.role,
            profiles.join(", ")
        )
    }

    /// Create the invite after local user verification and a fresh scope check.
    /// # Errors
    /// Rejects changed invite details or failed identity, transport, and invite writes.
    pub fn issue(
        self,
        store: &mut Store,
        store_path: &Path,
        master: &KeyBytes,
        expires: i64,
        now: i64,
        recheck: impl FnOnce(&Store) -> Result<Self>,
    ) -> Result<(Code, String)> {
        let root = key_root(store_path)?;
        let project = self.project.clone();
        let timestamp = nanos(now)?;
        let mut new_device = None;
        let result = store.with_atomic_write(|store| {
            let project = &project;
            if recheck(store)? != self {
                return Err(reject(
                    "Invite details changed during verification. Review them and try again.",
                ));
            }
            let device = if let Some(device) = store.get_active_local_device(project)? {
                device
            } else {
                let device = create_local_device(store, project, root, master, timestamp)?;
                new_device = Some(device.clone());
                device
            };
            if self.team_id.is_none() {
                let team = TeamRecord {
                    id: TeamId::generate()
                        .map_err(|_| reject("team ID unavailable"))?
                        .into_string(),
                    project_id: project.clone(),
                    name: self.team_name,
                    created_at: timestamp,
                    updated_at: timestamp,
                };
                let member = MemberId::generate().map_err(|_| reject("member ID unavailable"))?;
                store.insert_team(&team)?;
                store.insert_team_member(
                    member.as_str(),
                    &team.id,
                    Some(&device.id),
                    &device.name,
                    "owner",
                    timestamp,
                )?;
                audit_team_init(store, &team, master)?;
            }
            super::super::initialize_owner(store, project, &identity(&device)?, now)?;
            if let Some(folder) = self.folder.as_deref().filter(|_| self.configure_folder) {
                transport::configure_join_folder(
                    store,
                    project,
                    folder,
                    root,
                    self.allow_automatic_dangerous,
                )?;
            }
            let code = create_invite(
                store,
                project,
                master,
                &self.label,
                &self.role,
                self.profiles,
                self.delivery,
                self.manual,
                root,
                expires,
                now,
            )?;
            let encoded = code.encode()?;
            Ok((code, encoded))
        });
        if result.is_err()
            && let Some(device) = new_device
            && let Ok(storage) = device_storage(&project, root, master)
        {
            let _ = storage.delete(&device.id);
            let _ = storage.for_signing().delete(&device.fingerprint);
        }
        result
    }

    pub fn label(&self) -> &str {
        &self.label
    }
}

fn audit_team_init(store: &mut Store, team: &TeamRecord, master: &KeyBytes) -> Result<()> {
    let key = load_key(store, &team.project_id, None, KeyPurpose::Audit, master)?;
    store.append_audit(
        key.as_ref(),
        &AuditWrite {
            project_id: &team.project_id,
            profile_id: None,
            action: "TEAM_INIT",
            status: "SUCCESS",
            secret_name: None,
            command: Some("team init"),
            metadata_json: &serde_json::json!({
                "schema_version": 1,
                "action": "TEAM_INIT",
                "status": "SUCCESS",
                "command": "team init",
                "project_id": team.project_id,
                "team_id": team.id,
                "team_name": team.name,
            }),
            timestamp: team.created_at,
        },
    )?;
    Ok(())
}

fn key_root(store_path: &Path) -> Result<&Path> {
    store_path.parent().ok_or_else(|| reject("local device key directory unavailable"))
}

fn device_storage(
    project: &str,
    root: &Path,
    master: &KeyBytes,
) -> Result<WrappedLocalFileDevicePrivateKeyStorage> {
    let keys = Arc::new(MemoryMasterKeyStore::default());
    keys.store_master_key(project, master)?;
    Ok(WrappedLocalFileDevicePrivateKeyStorage::new(root, project, keys))
}

fn create_local_device(
    store: &Store,
    project: &str,
    root: &Path,
    master: &KeyBytes,
    timestamp: i64,
) -> Result<DeviceRecord> {
    let id = DeviceId::generate().map_err(|_| reject("device ID unavailable"))?.into_string();
    let signing = generate_key()?;
    let sealing = generate_key()?;
    let public = locket_core::team_package::DeviceIdentity::new(
        id.clone(),
        SigningKey::from_bytes(&signing).verifying_key().to_bytes(),
        PublicKey::from(&StaticSecret::from(*sealing)).to_bytes(),
    );
    let name = locket_platform::local_hostname()
        .map(|hostname| display_name(&hostname))
        .filter(|hostname| !hostname.trim().is_empty())
        .unwrap_or_else(|| "local-device".into());
    let record = DeviceRecord {
        id,
        project_id: project.into(),
        member_id: None,
        label: name.clone(),
        name,
        signing_public_key: public.signing_key.to_vec(),
        sealing_public_key: public.sealing_key.to_vec(),
        safety_words: locket_core::safety_words_from_fingerprint_hex(&public.fingerprint)
            .into_iter()
            .map(str::to_owned)
            .collect(),
        fingerprint: public.fingerprint,
        local: true,
        created_at: timestamp,
        last_seen_at: Some(timestamp),
        revoked_at: None,
    };
    store.insert_device(&record)?;
    let storage = device_storage(project, root, master)?;
    storage.store(&record.id, &sealing)?;
    if let Err(error) = storage.clone().for_signing().store(&record.fingerprint, &signing) {
        let _ = storage.delete(&record.id);
        return Err(error.into());
    }
    Ok(record)
}
