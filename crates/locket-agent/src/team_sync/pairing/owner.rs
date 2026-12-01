use std::path::Path;
use std::sync::Arc;

use ed25519_dalek::SigningKey;
use locket_core::team_join::{
    Body, Code, Context, Decision, DeliveryHint, GrantedProfile, Hash, InviteId, Message, Names,
    OwnerReject, Request, Reveal, display_name, phrase, random,
};
use locket_core::team_package::{DeviceIdentity, JoinProvenance};
use locket_crypto::{KeyBytes, unwrap_dek_v1, wrap_dek_v1};
use locket_platform::{
    LocalDevicePrivateKeyStorage, MasterKeyStore, MemoryMasterKeyStore,
    WrappedLocalFileDevicePrivateKeyStorage,
};
use locket_store::{JoinInviteRecord, Store};
use rusqlite::{OptionalExtension, params};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::super::{CommitAuthorization, Result, reject, snapshot};
use super::{audit, delivery, exchange, id_text};

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct InviteReview {
    pub phrase: String,
    #[serde(default)]
    pub teammate: String,
    #[serde(default)]
    pub device_fingerprint: String,
    pub project: String,
    pub team: String,
    pub role: String,
    pub profiles: Vec<GrantedProfile>,
}

#[derive(Debug, Deserialize, Serialize)]
pub struct InviteSummary {
    pub id: String,
    pub label: String,
    pub state: String,
    pub expires: i64,
    pub manual: bool,
    pub approved: bool,
    pub fingerprint: Option<String>,
    pub transcript_hash: Option<Hash>,
    pub reason: Option<String>,
    pub review: Option<InviteReview>,
    pub last_error: Option<String>,
}

/// Create an invite after the caller verifies the local owner.
///
/// # Errors
/// Rejects invalid grants, time bounds, or protected-store state.
pub fn create_invite(
    store: &mut Store,
    project: &str,
    master: &KeyBytes,
    label: &str,
    role: &str,
    profiles: Vec<GrantedProfile>,
    hint: DeliveryHint,
    manual: bool,
    key_root: &Path,
    expires: i64,
    now: i64,
) -> Result<Code> {
    let key_root = key_root.canonicalize()?;
    let key_root = key_root.to_str().ok_or_else(|| reject("device key root must be UTF-8"))?;
    store.with_atomic_write(|store| {
        let (team_id, owner) = snapshot::local_owner(store, project)?;
        let ctx = Context {
            v: 1,
            project_id: project.into(),
            team_id,
            invite_id: random()?,
            owner_fingerprint: owner.fingerprint,
            expires,
            delivery_hint: hint,
            role: role.into(),
            profiles,
        };
        check_grant(store, &ctx)?;
        let label = display_name(label);
        if label.trim().is_empty() || expires <= now {
            return Err(reject("invalid invite label or expiry"));
        }
        check_recipient_name(store, project, Some(&ctx.team_id), &label)?;
        store.expire_join_invites(project, now)?;
        check_pending_invite_name(store, project, &label, now)?;
        let nonce = Zeroizing::new(random()?);
        let code = Code::new(ctx, &nonce)?;
        let id = code.ctx.invite_id;
        store.insert_join_invite(
            project,
            &JoinInviteRecord {
                id,
                code: code.encode()?,
                label,
                device_key_root: key_root.into(),
                manual: manual || code.ctx.delivery_hint.requires_manual(),
                expires,
                status: "open".into(),
                owner_nonce: Some(wrap_dek_v1(master, &nonce, &nonce_aad(&code)?)?),
                request: None,
                sealed_names: None,
                approval: None,
                confirmation: None,
                cancellation: None,
                last_error: None,
            },
        )?;
        audit(store, project, master, "TEAM_INVITE_CREATED", &id, None, None, now)?;
        Ok(code)
    })
}

pub(super) fn check_recipient_name(
    store: &Store,
    project: &str,
    team: Option<&str>,
    label: &str,
) -> Result<()> {
    let member: bool = if let Some(team) = team {
        store.connection().query_row(
            "SELECT EXISTS(SELECT 1 FROM team_members WHERE team_id=?1 AND display_name=?2)",
            params![team, label],
            |row| row.get(0),
        )?
    } else {
        false
    };
    let device: bool = store.connection().query_row(
        "SELECT EXISTS(SELECT 1 FROM devices WHERE project_id=?1 AND name=?2 AND revoked_at IS NULL)",
        params![project, label],
        |row| row.get(0),
    )?;
    if member {
        return Err(reject("name is already used by a team member"));
    }
    if device {
        return Err(reject("name is already used by an active device"));
    }
    Ok(())
}

/// Validate that `label` is non-empty and does not collide with an existing
/// member, active device, or unexpired pending invite before prompting the owner.
///
/// # Errors
/// Rejects empty or colliding recipient names.
pub fn check_invite_label_available(
    store: &Store,
    project: &str,
    label: &str,
    now: i64,
) -> Result<()> {
    let label = display_name(label);
    if label.trim().is_empty() {
        return Err(reject("invalid invite label"));
    }
    let team = store.get_team_by_project(project)?.map(|team| team.id);
    check_recipient_name(store, project, team.as_deref(), &label)?;
    check_pending_invite_name(store, project, &label, now)
}

pub(super) fn check_pending_invite_name(
    store: &Store,
    project: &str,
    label: &str,
    now: i64,
) -> Result<()> {
    let reserved: bool = store.connection().query_row(
        "SELECT EXISTS(SELECT 1 FROM team_join_invites
         WHERE project_id=?1 AND label=?2 AND status IN ('open','bound') AND expires >= ?3)",
        params![project, label, now],
        |row| row.get(0),
    )?;
    if reserved {
        return Err(reject("name is already reserved by a pending invite"));
    }
    Ok(())
}

fn nonce_aad(code: &Code) -> Result<Vec<u8>> {
    let mut aad = b"locket-join-owner-nonce-v1\0".to_vec();
    aad.extend_from_slice(&code.ctx.hash()?);
    Ok(aad)
}

fn check_grant(store: &Store, ctx: &Context) -> Result<()> {
    let profiles = store.list_profiles(&ctx.project_id)?;
    if ctx.profiles.iter().any(|grant| {
        !profiles
            .iter()
            .any(|p| p.id == grant.id && p.name == grant.name && p.dangerous == grant.dangerous)
    }) {
        return Err(reject("invite profile scope changed; issue a new invite"));
    }
    Ok(())
}

fn owner_for(store: &Store, ctx: &Context) -> Result<DeviceIdentity> {
    let (team, owner) = snapshot::local_owner(store, &ctx.project_id)?;
    if team != ctx.team_id || owner.fingerprint != ctx.owner_fingerprint {
        return Err(reject("invite owner or team changed"));
    }
    Ok(owner)
}

pub(super) fn signer_for(
    master: &KeyBytes,
    project: &str,
    root: &Path,
    owner: &DeviceIdentity,
) -> Result<SigningKey> {
    let memory = Arc::new(MemoryMasterKeyStore::default());
    memory.store_master_key(project, master)?;
    let storage = WrappedLocalFileDevicePrivateKeyStorage::new(root.to_owned(), project, memory);
    let secret = storage.for_signing().load(&owner.fingerprint)?;
    let signer = SigningKey::from_bytes(&secret);
    if signer.verifying_key().to_bytes() != owner.signing_key {
        return Err(reject("stored signing key differs from the owner"));
    }
    Ok(signer)
}

fn invite(store: &Store, project: &str, id: &InviteId) -> Result<JoinInviteRecord> {
    store.join_invite(project, id)?.ok_or_else(|| reject("unknown team invite"))
}

fn reveal(store: &Store, row: &JoinInviteRecord, code: &Code, master: &KeyBytes) -> Result<Reveal> {
    let bytes = row.request.as_deref().ok_or_else(|| reject("invite has no bound request"))?;
    let Body::Request(request) = Message::decode(bytes)?.body else {
        return Err(reject("invalid bound request"));
    };
    let encrypted = row.owner_nonce.as_deref().ok_or_else(|| reject("invite is closed"))?;
    let nonce = unwrap_dek_v1(master, encrypted, &nonce_aad(code)?)?;
    Ok(Reveal {
        owner: owner_for(store, &code.ctx)?,
        request,
        owner_nonce: *nonce,
        sealed_names: row.sealed_names.clone().ok_or_else(|| reject("missing sealed names"))?,
    })
}

/// Reproduce the signed reveal or cancellation from durable state.
///
/// # Errors
/// Rejects an unbound or closed invite without signed cancellation.
pub fn reveal_message(
    store: &Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    signer: &SigningKey,
) -> Result<Message> {
    let row = invite(store, project, id)?;
    if let Some(bytes) = row.cancellation {
        return Ok(Message::decode(&bytes)?);
    }
    let code = Code::decode(&row.code)?;
    Ok(Message::sign(Body::Reveal(reveal(store, &row, &code, master)?), signer)?)
}

/// Read an owner-local summary and recompute the phrase when bound.
///
/// # Errors
/// Returns an error for an unknown invite or invalid owner or bound state.
pub fn inspect_invite(
    store: &Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    now: i64,
) -> Result<InviteSummary> {
    let row = invite(store, project, id)?;
    let code = Code::decode(&row.code)?;
    let mut info = InviteSummary {
        id: id_text(id),
        label: row.label.clone(),
        state: row.status.clone(),
        expires: row.expires,
        manual: row.manual,
        approved: row.approval.is_some(),
        fingerprint: None,
        transcript_hash: None,
        reason: None,
        review: None,
        last_error: row.last_error.clone(),
    };
    if now > row.expires && matches!(info.state.as_str(), "open" | "bound") {
        info.state = "expired".into();
    }
    if info.state == "bound" {
        let reveal = reveal(store, &row, &code, master)?;
        let transcript = reveal.transcript(&code, &reveal.request)?;
        let review = invite_review(
            store,
            &code.ctx,
            &transcript,
            &row.label,
            &reveal.request.device.fingerprint,
        )?;
        info.reason = Some(review.prompt_reason());
        info.review = Some(review);
        info.transcript_hash = Some(transcript);
        info.fingerprint = Some(reveal.request.device.fingerprint);
    }
    Ok(info)
}

/// List additional, verified folder requests for a bound invite.
///
/// # Errors
/// Returns an error if local invite state or the configured folder cannot be read.
pub fn other_requests(store: &Store, project: &str, id: &InviteId) -> Result<Vec<String>> {
    let row = invite(store, project, id)?;
    let (false, Some(bound)) = (row.manual, row.request.as_deref()) else {
        return Ok(Vec::new());
    };
    let Some(path) = delivery(store, project)?.1 else { return Ok(Vec::new()) };
    let code = Code::decode(&row.code)?;
    let Body::Request(bound) = Message::decode(bound)?.body else {
        return Err(reject("invalid bound request"));
    };
    Ok(exchange::requests(&path, &code.ctx)?
        .into_iter()
        .filter_map(|message| {
            if let Body::Request(request) = message.body
                && request != bound
            {
                return Some(request.device.fingerprint);
            }
            None
        })
        .collect())
}

fn invite_review(
    store: &Store,
    ctx: &Context,
    transcript: &Hash,
    teammate: &str,
    fingerprint: &str,
) -> Result<InviteReview> {
    let project = store.get_project(&ctx.project_id)?.ok_or_else(|| reject("project missing"))?;
    let team = store.get_team_by_project(&ctx.project_id)?.ok_or_else(|| reject("team missing"))?;
    Ok(InviteReview {
        phrase: phrase(transcript)?,
        teammate: display_name(teammate),
        device_fingerprint: fingerprint.to_owned(),
        project: display_name(&project.name),
        team: display_name(&team.name),
        role: ctx.role.clone(),
        profiles: ctx.profiles.clone(),
    })
}

impl InviteReview {
    fn prompt_reason(&self) -> String {
        let profiles =
            self.profiles.iter().map(GrantedProfile::prompt_label).collect::<Vec<_>>().join(", ");
        let fingerprint = self.device_fingerprint.get(..12).unwrap_or(&self.device_fingerprint);
        format!(
            "approve {} (device {fingerprint}) joining Locket project {} (team {}) as {} with profiles {profiles}; phrase {}",
            self.teammate, self.project, self.team, self.role, self.phrase
        )
    }
}

/// Consume only a correctly scoped, signed message. Invalid relay data returns false.
///
/// # Errors
/// Returns a storage, key, clock, or publication error for the local exchange.
pub fn receive(
    store: &mut Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    signer: &SigningKey,
    message: &Message,
    clock: impl Fn() -> Result<i64>,
    authorization: Option<&CommitAuthorization>,
) -> Result<bool> {
    let _guard = authorization.map(|authorize| authorize()).transpose()?;
    let accepted = store.with_atomic_write::<_, super::super::SyncError>(|store| {
        let now = clock()?;
        let row = invite(store, project, id)?;
        if now > row.expires || !matches!(row.status.as_str(), "open" | "bound") {
            return Ok(false);
        }
        let code = Code::decode(&row.code)?;
        match &message.body {
            Body::Request(request) => bind(store, &row, &code, master, request, message, now),
            Body::Confirm(decision) | Body::Reject(decision) if row.status == "bound" => {
                let reveal = reveal(store, &row, &code, master)?;
                let transcript = reveal.transcript(&code, &reveal.request)?;
                if decision != &Decision::new(&code.ctx, transcript) || message.verify(&reveal.request.device).is_err() {
                    return Ok(false);
                }
                if matches!(message.body, Body::Reject(_)) {
                    store.close_join_invite(project, id, "rejected", None)?;
                    audit(store, project, master, "TEAM_JOIN_REJECTED", id, Some(&reveal.request.device.fingerprint), Some(&transcript), now)?;
                } else {
                    store.connection().execute(
                        "UPDATE team_join_invites SET confirmation=?3 WHERE project_id=?1 AND invite_id=?2 AND confirmation IS NULL",
                        params![project, id, message.encode()?],
                    )?;
                }
                Ok(true)
            }
            _ => Ok(false),
        }
    })?;
    if accepted {
        finalize(store, project, id, master, signer, clock)?;
    }
    Ok(accepted)
}

fn bind(
    store: &mut Store,
    row: &JoinInviteRecord,
    code: &Code,
    master: &KeyBytes,
    request: &Request,
    message: &Message,
    now: i64,
) -> Result<bool> {
    let ctx = &code.ctx;
    if !request.matches(ctx)?
        || message.verify(&request.device).is_err()
        || request.device.fingerprint == ctx.owner_fingerprint
        || store.bundle_recipient_is_denied(&ctx.project_id, &request.device.sealing_key)?
    {
        return Ok(false);
    }
    let owner = owner_for(store, ctx)?;
    if row.status == "bound" {
        return Ok(row.request.as_deref() == Some(message.encode()?.as_slice()));
    }
    let project = store.get_project(&ctx.project_id)?.ok_or_else(|| reject("project missing"))?;
    let team = store.get_team_by_project(&ctx.project_id)?.ok_or_else(|| reject("team missing"))?;
    let local = store
        .find_device(&ctx.project_id, &owner.id)?
        .ok_or_else(|| reject("owner device missing"))?;
    let raw_owner_label = if !local.label.trim().is_empty() {
        local.label.as_str()
    } else if !local.name.trim().is_empty() {
        local.name.as_str()
    } else {
        "owner"
    };
    let names = Names {
        owner_label: display_name(raw_owner_label),
        team_name: display_name(&team.name),
        project_name: display_name(&project.name),
    };
    let Ok(sealed_names) = names.seal(&request.device) else {
        return Ok(false);
    };
    if !store.bind_join_invite(
        &ctx.project_id,
        &ctx.invite_id,
        now,
        &message.encode()?,
        &sealed_names,
    )? {
        return Ok(false);
    }
    audit(
        store,
        &ctx.project_id,
        master,
        "TEAM_JOIN_REQUESTED",
        &ctx.invite_id,
        Some(&request.device.fingerprint),
        None,
        now,
    )?;
    Ok(true)
}

/// The RPC calls this only after the OS has verified the user for the recomputed reason.
pub fn approve(
    store: &mut Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    transcript: &Hash,
    clock: impl Fn() -> Result<i64>,
    authorization: Option<&CommitAuthorization>,
) -> Result<()> {
    let _guard = authorization.map(|authorize| authorize()).transpose()?;
    let signer = store.with_atomic_write::<_, super::super::SyncError>(|store| {
        let now = clock()?;
        let row = invite(store, project, id)?;
        if row.status != "bound" || now > row.expires {
            return Err(reject("invite closed before approval"));
        }
        let code = Code::decode(&row.code)?;
        let reveal = reveal(store, &row, &code, master)?;
        if &reveal.transcript(&code, &reveal.request)? != transcript {
            return Err(reject("pairing transcript changed"));
        }
        check_grant(store, &code.ctx)?;
        let signer = signer_for(master, project, Path::new(&row.device_key_root), &reveal.owner)?;
        if row.approval.is_none() {
            store.connection().execute(
                "UPDATE team_join_invites SET approval=?3 WHERE project_id=?1 AND invite_id=?2",
                params![project, id, transcript],
            )?;
            audit(
                store,
                project,
                master,
                "TEAM_JOIN_APPROVED",
                id,
                Some(&reveal.request.device.fingerprint),
                Some(transcript),
                now,
            )?;
        }
        Ok(signer)
    })?;
    finalize(store, project, id, master, &signer, clock)?;
    Ok(())
}

fn finalize(
    store: &mut Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    signer: &SigningKey,
    clock: impl Fn() -> Result<i64>,
) -> Result<bool> {
    let result: Result<bool> = store.with_atomic_write(|store| {
        let now = clock()?;
        let row = invite(store, project, id)?;
        let (Some(approval), Some(confirmation)) = (row.approval, row.confirmation.as_deref()) else {
            return Ok(false);
        };
        if row.status != "bound" || now > row.expires {
            return Ok(false);
        }
        let code = Code::decode(&row.code)?;
        let reveal = reveal(store, &row, &code, master)?;
        let device = &reveal.request.device;
        let transcript = reveal.transcript(&code, &reveal.request)?;
        let message = Message::decode(confirmation)?;
        if transcript != approval || message.body != Body::Confirm(Decision::new(&code.ctx, transcript))
            || message.verify(device).is_err() {
            return Ok(false);
        }
        check_grant(store, &code.ctx)?;
        if store.bundle_recipient_is_denied(project, &device.sealing_key)? {
            return Err(reject("recipient was revoked"));
        }
        check_recipient_name(store, project, Some(&code.ctx.team_id), &row.label)?;
        let profiles: Vec<_> = code.ctx.profiles.iter().map(|p| p.id.clone()).collect();
        let now = clock()?;
        if now > row.expires {
            return Ok(false);
        }
        snapshot::insert_recipient(store, project, &code.ctx.team_id, device, &row.label, &code.ctx.role, &profiles, now)?;
        let provenance = JoinProvenance { invite_id: *id, transcript_hash: transcript, finalized_at: now };
        store.connection().execute(
            "INSERT INTO team_join_provenance(project_id,recipient,provenance_json) VALUES (?1,?2,?3)",
            params![project, device.fingerprint, serde_json::to_string(&provenance)?],
        )?;
        if !store.close_join_invite(project, id, "used", None)? {
            return Err(reject("invite changed during finalization"));
        }
        if snapshot::publish(store, project, master, signer, now)? == 0 {
            return Err(reject("pairing did not queue its first package"));
        }
        audit(store, project, master, "TEAM_JOIN_FINALIZED", id, Some(&device.fingerprint), Some(&transcript), now)?;
        Ok(true)
    });
    result.map_err(|error| {
        let message =
            format!("finalization failed; will retry while the invite is active: {error}");
        // The failed transaction has rolled back membership, provenance and outbox writes.
        let _ = store.set_join_invite_error(project, id, Some(&message));
        reject(&message)
    })
}

/// Sign an owner cancellation and scrub its pending pairing secrets.
///
/// # Errors
/// Rejects closed invites, changed owner trust, or invalid signing keys.
pub fn reject_invite(
    store: &mut Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    signer: &SigningKey,
    revoke: bool,
    now: i64,
) -> Result<Message> {
    store.with_atomic_write(|store| {
        let row = invite(store, project, id)?;
        if let Some(bytes) = row.cancellation {
            return Ok(Message::decode(&bytes)?);
        }
        let code = Code::decode(&row.code)?;
        let owner = owner_for(store, &code.ctx)?;
        let body = OwnerReject::new(&code.ctx, owner)?;
        let msg = Message::sign(Body::OwnerReject(body), signer)?;
        if !store.close_join_invite(
            project,
            id,
            if revoke { "revoked" } else { "rejected" },
            Some(&msg.encode()?),
        )? {
            return Err(reject("invite is already closed"));
        }
        audit(store, project, master, "TEAM_JOIN_REJECTED", id, None, row.approval.as_ref(), now)?;
        Ok(msg)
    })
}

pub fn cancel_at(
    store: &mut Store,
    project: &str,
    id: &InviteId,
    master: &KeyBytes,
    revoke: bool,
    now: i64,
    authorization: &CommitAuthorization,
) -> Result<Option<String>> {
    let row = invite(store, project, id)?;
    if row.expires < now
        || (row.cancellation.is_none()
            && if revoke { row.status != "open" } else { row.status != "bound" })
    {
        return Err(reject("invite is no longer available for this action"));
    }
    let code = Code::decode(&row.code)?;
    let owner = owner_for(store, &code.ctx)?;
    let signer = signer_for(master, project, Path::new(&row.device_key_root), &owner)?;
    let _guard = authorization()?;
    let message = reject_invite(store, project, id, master, &signer, revoke, now)?;
    if row.manual { Ok(Some(message.paste_block()?)) } else { Ok(None) }
}

/// Advance open exchanges and clean up terminal folder messages.
///
/// # Errors
/// Returns an error when protected keys, storage, or delivery cannot be accessed.
pub fn poll_owner(
    store: &mut Store,
    project: &str,
    master: &KeyBytes,
    clock: impl Fn() -> Result<i64> + Copy,
    authorization: Option<&CommitAuthorization>,
) -> Result<()> {
    let now = clock()?;
    let mut rows = store.join_invites(project)?;
    if rows.is_empty() {
        return Ok(());
    }
    if rows.iter().any(|row| row.expires < now && matches!(row.status.as_str(), "open" | "bound")) {
        let _guard = authorization.map(|authorize| authorize()).transpose()?;
        store.expire_join_invites(project, now)?;
        rows = store.join_invites(project)?;
    }
    let folder = delivery(store, project)?.1;
    let folder_presence = folder.as_deref().map(exchange::scan_folder_presence);
    let owner = match snapshot::local_owner(store, project) {
        Ok(owner) => Some(owner),
        Err(super::super::SyncError::Rejected(_)) => None,
        Err(error) => return Err(error),
    };
    let mut recording_error = Ok(());
    for row in rows {
        let presence = folder_presence.as_ref().and_then(|res| res.as_ref().ok());
        let result = poll_invite(
            store,
            project,
            master,
            &row,
            owner.as_ref(),
            folder.as_deref(),
            presence,
            clock,
            authorization,
        );
        let current = invite(store, project, &row.id)?;
        if current.status == "used" {
            // The folder delivery retry owns the error for a finalized invite.
            continue;
        }
        let error = result.err().filter(|_| matches!(current.status.as_str(), "open" | "bound"));
        let error = error.map(|error| error.to_string());
        if error != current.last_error {
            let _guard = authorization.map(|authorize| authorize()).transpose()?;
            let recorded = store.set_join_invite_error(project, &row.id, error.as_deref());
            recording_error = recording_error.and(recorded);
        }
    }
    Ok(recording_error?)
}

fn poll_invite(
    store: &mut Store,
    project: &str,
    master: &KeyBytes,
    row: &JoinInviteRecord,
    owner: Option<&(String, DeviceIdentity)>,
    folder: Option<&Path>,
    folder_presence: Option<&std::collections::HashMap<String, exchange::InviteFolderPresence>>,
    clock: impl Fn() -> Result<i64> + Copy,
    authorization: Option<&CommitAuthorization>,
) -> Result<()> {
    let id = &row.id;
    let folder = folder.filter(|_| !row.manual);
    let was_active = matches!(row.status.as_str(), "open" | "bound");
    let Some((team, owner)) = owner else {
        if was_active {
            let _guard = authorization.map(|authorize| authorize()).transpose()?;
            store.close_join_invite(project, id, "revoked", None)?;
            if let Some(folder) = folder {
                exchange::prune(folder, id, false)?;
            }
        }
        return Ok(());
    };
    if was_active {
        let code = Code::decode(&row.code)?;
        if owner.fingerprint != code.ctx.owner_fingerprint || team != &code.ctx.team_id {
            let _guard = authorization.map(|authorize| authorize()).transpose()?;
            store.close_join_invite(project, id, "revoked", None)?;
            if let Some(folder) = folder {
                exchange::prune(folder, id, false)?;
            }
            return Ok(());
        }
        if row.manual && row.status == "open" {
            return Ok(());
        }
        let signer = signer_for(master, project, Path::new(&row.device_key_root), owner)?;
        if let Some(folder) = folder {
            if row.status == "open" {
                for message in exchange::requests(folder, &code.ctx)? {
                    if receive(store, project, id, master, &signer, &message, clock, authorization)?
                    {
                        break;
                    }
                }
            } else {
                let bound = reveal(store, row, &code, master)?;
                for message in exchange::decisions(folder, id, &bound.request.device)? {
                    receive(store, project, id, master, &signer, &message, clock, authorization)?;
                }
            }
        }
        {
            let _guard = authorization.map(|authorize| authorize()).transpose()?;
            finalize(store, project, id, master, &signer, clock)?;
        }
        if let Some(folder) = folder
            && invite(store, project, id)?.status == "bound"
        {
            exchange::put_message(
                folder,
                &reveal_message(store, project, id, master, &signer)?,
                None,
            )?;
        }
    }
    if let Some(folder) = folder {
        let current = invite(store, project, id)?;
        if !matches!(current.status.as_str(), "open" | "bound") {
            let cancellation = if clock()?
                < current.expires.saturating_add(locket_core::team_join::DELIVERY_GRACE)
            {
                current.cancellation.as_deref().map(Message::decode).transpose()?
            } else {
                None
            };
            // Skip repeated directory scans/writes for already-terminal invites
            // once their folder state is clean (or if the folder is offline).
            if !was_active {
                let Some(presence) = folder_presence else {
                    return Ok(());
                };
                let state = presence.get(&id_text(id));
                let has_stray = state.is_some_and(|s| s.non_owner_reject_files);
                let has_reject = state.is_some_and(|s| s.owner_reject_file);
                let needs_prune = has_stray || (cancellation.is_none() && has_reject);
                if !needs_prune && cancellation.is_none() {
                    return Ok(());
                }
                if needs_prune {
                    exchange::prune(folder, id, cancellation.is_some())?;
                }
                if let Some(message) = cancellation {
                    exchange::put_message(folder, &message, None)?;
                }
                return Ok(());
            }
            exchange::prune(folder, id, cancellation.is_some())?;
            if let Some(message) = cancellation {
                exchange::put_message(folder, &message, None)?;
            }
        }
    }
    Ok(())
}

/// Get the latest queued package for the active recipient of a used invite.
///
/// # Errors
/// Rejects unauthorized callers, unfinalized invites, and inactive recipients.
pub fn package_for_invite(store: &Store, project: &str, id: &InviteId) -> Result<Vec<u8>> {
    snapshot::local_owner(store, project)?;
    if invite(store, project, id)?.status != "used" {
        return Err(reject("invite does not have a finalized package"));
    }
    let bytes = store
        .connection()
        .query_row(
            "SELECT o.ciphertext
         FROM team_sync_outbox o JOIN team_join_provenance p
           ON p.project_id=o.project_id AND p.recipient=o.recipient
         WHERE o.project_id=?1 AND json_extract(p.provenance_json,'$.invite_id')=?2
           AND EXISTS(SELECT 1 FROM teams t JOIN team_members m ON m.team_id=t.id
               JOIN devices d ON d.id=m.device_id WHERE t.project_id=o.project_id
               AND m.removed_at IS NULL AND d.revoked_at IS NULL AND d.fingerprint=o.recipient)
         ORDER BY o.rowid DESC LIMIT 1",
            (project, serde_json::to_string(id)?),
            |row| row.get(0),
        )
        .optional()?;
    bytes.ok_or_else(|| reject("no available encrypted package for this invite"))
}
