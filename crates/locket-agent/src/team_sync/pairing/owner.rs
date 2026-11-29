use std::path::{Path, PathBuf};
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
use serde::Serialize;
use zeroize::Zeroizing;

use super::super::{CommitAuthorization, Result, reject, snapshot};
use super::{audit, delivery, exchange, id_text};

#[derive(Serialize)]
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
    pub other_requests: Vec<String>,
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
        if display_name(label).trim().is_empty() || expires <= now {
            return Err(reject("invalid invite label or expiry"));
        }
        let nonce = Zeroizing::new(random()?);
        let code = Code::new(ctx, &nonce)?;
        let id = code.ctx.invite_id;
        store.insert_join_invite(
            project,
            &JoinInviteRecord {
                id,
                code: code.encode()?,
                label: display_name(label),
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
            },
        )?;
        audit(store, project, master, "TEAM_INVITE_CREATED", &id, None, None, now)?;
        Ok(code)
    })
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
/// Returns an error for an unknown invite or invalid owner, bound state, or delivery.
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
        other_requests: Vec::new(),
    };
    if now > row.expires && matches!(info.state.as_str(), "open" | "bound") {
        info.state = "expired".into();
    }
    if info.state == "bound" {
        let reveal = reveal(store, &row, &code, master)?;
        let transcript = reveal.transcript(&code, &reveal.request)?;
        info.reason = Some(prompt_reason(store, &code.ctx, &transcript)?);
        info.transcript_hash = Some(transcript);
        info.fingerprint = Some(reveal.request.device.fingerprint.clone());
        if !row.manual
            && let Some(path) = delivery(store, project)?.1
        {
            for message in exchange::folder_messages(&path, id)? {
                if let Body::Request(request) = &message.body
                    && request != &reveal.request
                    && request.matches(&code.ctx)?
                    && message.verify(&request.device).is_ok()
                {
                    info.other_requests.push(request.device.fingerprint.clone());
                }
            }
        }
    }
    Ok(info)
}

fn prompt_reason(store: &Store, ctx: &Context, transcript: &Hash) -> Result<String> {
    let project = store.get_project(&ctx.project_id)?.ok_or_else(|| reject("project missing"))?;
    let team = store.get_team_by_project(&ctx.project_id)?.ok_or_else(|| reject("team missing"))?;
    let profiles =
        ctx.profiles.iter().map(|p| display_name(&p.name)).collect::<Vec<_>>().join(", ");
    Ok(format!(
        "Compare {} with your teammate on a trusted call. Project {} ({}), team {}, role {}, profiles {}.",
        phrase(transcript)?,
        display_name(&project.name),
        display_name(&ctx.project_id),
        display_name(&team.name),
        ctx.role,
        profiles
    ))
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
    let names = Names {
        owner_label: display_name(&local.label),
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
    store.with_atomic_write(|store| {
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
    let Ok((team, owner)) = snapshot::local_owner(store, project) else {
        let _guard = authorization.map(|authorize| authorize()).transpose()?;
        for row in rows {
            store.close_join_invite(project, &row.id, "revoked", None)?;
            if let Some(path) = folder.as_deref().filter(|_| !row.manual) {
                exchange::prune(path, &row.id, false)?;
            }
        }
        return Ok(());
    };
    for row in rows {
        let code = Code::decode(&row.code)?;
        if matches!(row.status.as_str(), "open" | "bound")
            && (owner.fingerprint != code.ctx.owner_fingerprint || team != code.ctx.team_id)
        {
            let _guard = authorization.map(|authorize| authorize()).transpose()?;
            store.close_join_invite(project, &row.id, "revoked", None)?;
            continue;
        }
        if !row.manual || row.status == "bound" {
            poll_invite(
                store,
                project,
                master,
                &row,
                &owner,
                folder.as_ref(),
                clock,
                authorization,
            )?;
        }
    }
    Ok(())
}

fn poll_invite(
    store: &mut Store,
    project: &str,
    master: &KeyBytes,
    row: &JoinInviteRecord,
    owner: &DeviceIdentity,
    folder: Option<&PathBuf>,
    clock: impl Fn() -> Result<i64> + Copy,
    authorization: Option<&CommitAuthorization>,
) -> Result<()> {
    let id = &row.id;
    let folder = folder.filter(|_| !row.manual);
    if matches!(row.status.as_str(), "open" | "bound") {
        let signer = signer_for(master, project, Path::new(&row.device_key_root), owner)?;
        if let Some(folder) = folder {
            for message in exchange::folder_messages(folder, id)? {
                receive(store, project, id, master, &signer, &message, clock, authorization)?;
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
