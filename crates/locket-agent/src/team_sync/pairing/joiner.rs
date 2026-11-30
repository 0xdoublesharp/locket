use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ed25519_dalek::SigningKey;
use locket_core::team_join::{
    Body, Code, Context, Decision, Hash, Message, Names, Request, random,
};
use locket_core::team_package::{DeviceIdentity, SignedStatement};
use locket_crypto::KeyBytes;
use locket_store::{JoinAttemptRecord, Store};
use serde::{Deserialize, Serialize};

use super::super::{ApplyResult, Result, identity, reject, snapshot};
use super::audit;

pub struct Attempt {
    pub code: Code,
    pub request: Request,
    pub folder: Option<PathBuf>,
    pub approval: Option<(Peer, Message)>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub owner: DeviceIdentity,
    pub transcript: Hash,
    pub names: Names,
    #[serde(default)]
    allow_dangerous_grant: bool,
}

/// Load the open or approved joiner attempt.
///
/// # Errors
/// Rejects invalid persisted state and malformed or unauthenticated evidence.
pub fn load_attempt(store: &Store, project: &str) -> Result<Option<Attempt>> {
    let Some(row) = store.open_join_attempt(project)? else { return Ok(None) };
    let invalid = || reject("invalid saved pairing attempt");
    let code = Code::decode(row.code.as_deref().ok_or_else(invalid)?)?;
    if code.ctx.project_id != project || code.ctx.invite_id != row.id {
        return Err(invalid());
    }
    let device = serde_json::from_str(&row.device_json.ok_or_else(invalid)?)?;
    let request = Request::new(&code.ctx, device, row.nonce.ok_or_else(invalid)?)?;
    let approval = match (row.status.as_str(), row.peer, row.decision) {
        ("approved", Some(peer), Some(decision)) => {
            let peer: Peer = serde_json::from_slice(&peer)?;
            let decision = Message::decode(&decision)?;
            if decision.body != Body::Confirm(Decision::new(&code.ctx, peer.transcript))
                || !peer.owner.valid()
                || peer.owner.fingerprint != code.ctx.owner_fingerprint
            {
                return Err(invalid());
            }
            decision.verify(&request.device)?;
            Some((peer, decision))
        }
        ("requested", None, None) => None,
        _ => return Err(invalid()),
    };
    Ok(Some(Attempt { code, request, folder: row.folder.map(Into::into), approval }))
}

/// Validate local project trust and resume identity before preparing a device.
///
/// # Errors
/// Rejects pinned owners, conflicting teams, and expired or replacement codes.
pub fn check_join_preflight(store: &Store, project: &str, code: &Code, now: i64) -> Result<()> {
    if code.ctx.project_id != project {
        return Err(reject("invite belongs to a different project"));
    }
    if snapshot::anchor(store, project)?.is_some() {
        return Err(reject("project already has a pinned owner"));
    }
    if store.get_team_by_project(project)?.is_some_and(|team| team.id != code.ctx.team_id) {
        return Err(reject("existing team conflicts with this invite"));
    }
    if let Some(attempt) = load_attempt(store, project)? {
        if attempt.code != *code {
            return Err(reject(if attempt.code.ctx.invite_id == code.ctx.invite_id {
                "saved code for this invite differs; replacement codes are invalid"
            } else {
                "another pairing is open; run `locket team join --abandon` first"
            }));
        }
        return Ok(());
    }
    if now > code.ctx.expires {
        return Err(reject("team invite expired"));
    }
    if store.join_attempt_status(project, &code.ctx.invite_id)?.is_some() {
        return Err(reject("this invite has already been closed on this machine"));
    }
    check_grants(store, &code.ctx)?;
    Ok(())
}

/// Persist or reuse the device and nonce before disclosing the request.
///
/// # Errors
/// Rejects conflicting attempts and changed local device or delivery state.
pub fn begin_join(
    store: &mut Store,
    project: &str,
    code: &Code,
    device: &DeviceIdentity,
    master: &KeyBytes,
    folder: Option<&Path>,
    now: i64,
) -> Result<Attempt> {
    let folder = folder
        .map(|path| path.to_str().ok_or_else(|| reject("shared folder must be UTF-8")))
        .transpose()?;
    if code.ctx.delivery_hint.requires_manual() && folder.is_some() {
        return Err(reject("this invite uses manual pairing"));
    }
    store.with_atomic_write(|store| {
        check_join_preflight(store, project, code, now)?;
        let local = store
            .get_active_local_device(project)?
            .ok_or_else(|| reject("local device missing"))?;
        if !device.valid() || identity(&local)? != *device {
            return Err(reject("local pairing device changed"));
        }
        if let Some(current) = load_attempt(store, project)? {
            if current.request.device != *device
                || current.folder.as_deref().and_then(Path::to_str) != folder
            {
                return Err(reject("saved pairing device or folder differs"));
            }
            return Ok(current);
        }
        let id = code.ctx.invite_id;
        store.insert_join_attempt(
            project,
            &JoinAttemptRecord {
                id,
                status: "requested".into(),
                code: Some(code.encode()?),
                nonce: Some(random()?),
                device_json: Some(serde_json::to_string(device)?),
                folder: folder.map(str::to_owned),
                peer: None,
                decision: None,
            },
        )?;
        audit(
            store,
            project,
            master,
            "TEAM_JOIN_REQUESTED",
            &id,
            Some(&device.fingerprint),
            None,
            now,
        )?;
        load_attempt(store, project)?.ok_or_else(|| reject("pairing attempt was not saved"))
    })
}

fn check_collisions<'a>(
    store: &Store,
    project: &str,
    profiles: impl IntoIterator<Item = (&'a str, &'a str)>,
) -> Result<()> {
    let locals = store.list_profiles(project)?;
    for (id, name) in profiles {
        for profile in locals.iter().filter(|p| p.id == id || p.name == name) {
            if !store.list_secrets_by_profile(project, &profile.id)?.is_empty()
                || !store.list_active_secret_links_by_profile(project, &profile.id)?.is_empty()
            {
                let profile_label = locket_core::team_join::display_name(&profile.name);
                return Err(reject(&format!(
                    "populated local profile '{profile_label}' collides with this invite; resolve the profile before joining"
                )));
            }
        }
    }
    Ok(())
}

fn check_grants(store: &Store, ctx: &Context) -> Result<()> {
    check_collisions(
        store,
        &ctx.project_id,
        ctx.profiles.iter().map(|p| (p.id.as_str(), p.name.as_str())),
    )
}

/// Authenticate the reveal and decrypt display names after checking its scope.
///
/// # Errors
/// Returns a local profile collision or a store error.
pub fn read_reveal(
    store: &Store,
    attempt: &Attempt,
    message: &Message,
    sealing: &KeyBytes,
    now: i64,
) -> Result<Option<Peer>> {
    let Body::Reveal(reveal) = &message.body else { return Ok(None) };
    if now > attempt.code.ctx.expires || message.verify(&reveal.owner).is_err() {
        return Ok(None);
    }
    let Ok(transcript) = reveal.transcript(&attempt.code, &attempt.request) else {
        return Ok(None);
    };
    let Ok(names) = Names::open(&reveal.sealed_names, sealing) else { return Ok(None) };
    check_grants(store, &attempt.code.ctx)?;
    Ok(Some(Peer { owner: reveal.owner.clone(), transcript, names, allow_dangerous_grant: false }))
}

/// Persist the confirmation before releasing it. The prompt must display this authenticated reveal.
///
/// # Errors
/// Rejects stale or invalid evidence, expired invites, changed local state, and
/// approvals that lack required dangerous-profile consent.
pub fn decide(
    store: &mut Store,
    attempt: &Attempt,
    reveal: &Message,
    master: &KeyBytes,
    sealing: &KeyBytes,
    signer: &SigningKey,
    yes: bool,
    allow_dangerous_grant: bool,
    now: i64,
) -> Result<Message> {
    let ctx = &attempt.code.ctx;
    store.with_atomic_write(|store| {
        check_join_preflight(store, &ctx.project_id, &attempt.code, now)?;
        let current =
            load_attempt(store, &ctx.project_id)?.ok_or_else(|| reject("pairing is closed"))?;
        if current.request != attempt.request
            || current.approval.is_some()
            || signer.verifying_key().to_bytes() != current.request.device.signing_key
        {
            return Err(reject("pairing changed before decision"));
        }
        let mut peer = read_reveal(store, &current, reveal, sealing, now)?
            .ok_or_else(|| reject("reveal changed or invite expired before decision"))?;
        let dangerous = current.code.ctx.profiles.iter().any(|p| p.dangerous);
        if yes && dangerous && !allow_dangerous_grant {
            return Err(reject("dangerous profiles require explicit approval"));
        }
        peer.allow_dangerous_grant = dangerous && allow_dangerous_grant;
        let evidence = Decision::new(&current.code.ctx, peer.transcript);
        let message = Message::sign(
            if yes { Body::Confirm(evidence) } else { Body::Reject(evidence) },
            signer,
        )?;
        let changed = if yes {
            store.approve_join_attempt(
                &ctx.project_id,
                &ctx.invite_id,
                &serde_json::to_vec(&peer)?,
                &message.encode()?,
            )?
        } else {
            store.close_join_attempt(&ctx.project_id, &ctx.invite_id, "rejected")?
        };
        if !changed {
            return Err(reject("pairing changed before decision"));
        }
        audit(
            store,
            &ctx.project_id,
            master,
            if yes { "TEAM_JOIN_APPROVED" } else { "TEAM_JOIN_REJECTED" },
            &ctx.invite_id,
            Some(&current.request.device.fingerprint),
            Some(&peer.transcript),
            now,
        )?;
        Ok(message)
    })
}

/// Close an attempt on an authenticated owner cancellation.
///
/// # Errors
/// Returns a storage or audit error.
pub fn stop_on_owner_reject(
    store: &mut Store,
    attempt: &Attempt,
    master: &KeyBytes,
    message: &Message,
    now: i64,
) -> Result<bool> {
    let Body::OwnerReject(reject) = &message.body else { return Ok(false) };
    let ctx = &attempt.code.ctx;
    if !reject.matches(ctx)? || message.verify(&reject.owner).is_err() {
        return Ok(false);
    }
    store.with_atomic_write(|store| {
        if !store.close_join_attempt(&ctx.project_id, &ctx.invite_id, "revoked")? {
            return Ok(false);
        }
        audit(
            store,
            &ctx.project_id,
            master,
            "TEAM_JOIN_REJECTED",
            &ctx.invite_id,
            Some(&reject.owner.fingerprint),
            None,
            now,
        )?;
        Ok(true)
    })
}

/// Scrub the saved attempt when its deadline passes or the user abandons it.
///
/// # Errors
/// Returns a storage error.
pub fn expire_or_abandon(
    store: &mut Store,
    attempt: &Attempt,
    now: i64,
    abandon: bool,
) -> Result<bool> {
    let ctx = &attempt.code.ctx;
    store.with_atomic_write(|store| {
        let Some(current) = load_attempt(store, &ctx.project_id)? else { return Ok(false) };
        if current.code != attempt.code {
            return Ok(false);
        }
        if abandon || now >= ctx.cutoff() || (now > ctx.expires && current.approval.is_none()) {
            return Ok(store.close_join_attempt(
                &ctx.project_id,
                &ctx.invite_id,
                if abandon { "rejected" } else { "expired" },
            )?);
        }
        Ok(false)
    })
}

/// Select the newest verified package for the approved transcript.
///
/// # Errors
/// Rejects an explicit invalid package, equivocation, or a delivery error.
pub fn select_package(
    candidates: impl IntoIterator<Item = Result<Vec<u8>>>,
    attempt: &Attempt,
    sealing: &KeyBytes,
    now: i64,
    explicit: bool,
) -> Result<Option<Vec<u8>>> {
    let (peer, _) =
        attempt.approval.as_ref().ok_or_else(|| reject("local phrase approval required"))?;
    let mut checkpoints = BTreeMap::new();
    let mut chosen = None;
    for bytes in candidates {
        let bytes = bytes?;
        match SignedStatement::open(&bytes, sealing).and_then(|signed| {
            signed.verify_paired_join(
                &attempt.code.ctx,
                &peer.owner,
                &attempt.request.device,
                &peer.transcript,
                now,
            )
        }) {
            Ok(verified) => {
                let epoch = verified.statement.epoch;
                if checkpoints
                    .insert(epoch, verified.digest.clone())
                    .is_some_and(|digest| digest != verified.digest)
                {
                    return Err(reject(
                        "owner signed different pairing packages for the same epoch",
                    ));
                }
                if chosen.as_ref().is_none_or(|(highest, _)| epoch > *highest) {
                    chosen = Some((epoch, bytes));
                }
            }
            Err(error) if explicit => return Err(error.into()),
            Err(_) => {}
        }
    }
    Ok(chosen.map(|(_, bytes)| bytes))
}

/// Pin an approved owner and apply the initial authenticated snapshot atomically.
///
/// # Errors
/// Rejects changed local state, profile collisions, invalid provenance, or expired delivery.
pub fn apply_join(
    store: &mut Store,
    project: &str,
    bytes: &[u8],
    master: &KeyBytes,
    sealing: &KeyBytes,
    allow_automatic_dangerous: bool,
    key_root: &Path,
    clock: impl Fn() -> Result<i64>,
) -> Result<ApplyResult> {
    store.with_atomic_write(|store| {
        let attempt =
            load_attempt(store, project)?.ok_or_else(|| reject("no saved pairing attempt"))?;
        let (peer, _) =
            attempt.approval.as_ref().ok_or_else(|| reject("local phrase approval required"))?;
        let ctx = &attempt.code.ctx;
        let now = clock()?;
        check_join_preflight(store, project, &attempt.code, now)?;
        check_grants(store, ctx)?;
        let verified = SignedStatement::open(bytes, sealing)?.verify_paired_join(
            ctx,
            &peer.owner,
            &attempt.request.device,
            &peer.transcript,
            now,
        )?;
        check_collisions(
            store,
            project,
            verified.statement.profiles.iter().map(|p| (p.id.as_str(), p.name.as_str())),
        )?;
        let result = snapshot::apply_snapshot(
            store,
            bytes,
            master,
            sealing,
            &attempt.request.device,
            project,
            Some(&ctx.owner_fingerprint),
            now,
            false,
            None,
            Some((ctx, &peer.owner, &peer.transcript, peer.allow_dangerous_grant)),
        )?;
        if !peer.names.team_name.is_empty() {
            store.connection().execute(
                "UPDATE teams SET name=?2 WHERE id=?1",
                (&ctx.team_id, &peer.names.team_name),
            )?;
        }
        if let Some(path) = &attempt.folder {
            super::super::transport::configure_join_folder(
                store,
                project,
                path,
                key_root,
                allow_automatic_dangerous,
            )?;
        }
        if !store.close_join_attempt(project, &ctx.invite_id, "used")? {
            return Err(reject("pairing changed during first apply"));
        }
        audit(
            store,
            project,
            master,
            "TEAM_JOIN_PINNED",
            &ctx.invite_id,
            Some(&peer.owner.fingerprint),
            Some(&peer.transcript),
            now,
        )?;
        Ok(result)
    })
}
