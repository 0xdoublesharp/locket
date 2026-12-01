use std::fs;
use std::path::{Component, Path, PathBuf};

use locket_core::team_join::{Body, DeliveryHint, InviteId, MAX_MESSAGE_BYTES, Message};
use locket_core::team_package::DeviceIdentity;
use locket_store::Store;

use super::super::{
    Result, reject,
    transport::{PutOutcome, TransportConfig, configured, folder},
};
use super::id_text;

const MESSAGE_BATCH: usize = 256;

/// Read public delivery metadata for an invite.
///
/// # Errors
/// Returns a configuration or store error.
pub fn delivery(store: &Store, project: &str) -> Result<(DeliveryHint, Option<PathBuf>)> {
    Ok(match configured(store, project)?.map(|value| value.config) {
        None => (DeliveryHint::Manual, None),
        Some(TransportConfig::Folder { path }) => (DeliveryHint::Folder, Some(path.into())),
        Some(TransportConfig::S3 { bucket, region, prefix, endpoint, path_style, .. }) => {
            (DeliveryHint::S3 { bucket, region, prefix, endpoint, path_style }, None)
        }
        Some(TransportConfig::WebDav { url, .. }) => (DeliveryHint::WebDav { url }, None),
    })
}

/// Resolve a locally selected exchange folder.
///
/// # Errors
/// Rejects non-directories and folders overlapping private vault storage.
pub fn confirmed_folder(path: &Path, store: &Path, keys: &Path) -> Result<PathBuf> {
    let path = folder::canonicalize(path, &resolve_private_path(keys)?)?;
    let store = resolve_private_path(store)?;
    if store.starts_with(&path) || path.starts_with(&store) {
        return Err(reject("shared folder must be separate from the local vault"));
    }
    Ok(path)
}

fn resolve_private_path(path: &Path) -> Result<PathBuf> {
    let path = std::path::absolute(path)?;
    for ancestor in path.ancestors() {
        match fs::symlink_metadata(ancestor) {
            Ok(_) => {
                let suffix = path
                    .strip_prefix(ancestor)
                    .map_err(|_| reject("cannot resolve private storage path"))?;
                if suffix.components().any(|part| part == Component::ParentDir) {
                    return Err(reject("cannot resolve private storage path"));
                }
                let mut resolved = ancestor.canonicalize()?;
                if !suffix.as_os_str().is_empty() {
                    resolved.push(suffix);
                }
                return Ok(resolved);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Err(reject("cannot resolve private storage path"))
}

fn sender(device: &DeviceIdentity) -> Result<&str> {
    if !device.valid() {
        return Err(reject("invalid pairing sender"));
    }
    Ok(&device.fingerprint[..8])
}

fn filename(message: &Message, device: Option<&DeviceIdentity>) -> Result<String> {
    Ok(match &message.body {
        Body::Request(r) => {
            format!("join-request-{}-{}.lkreq", id_text(&r.invite_id), sender(&r.device)?)
        }
        Body::Reveal(r) => format!("join-reveal-{}.lkrev", id_text(&r.request.invite_id)),
        Body::Confirm(d) => format!(
            "join-confirm-{}-{}.lkcnf",
            id_text(&d.invite_id),
            sender(device.ok_or_else(|| reject("missing pairing sender"))?)?
        ),
        Body::Reject(d) => format!(
            "join-reject-{}-{}.lkrej",
            id_text(&d.invite_id),
            sender(device.ok_or_else(|| reject("missing pairing sender"))?)?
        ),
        Body::OwnerReject(r) => format!("join-reject-{}-owner.lkrej", id_text(&r.invite_id)),
    })
}

/// Write a scoped pairing message under its protocol filename.
///
/// # Errors
/// Rejects invalid messages, unsafe folders, and conflicts for joiner-written files.
pub fn put_message(path: &Path, message: &Message, device: Option<&DeviceIdentity>) -> Result<()> {
    let name = filename(message, device)?;
    let owner = match &message.body {
        Body::Reveal(reveal) => Some(&reveal.owner),
        Body::OwnerReject(rejection) => Some(&rejection.owner),
        _ => None,
    };
    if let Some(owner) = owner {
        message.verify(owner)?;
    }
    match folder::put_bounded_file(
        path,
        &name,
        &message.encode()?,
        MAX_MESSAGE_BYTES,
        owner.is_some(),
    )? {
        PutOutcome::Written | PutOutcome::AlreadyPresent => Ok(()),
        PutOutcome::Conflict => Err(reject("pairing filename already contains different data")),
    }
}

fn names(path: &Path, id: &InviteId) -> Result<Vec<String>> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(reject("choose an existing regular shared folder"));
    }
    let id = id_text(id);
    let mut names = Vec::new();
    for (i, entry) in fs::read_dir(path)?.enumerate() {
        if i >= 100_000 {
            return Err(reject("shared folder has too many entries"));
        }
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else { continue };
        let Some((kind, rest)) = name.strip_prefix("join-").and_then(|s| s.split_once('-')) else {
            continue;
        };
        let Some(suffix) = rest.strip_prefix(&id) else { continue };
        let valid_sender = |ext: &str| {
            suffix.strip_prefix('-').and_then(|s| s.strip_suffix(ext)).is_some_and(|s| {
                s.len() == 8 && data_encoding::HEXLOWER.decode(s.as_bytes()).is_ok()
            })
        };
        if match kind {
            "request" => valid_sender(".lkreq"),
            "reveal" => suffix == ".lkrev",
            "confirm" => valid_sender(".lkcnf"),
            "reject" => suffix == "-owner.lkrej" || valid_sender(".lkrej"),
            _ => false,
        } && entry.file_type().is_ok_and(|kind| kind.is_file())
        {
            names.push(name);
        }
    }
    names.sort_unstable();
    Ok(names)
}

/// Read signed owner messages named for the invite, for a waiting joiner.
///
/// # Errors
/// Returns a directory error or a limit error for an oversized listing.
pub fn folder_messages(path: &Path, invite: &InviteId) -> Result<Vec<Message>> {
    read_messages(
        path,
        invite,
        |name| name.starts_with("join-reveal-") || name.ends_with("-owner.lkrej"),
        None,
        |body| matches!(body, Body::Reveal(_) | Body::OwnerReject(_)),
    )
}

pub(super) fn requests(path: &Path, ctx: &locket_core::team_join::Context) -> Result<Vec<Message>> {
    read_messages(
        path,
        &ctx.invite_id,
        |name| name.starts_with("join-request-"),
        None,
        |body| matches!(body, Body::Request(r) if r.device.fingerprint != ctx.owner_fingerprint && r.matches(ctx).unwrap_or(false)),
    )
}

pub(super) fn decisions(
    path: &Path,
    invite: &InviteId,
    device: &DeviceIdentity,
) -> Result<Vec<Message>> {
    let id = id_text(invite);
    let sender = sender(device)?;
    let confirm = format!("join-confirm-{id}-{sender}.lkcnf");
    let reject = format!("join-reject-{id}-{sender}.lkrej");
    read_messages(
        path,
        invite,
        |name| name == confirm || name == reject,
        Some(device),
        |body| matches!(body, Body::Confirm(_) | Body::Reject(_)),
    )
}

fn read_messages(
    path: &Path,
    invite: &InviteId,
    name_matches: impl Fn(&str) -> bool,
    decision_device: Option<&DeviceIdentity>,
    body_matches: impl Fn(&Body) -> bool,
) -> Result<Vec<Message>> {
    Ok(names(path, invite)?
        .into_iter()
        .filter(|name| name_matches(name))
        .filter_map(|name| {
            let bytes = folder::read_bounded_file(&path.join(&name), MAX_MESSAGE_BYTES).ok()?;
            let message = Message::decode(&bytes).ok()?;
            if !body_matches(&message.body) || filename(&message, decision_device).ok()? != name {
                return None;
            }
            let device = match &message.body {
                Body::Request(r) => &r.device,
                Body::Reveal(r) => &r.owner,
                Body::OwnerReject(r) => &r.owner,
                Body::Confirm(_) | Body::Reject(_) => decision_device?,
            };
            message.verify(device).ok()?;
            Some(message)
        })
        .take(MESSAGE_BATCH)
        .collect())
}

pub(super) struct InviteFolderPresence {
    pub(super) non_owner_reject_files: bool,
    pub(super) owner_reject_file: bool,
}

/// Scans a shared folder once and summarizes which invite IDs currently have
/// exchange files on disk, avoiding repeated directory scans per terminal invite.
pub(super) fn scan_folder_presence(
    path: &Path,
) -> Result<std::collections::HashMap<String, InviteFolderPresence>> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(reject("choose an existing regular shared folder"));
    }
    let mut presence = std::collections::HashMap::<String, InviteFolderPresence>::new();
    for (i, entry) in fs::read_dir(path)?.enumerate() {
        if i >= 100_000 {
            return Err(reject("shared folder has too many entries"));
        }
        let entry = entry?;
        let Ok(name) = entry.file_name().into_string() else { continue };
        let Some((kind, rest)) = name.strip_prefix("join-").and_then(|s| s.split_once('-')) else {
            continue;
        };
        let Some((id_hex, suffix)) = rest.split_at_checked(32) else {
            continue;
        };
        if data_encoding::HEXLOWER.decode(id_hex.as_bytes()).is_err() {
            continue;
        }
        let valid_sender = |ext: &str| {
            suffix.strip_prefix('-').and_then(|s| s.strip_suffix(ext)).is_some_and(|s| {
                s.len() == 8 && data_encoding::HEXLOWER.decode(s.as_bytes()).is_ok()
            })
        };
        let is_owner_reject = kind == "reject" && suffix == "-owner.lkrej";
        let matches_protocol = match kind {
            "request" => valid_sender(".lkreq"),
            "reveal" => suffix == ".lkrev",
            "confirm" => valid_sender(".lkcnf"),
            "reject" => is_owner_reject || valid_sender(".lkrej"),
            _ => false,
        };
        if matches_protocol && entry.file_type().is_ok_and(|ft| ft.is_file()) {
            let state = presence.entry(id_hex.to_owned()).or_insert(InviteFolderPresence {
                non_owner_reject_files: false,
                owner_reject_file: false,
            });
            if is_owner_reject {
                state.owner_reject_file = true;
            } else {
                state.non_owner_reject_files = true;
            }
        }
    }
    Ok(presence)
}

pub(super) fn prune(path: &Path, invite: &InviteId, keep_reject: bool) -> Result<()> {
    for name in names(path, invite)?
        .into_iter()
        .filter(|name| !keep_reject || !name.ends_with("-owner.lkrej"))
        .take(MESSAGE_BATCH)
    {
        if let Err(error) = fs::remove_file(path.join(name))
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error.into());
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn folder_presence_skips_names_with_non_ascii_invite_ids()
    -> std::result::Result<(), Box<dyn std::error::Error>> {
        let folder = tempfile::tempdir()?;
        let malformed = format!("join-request-{}é.lkreq", "a".repeat(31));
        fs::write(folder.path().join(malformed), [])?;
        let valid = "b".repeat(32);
        fs::write(folder.path().join(format!("join-reveal-{valid}.lkrev")), [])?;

        let presence = scan_folder_presence(folder.path())?;
        assert_eq!(presence.len(), 1);
        assert!(presence.contains_key(&valid));
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn confirmed_folder_resolves_aliased_private_paths_before_they_exist() -> Result<()> {
        let temporary = tempfile::tempdir()?;
        let target = temporary.path().join("real");
        fs::create_dir(&target)?;
        let alias = temporary.path().join("alias");
        std::os::unix::fs::symlink(&target, &alias)?;
        let unrelated = temporary.path().join("unrelated");
        assert!(confirmed_folder(&target, &alias.join("missing/vault.db"), &unrelated).is_err());
        assert!(confirmed_folder(&target, &unrelated, &alias.join("missing/keys")).is_err());
        assert_eq!(confirmed_folder(&target, &unrelated, &unrelated)?, target.canonicalize()?);
        Ok(())
    }
}
