use std::fs;
use std::path::{Path, PathBuf};

use locket_core::team_join::{Body, DeliveryHint, InviteId, MAX_MESSAGE_BYTES, Message};
use locket_core::team_package::DeviceIdentity;
use locket_store::Store;

use super::super::{
    Result, reject,
    transport::{PutOutcome, TransportConfig, configured, folder},
};
use super::id_text;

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
    let key_root = if keys.try_exists()? { keys.canonicalize()? } else { keys.to_owned() };
    let path = folder::canonicalize(path, &key_root)?;
    if store.starts_with(&path) {
        return Err(reject("shared folder must be separate from the local vault"));
    }
    Ok(path)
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
/// Rejects invalid messages, unsafe folders, and conflicting file contents.
pub fn put_message(path: &Path, message: &Message, device: Option<&DeviceIdentity>) -> Result<()> {
    let name = filename(message, device)?;
    match folder::put_bounded_file(path, &name, &message.encode()?, MAX_MESSAGE_BYTES)? {
        PutOutcome::Written | PutOutcome::AlreadyPresent => Ok(()),
        PutOutcome::Conflict => Err(reject("pairing filename already contains different data")),
    }
}

fn paths(path: &Path, id: &InviteId) -> Result<Vec<(PathBuf, String)>> {
    if !fs::symlink_metadata(path)?.is_dir() {
        return Err(reject("choose an existing regular shared folder"));
    }
    let id = id_text(id);
    let mut paths = Vec::new();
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
        } && entry.file_type()?.is_file()
        {
            if paths.len() >= 256 {
                return Err(reject("too many pairing messages for this invite"));
            }
            paths.push((entry.path(), name));
        }
    }
    paths.sort_unstable();
    Ok(paths)
}

/// Read bounded messages named for this invite.
///
/// # Errors
/// Returns a directory error or a limit error for an oversized listing.
pub fn folder_messages(path: &Path, invite: &InviteId) -> Result<Vec<Message>> {
    let mut messages = Vec::new();
    for (file, name) in paths(path, invite)? {
        let Ok(bytes) = folder::read_bounded_file(&file, MAX_MESSAGE_BYTES) else { continue };
        let Ok(message) = Message::decode(&bytes) else { continue };
        let matches_name = match &message.body {
            Body::Confirm(d) => d.invite_id == *invite && name.starts_with("join-confirm-"),
            Body::Reject(d) => {
                d.invite_id == *invite
                    && name.starts_with("join-reject-")
                    && !name.ends_with("-owner.lkrej")
            }
            _ => filename(&message, None).is_ok_and(|expected| expected == name),
        };
        if matches_name {
            messages.push(message);
        }
    }
    Ok(messages)
}

pub(super) fn prune(path: &Path, invite: &InviteId, keep_reject: bool) -> Result<()> {
    for (file, name) in paths(path, invite)? {
        if keep_reject && name.ends_with("-owner.lkrej") {
            continue;
        }
        if let Err(error) = fs::remove_file(file)
            && error.kind() != std::io::ErrorKind::NotFound
        {
            return Err(error.into());
        }
    }
    Ok(())
}
