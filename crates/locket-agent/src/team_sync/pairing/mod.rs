//! Shared pairing state machine for the local CLI and owner agent.
#![allow(clippy::too_many_arguments)]

mod exchange;
mod joiner;
mod owner;
mod setup;

pub(crate) use owner::cancel_at;
pub(crate) use setup::{DesktopInviteContext, prepare_desktop_invite};

pub use exchange::{confirmed_folder, delivery, folder_messages, put_message};
pub use joiner::{
    Attempt, Peer, apply_join, begin_join, check_join_preflight, decide, expire_or_abandon,
    load_attempt, read_reveal, select_package, stop_on_owner_reject,
};
pub(crate) use owner::approve;
pub use owner::poll_owner;
pub use owner::{
    InviteReview, InviteSummary, check_invite_label_available, create_invite, inspect_invite,
    other_requests, package_for_invite, receive, reject_invite, reveal_message,
};
pub use setup::can_invite;

use locket_core::team_join::{Hash, InviteId};
use locket_crypto::KeyBytes;
use locket_store::Store;

use super::{Result, snapshot::audit_event};

fn audit(
    store: &mut Store,
    project: &str,
    master: &KeyBytes,
    action: &str,
    id: &InviteId,
    fingerprint: Option<&str>,
    transcript: Option<&Hash>,
    now: i64,
) -> Result<()> {
    audit_event(
        store,
        project,
        master,
        action,
        now,
        &serde_json::json!({
            "invite_id": id_text(id),
            "device_fingerprint": fingerprint,
            "transcript_digest": transcript.map(|hash| locket_core::team_package::digest(hash)),
        }),
    )
}

#[must_use]
pub fn id_text(id: &InviteId) -> String {
    data_encoding::HEXLOWER.encode(id)
}
