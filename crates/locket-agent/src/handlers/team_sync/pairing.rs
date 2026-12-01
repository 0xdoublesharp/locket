use std::path::{Path, PathBuf};

use locket_core::{
    ProfileId, ProjectId,
    team_join::{DeliveryHint, GrantedProfile, InviteId, display_name},
};
use rusqlite::OptionalExtension;
use serde::{Deserialize, Serialize};

use crate::{AgentSocketState, RequestEnvelope, ResponseEnvelope, team_sync::pairing};

use super::{
    cached_sync_context, commit_authorization, error, response, run_sync_worker, sync_now,
};

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct JoinInviteProject {
    pub project_id: ProjectId,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CreateJoinInvite {
    pub project_id: ProjectId,
    pub label: String,
    pub role: String,
    pub profile_ids: Vec<ProfileId>,
    pub expires_in_minutes: i64,
    pub confirm_dangerous: bool,
    pub folder: Option<PathBuf>,
    /// Exchange pairing messages manually even when a folder is configured.
    #[serde(default)]
    pub manual: bool,
    /// Allow future automatic dangerous-profile delivery when configuring a folder.
    #[serde(default)]
    pub allow_automatic_dangerous: bool,
}

impl CreateJoinInvite {
    /// Validate local input before requesting user verification.
    ///
    /// # Errors
    /// Rejects input outside the supported project, grant, and expiry bounds.
    pub fn validate(&self) -> Result<(), &'static str> {
        if crate::handlers::mutations::is_shared_project_id(self.project_id.as_str()) {
            return Err("Choose a project instead of the Global Vault.");
        }
        if self.label.trim().is_empty()
            || self.label.len() > 80
            || self.label.chars().any(char::is_control)
            || display_name(&self.label).trim().is_empty()
        {
            return Err("Enter a teammate name of up to 80 bytes.");
        }
        if !matches!(self.role.as_str(), "developer" | "maintainer" | "read-only") {
            return Err("Choose developer, maintainer, or read-only.");
        }
        if self.profile_ids.is_empty()
            || self.profile_ids.iter().collect::<std::collections::BTreeSet<_>>().len()
                != self.profile_ids.len()
        {
            return Err("Choose one or more distinct profiles.");
        }
        if !(5..=43_200).contains(&self.expires_in_minutes) {
            return Err("Expiry must be between five minutes and 30 days.");
        }
        if self.folder.as_ref().is_some_and(|folder| !folder.is_absolute()) {
            return Err("Choose an absolute shared folder path.");
        }
        if self.allow_automatic_dangerous && !self.confirm_dangerous {
            return Err("Confirm dangerous profiles before enabling automatic delivery.");
        }
        Ok(())
    }

    fn prepare(
        &self,
        store: &locket_store::Store,
        path: &Path,
    ) -> crate::team_sync::Result<pairing::DesktopInviteContext> {
        pairing::prepare_desktop_invite(
            store,
            path,
            self.project_id.as_str(),
            self.label.trim(),
            &self.role,
            &self.profile_ids,
            self.confirm_dangerous,
            self.folder.as_deref(),
            self.manual,
            self.allow_automatic_dangerous,
        )
    }
}

#[derive(Deserialize, Serialize)]
pub struct CreatedJoinInvite {
    pub code: String,
    pub label: String,
    pub id: String,
    pub manual: bool,
}

#[derive(Deserialize, Serialize)]
pub struct JoinInviteList {
    pub can_invite: bool,
    pub delivery: JoinInviteDelivery,
    #[serde(default)]
    pub project: String,
    #[serde(default)]
    pub team: String,
    pub profiles: Vec<GrantedProfile>,
    pub invites: Vec<pairing::InviteSummary>,
}

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum JoinInviteDelivery {
    ChooseFolder,
    SharedFolder,
    Manual,
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CancelJoinAction {
    Reject,
    Revoke,
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CancelJoinInvite {
    pub project_id: ProjectId,
    pub invite_id: InviteId,
    pub action: CancelJoinAction,
}

#[derive(Deserialize, Serialize)]
pub struct CanceledJoinInvite {
    pub cancellation: Option<String>,
}

pub async fn handle_create_join_invite(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let Ok(request) = CreateJoinInvite::deserialize(&envelope.payload) else {
        return error(envelope, "ProtocolError", "invalid invite request");
    };
    if let Err(message) = request.validate() {
        return error(envelope, "ProtocolError", message);
    }
    let project = request.project_id.as_str().to_owned();
    let (key, context, generation, pin) = match cached_sync_context(state, &project).await {
        Ok(context) => context,
        Err(err) => return error(envelope, "UnlockRequired", &err.to_string()),
    };
    let path = context.store_path;
    let request = std::sync::Arc::new(request);
    let prepared = tokio::task::spawn_blocking({
        let (state, path, pin, request) =
            (state.clone(), path.clone(), pin.clone(), request.clone());
        move || -> crate::team_sync::Result<_> {
            let (store, _) = state
                .open_store(&path, pin.as_ref(), true)
                .map_err(locket_store::StoreError::from)?;
            request.prepare(&store, &path)
        }
    })
    .await;
    let prepared = match prepared {
        Ok(Ok(prepared)) => prepared,
        Ok(Err(err)) => return error(envelope, "TeamJoinRejected", &err.to_string()),
        Err(_) => return error(envelope, "TeamJoinRejected", "invite preparation stopped"),
    };
    let reason = prepared.verification_reason(request.expires_in_minutes);
    if let Err(response) = state.verify_local_user(envelope, "create_join_invite", reason).await {
        return response;
    }
    let authorization = commit_authorization(state, &project, &path, generation, &key);
    match run_sync_worker(state, project, path.clone(), pin, move |store| {
        let _guard = authorization()?;
        let now = sync_now()?;
        let label = prepared.label().to_owned();
        let (issued, code) = prepared.issue(
            store,
            &path,
            &key,
            now + request.expires_in_minutes * 60,
            now,
            |store| request.prepare(store, &path),
        )?;
        Ok(CreatedJoinInvite {
            code,
            label,
            id: pairing::id_text(&issued.ctx.invite_id),
            manual: issued.ctx.delivery_hint.requires_manual(),
        })
    })
    .await
    {
        Ok(invite) => response(envelope, invite),
        Err(err) => error(envelope, "TeamJoinRejected", &err.to_string()),
    }
}

pub async fn handle_list_join_invites(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let Ok(request) = JoinInviteProject::deserialize(&envelope.payload) else {
        return error(envelope, "ProtocolError", "invalid pending invites request");
    };
    if crate::handlers::mutations::is_shared_project_id(request.project_id.as_str()) {
        return error(envelope, "ProtocolError", "choose a project instead of the Global Vault");
    }
    let project = request.project_id.into_string();
    let (key, context, generation, pin) = match cached_sync_context(state, &project).await {
        Ok(context) => context,
        Err(err) => return error(envelope, "UnlockRequired", &err.to_string()),
    };
    let path = context.store_path;
    let authorization = commit_authorization(state, &project, &path, generation, &key);
    match run_sync_worker(state, project.clone(), path, pin, move |store| {
        // The ordinary background worker also advances this exchange. While the
        // owner is watching, process ready folder messages at the UI poll rate.
        pairing::poll_owner(store, &project, &key, sync_now, Some(&authorization))?;
        let _guard = authorization()?;
        for row in store.join_invites(&project)? {
            if row.status == "used" && !row.manual {
                flush_join_invite_delivery(store, &project, &row.id)?;
            }
        }
        list(store, &project, &key)
    })
    .await
    {
        Ok(invites) => response(envelope, invites),
        Err(err) => error(envelope, "TeamJoinRejected", &err.to_string()),
    }
}

pub(super) const JOIN_DELIVERY_ERROR: &str =
    "delivery pending: could not write first package to shared folder; retry sync";

/// Reports whether the first package was delivered. A pending invite or a
/// backend other than the shared folder leaves delivery for a later sync.
pub(super) fn flush_join_invite_delivery(
    store: &locket_store::Store,
    project: &str,
    invite: &InviteId,
) -> crate::team_sync::Result<Option<bool>> {
    let first_package_delivered = || {
        store
            .connection()
            .query_row(
                "SELECT o.delivered FROM team_sync_outbox o
             JOIN team_join_provenance p ON p.project_id=o.project_id AND p.recipient=o.recipient
             JOIN team_join_invites i ON i.project_id=o.project_id AND i.invite_id=?3
             WHERE o.project_id=?1 AND json_extract(p.provenance_json,'$.invite_id')=?2
               AND i.status='used' AND i.manual=0
               AND o.filename GLOB 'r-' || lower(substr(o.recipient,1,16)) || '-00000001-*.lkpkg'",
                (project, serde_json::to_string(invite)?, invite),
                |row| row.get::<_, bool>(0),
            )
            .optional()
            .map_err(crate::team_sync::SyncError::from)
    };
    let Some(delivered) = first_package_delivered()? else { return Ok(None) };
    if !delivered
        && crate::team_sync::flush_configured_pairing_outbox(store, project, Some(invite)).is_err()
    {
        store.set_join_invite_error(project, invite, Some(JOIN_DELIVERY_ERROR))?;
        return Ok(Some(false));
    }
    if delivered || first_package_delivered()? == Some(true) {
        store.set_join_invite_error(project, invite, None)?;
        return Ok(Some(true));
    }
    Ok(None)
}

fn list(
    store: &locket_store::Store,
    project: &str,
    key: &locket_crypto::KeyBytes,
) -> crate::team_sync::Result<JoinInviteList> {
    let now = sync_now()?;
    let mut invites = Vec::new();
    for row in store.join_invites(project)? {
        let summary =
            pairing::inspect_invite(store, project, &row.id, key, now).unwrap_or_else(|err| {
                pairing::InviteSummary {
                    id: pairing::id_text(&row.id),
                    label: row.label,
                    state: row.status,
                    expires: row.expires,
                    manual: row.manual,
                    approved: false,
                    fingerprint: None,
                    transcript_hash: None,
                    reason: None,
                    review: None,
                    last_error: row.last_error.or_else(|| Some(err.to_string())),
                }
            });
        invites.push(summary);
    }
    let can_invite = pairing::can_invite(store, project)?;
    let profiles = if can_invite {
        store
            .list_profiles(project)?
            .into_iter()
            .map(|profile| GrantedProfile {
                id: profile.id,
                name: profile.name,
                dangerous: profile.dangerous,
            })
            .collect()
    } else {
        Vec::new()
    };
    let project_name = store.get_project(project)?.map(|record| record.name).unwrap_or_default();
    let team_name = store
        .get_team_by_project(project)?
        .map_or_else(|| project_name.clone(), |record| record.name);
    let delivery = match pairing::delivery(store, project)?.0 {
        DeliveryHint::Folder => JoinInviteDelivery::SharedFolder,
        DeliveryHint::Manual => JoinInviteDelivery::ChooseFolder,
        _ => JoinInviteDelivery::Manual,
    };
    Ok(JoinInviteList {
        can_invite,
        delivery,
        project: project_name,
        team: team_name,
        profiles,
        invites,
    })
}

pub async fn handle_cancel_join_invite(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let Ok(request) = CancelJoinInvite::deserialize(&envelope.payload) else {
        return error(envelope, "ProtocolError", "invalid invite cancellation request");
    };
    let project = request.project_id.into_string();
    let (key, context, generation, pin) = match cached_sync_context(state, &project).await {
        Ok(context) => context,
        Err(err) => return error(envelope, "UnlockRequired", &err.to_string()),
    };
    let path = context.store_path;
    let authorization = commit_authorization(state, &project, &path, generation, &key);
    match run_sync_worker(state, project.clone(), path, pin, move |store| {
        let cancellation = pairing::cancel_at(
            store,
            &project,
            &request.invite_id,
            &key,
            matches!(request.action, CancelJoinAction::Revoke),
            sync_now()?,
            &authorization,
        )?;
        Ok(CanceledJoinInvite { cancellation })
    })
    .await
    {
        Ok(result) => response(envelope, result),
        Err(err) => error(envelope, "TeamJoinRejected", &err.to_string()),
    }
}
