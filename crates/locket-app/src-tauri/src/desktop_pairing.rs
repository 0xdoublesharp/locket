//! Narrow desktop bridge for pairing. The agent owns all verification and decisions.

use locket_agent::{
    AgentMethod, CancelJoinAction, CancelJoinInvite, CanceledJoinInvite, CreateJoinInvite,
    CreatedJoinInvite, JoinInviteList, JoinInviteProject,
};
use locket_core::{
    ProjectId,
    team_join::{Hash, InviteId},
};
use serde::{Deserialize, Serialize};

use super::{AgentClientError, invoke_method, resolve_socket_path};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopApproveJoin {
    project_id: ProjectId,
    invite_id: String,
    transcript_hash: Hash,
}

#[derive(Serialize)]
struct ApproveJoin {
    project_id: ProjectId,
    invite_id: InviteId,
    transcript_hash: Hash,
}

#[derive(Deserialize, Serialize)]
pub(crate) struct ApprovedJoin {
    approved: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delivered: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    delivery_error: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DesktopCancelJoinInvite {
    project_id: ProjectId,
    invite_id: String,
    action: CancelJoinAction,
}

fn parse_invite_id(text: &str) -> Result<InviteId, AgentClientError> {
    let invalid = || AgentClientError::Protocol { reason: "Invalid team invite ID.".into() };
    if text.len() != 32 || !text.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid());
    }
    let mut id = [0; 16];
    let (pairs, _) = text.as_bytes().as_chunks::<2>();
    for (byte, text) in id.iter_mut().zip(pairs) {
        let hex = std::str::from_utf8(text).map_err(|_| invalid())?;
        *byte = u8::from_str_radix(hex, 16).map_err(|_| invalid())?;
    }
    Ok(id)
}

#[tauri::command]
pub(crate) async fn desktop_team_join_invite(
    request: CreateJoinInvite,
) -> Result<CreatedJoinInvite, AgentClientError> {
    request.validate().map_err(|reason| AgentClientError::Protocol { reason: reason.into() })?;
    invoke_method(&resolve_socket_path(), AgentMethod::CreateJoinInvite, &request).await
}

#[tauri::command]
pub(crate) async fn desktop_team_join_list(
    request: JoinInviteProject,
) -> Result<JoinInviteList, AgentClientError> {
    invoke_method(&resolve_socket_path(), AgentMethod::ListJoinInvites, &request).await
}

#[tauri::command]
pub(crate) async fn desktop_team_join_approve(
    request: DesktopApproveJoin,
) -> Result<ApprovedJoin, AgentClientError> {
    let payload = ApproveJoin {
        project_id: request.project_id,
        invite_id: parse_invite_id(&request.invite_id)?,
        transcript_hash: request.transcript_hash,
    };
    invoke_method(&resolve_socket_path(), AgentMethod::ApproveJoin, &payload).await
}

#[tauri::command]
pub(crate) async fn desktop_team_join_cancel(
    request: DesktopCancelJoinInvite,
) -> Result<CanceledJoinInvite, AgentClientError> {
    let payload = CancelJoinInvite {
        project_id: request.project_id,
        invite_id: parse_invite_id(&request.invite_id)?,
        action: request.action,
    };
    invoke_method(&resolve_socket_path(), AgentMethod::CancelJoinInvite, &payload).await
}
