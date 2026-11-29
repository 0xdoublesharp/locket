//! `RequestGrantBatch`: several process-bound grants approved by one user
//! verification.
//!
//! Every item is a `RequestGrant` payload and passes the same checks one
//! would (binding, TTL, unlock, policy scope, dangerous-profile confirmation,
//! verification policy). One verification then covers every item that needs
//! it, and the grants are issued together or not at all. Each grant keeps its
//! own scope, process binding, lifetime, and `AGENT_GRANT` audit row.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::Value;

use crate::envelope::{RequestEnvelope, ResponseEnvelope, SuccessEnvelope};
use crate::grant::{IssuedGrant, MAX_GRANT_BATCH, RequestGrantBatchResponse};

/// Grant actions one batch approval may cover: exactly the ones the CLI
/// batches, the per-file import and archive grants, the verification run's
/// reference grant, and the per-project policy approval grant. `RunPolicy`
/// never needs a verification of its own and `PrepareExec` is an umbrella
/// grant, so neither shares an approval.
const BATCHABLE_ACTIONS: [crate::GrantAction; 3] = [
    crate::GrantAction::ImportDotenv,
    crate::GrantAction::ResolveReference,
    crate::GrantAction::ApplyPolicy,
];
use crate::method::AgentMethod;
use crate::peer_cred::PeerIdentity;
use crate::server::{
    AgentSocketState, AuthorizedGrant, GrantVerificationAudit, append_grant_audit_row,
    authorize_grant_request, current_unix_nanos, error_response, finish_secret_grant,
};

/// Handles `RequestGrantBatch`.
pub async fn handle_request_grant_batch(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    peer: Option<PeerIdentity>,
) -> ResponseEnvelope {
    match issue_batch(envelope, state, peer).await {
        Ok(response) => ResponseEnvelope::Success(SuccessEnvelope::new(
            envelope.id.clone(),
            serde_json::to_value(response).unwrap_or(Value::Null),
        )),
        Err(response) => response,
    }
}

#[allow(clippy::too_many_lines)]
async fn issue_batch(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    peer: Option<PeerIdentity>,
) -> Result<RequestGrantBatchResponse, ResponseEnvelope> {
    let session = state.session_gate.lock().await;
    if !session.is_empty() {
        return Err(error_response(
            envelope,
            "UnlockRequired",
            "OS session is locked or suspended",
        ));
    }
    // Automation clients never prompt, so they have nothing to batch.
    if envelope.payload.get("auth").is_some() {
        return Err(error_response(
            envelope,
            "AccessDenied",
            "automation clients cannot request grant batches",
        ));
    }
    let items = envelope.payload.get("grants").and_then(Value::as_array).ok_or_else(|| {
        error_response(envelope, "ProtocolError", "invalid RequestGrantBatch payload")
    })?;
    let total = items.len();
    if total == 0 || total > MAX_GRANT_BATCH {
        return Err(error_response(
            envelope,
            "MetadataInvalid",
            "a grant batch must hold between 1 and 256 grants",
        ));
    }

    // Authorize every item before verifying anyone; any refusal refuses all.
    let mut authorized: Vec<AuthorizedGrant> = Vec::with_capacity(total);
    let mut held_stores = BTreeSet::new();
    let mut names = BatchNames::default();
    for (index, item) in items.iter().enumerate() {
        // One prompt may only cover the per-file import, archive,
        // verification and policy approval grants that fleet commands use; value-revealing
        // actions and project-wide bundle scopes keep their own prompt.
        if !batchable(item) {
            return Err(error_response(
                envelope,
                "AccessDenied",
                &format!(
                    "grant {} of {total} cannot be batched; only per-profile import, reference and policy approval grants share one approval",
                    index + 1
                ),
            ));
        }
        let item_envelope =
            RequestEnvelope::new(envelope.id.clone(), AgentMethod::RequestGrant, item.clone());
        let mut grant = authorize_grant_request(&item_envelope, state, peer, false)
            .await
            .map_err(|response| item_error(envelope, index, total, item, response))?;
        let project_id = grant.payload.project_id.clone();
        let required = grant.requires_verification();
        if let Some(check) = grant.secret.as_mut() {
            if let Some(store) = check.store() {
                names.record(store, &project_id, &grant.payload.profile_id);
            }
            // One store handle per project audits every verified grant in it.
            // Only an item that holds a handle can keep it for the project.
            if !(required && check.store().is_some() && held_stores.insert(project_id)) {
                check.release_store();
            }
        }
        authorized.push(grant);
    }

    let verification = if authorized.iter().any(AuthorizedGrant::requires_verification) {
        let reason = batch_reason(&authorized, &names);
        Some(state.verify_local_user(envelope, "request_grant_batch", reason).await?)
    } else {
        None
    };

    let mut required = Vec::with_capacity(total);
    let mut secret_projects = BTreeSet::new();
    let mut writers: BTreeMap<String, GrantVerificationAudit> = BTreeMap::new();
    let mut pending = Vec::with_capacity(total);
    for (index, grant) in authorized.into_iter().enumerate() {
        let AuthorizedGrant { payload, peer, secret } = grant;
        required.push(secret.as_ref().is_some_and(|check| check.required));
        if let Some(check) = secret {
            secret_projects.insert(payload.project_id.clone());
            if check.store().is_some()
                && let Some(writer) =
                    finish_secret_grant(envelope, state, &payload, check, verification.clone())
                        .await
                        .map_err(|response| {
                            item_error(envelope, index, total, &items[index], response)
                        })?
            {
                writers.insert(payload.project_id.clone(), writer);
            }
        }
        pending.push((payload, peer));
    }

    // Re-check every vault and publish all grants under the cache and grant locks.
    let cache =
        if secret_projects.is_empty() { None } else { Some(state.unlock_cache.lock().await) };
    let now = current_unix_nanos();
    if let Some(cache) = &cache
        && secret_projects.iter().any(|project| cache.lookup(project, now).is_none())
    {
        return Err(error_response(
            envelope,
            "UnlockRequired",
            "unlock every project in the batch before requesting grants",
        ));
    }
    let mut grants = state.grants.lock().await;
    let mut issued: Vec<crate::grant::GrantRecord> = Vec::with_capacity(total);
    for ((payload, peer), required) in pending.into_iter().zip(required) {
        let ttl_nanos = i128::from(payload.ttl_seconds).saturating_mul(1_000_000_000);
        let project_id = payload.project_id.clone();
        let Ok(record) =
            grants.issue_with_peer(payload, now, now.saturating_add(ttl_nanos), peer, None)
        else {
            for record in &issued {
                let _ = grants.revoke(&record.grant_id);
            }
            return Err(error_response(envelope, "ProtocolError", "failed to allocate grant id"));
        };
        let audited = !required
            || writers.get_mut(&project_id).is_none_or(|writer| {
                append_grant_audit_row(writer, &record, now, Some(total)).is_ok()
            });
        issued.push(record);
        if !audited {
            for record in &issued {
                let _ = grants.revoke(&record.grant_id);
            }
            return Err(error_response(
                envelope,
                "AuditIntegrityFailed",
                "could not audit grant approval",
            ));
        }
    }
    drop(grants);
    drop(cache);
    drop(session);
    Ok(RequestGrantBatchResponse { grants: issued.iter().map(IssuedGrant::from).collect() })
}

/// Whether `item` may share a batch approval: an allowed action, scoped to
/// one profile. A project-wide bundle scope covers every profile of a
/// project (`ImportBundle` consumes it), so it keeps its own prompt.
fn batchable(item: &Value) -> bool {
    let action = item
        .get("action")
        .cloned()
        .and_then(|action| serde_json::from_value::<crate::GrantAction>(action).ok());
    let bundle_scope = item.get("profile_id").and_then(Value::as_str)
        == Some(crate::backup::BUNDLE_PROJECT_GRANT_SCOPE);
    action.is_some_and(|action| BATCHABLE_ACTIONS.contains(&action)) && !bundle_scope
}

/// Project and dangerous-profile names the agent read from its own store,
/// for the batch prompt.
#[derive(Default)]
pub struct BatchNames {
    /// Project name by project id.
    pub projects: BTreeMap<String, String>,
    /// Profile name by `(project id, profile id)`, for dangerous profiles only.
    pub dangerous_profiles: BTreeMap<(String, String), String>,
}

impl BatchNames {
    fn record(&mut self, store: &locket_store::Store, project_id: &str, profile_id: &str) {
        if !self.projects.contains_key(project_id)
            && let Ok(Some(project)) = store.get_project(project_id)
        {
            self.projects.insert(project_id.to_owned(), project.name);
        }
        let key = (project_id.to_owned(), profile_id.to_owned());
        if !self.dangerous_profiles.contains_key(&key)
            && let Ok(profiles) = store.list_profiles(project_id)
            && let Some(profile) =
                profiles.into_iter().find(|profile| profile.id == profile_id && profile.dangerous)
        {
            self.dangerous_profiles.insert(key, profile.name);
        }
    }
}

/// Names the refused item, so the caller can say which project to fix.
fn item_error(
    envelope: &RequestEnvelope,
    index: usize,
    total: usize,
    item: &Value,
    response: ResponseEnvelope,
) -> ResponseEnvelope {
    let project = item.get("project_id").and_then(Value::as_str).unwrap_or("?");
    match response {
        ResponseEnvelope::Error(error) => error_response(
            envelope,
            &error.error,
            &format!("grant {} of {total} (project {project}): {}", index + 1, error.message),
        ),
        other @ ResponseEnvelope::Success(_) => other,
    }
}

/// Verification prompt built only from the typed grant fields and the
/// agent's own project and profile names, never from client text. Like a
/// single grant's prompt names its profile, this names every dangerous
/// profile the batch touches.
pub fn batch_reason(authorized: &[AuthorizedGrant], names: &BatchNames) -> String {
    let total = authorized.len();
    let mut actions: BTreeMap<String, usize> = BTreeMap::new();
    let mut projects: Vec<&str> = Vec::new();
    let mut dangerous: Vec<String> = Vec::new();
    for grant in authorized {
        *actions.entry(grant.payload.action.prompt_phrase().to_owned()).or_default() += 1;
        let project = grant.payload.project_id.as_str();
        let label = names.projects.get(project).map_or(project, String::as_str);
        if !projects.contains(&label) {
            projects.push(label);
        }
        let key = (project.to_owned(), grant.payload.profile_id.clone());
        if let Some(profile) = names.dangerous_profiles.get(&key) {
            let profile = format!("{label}/{profile}");
            if !dangerous.contains(&profile) {
                dangerous.push(profile);
            }
        }
    }
    let actions = actions
        .iter()
        .map(
            |(action, count)| {
                if *count == 1 { action.clone() } else { format!("{action} ({count})") }
            },
        )
        .collect::<Vec<_>>()
        .join("; ");
    let shown = projects.iter().take(3).copied().collect::<Vec<_>>().join(", ");
    let projects = match projects.len() {
        1 => format!("project {shown}"),
        count @ 2..=3 => format!("{count} projects ({shown})"),
        count => format!("{count} projects ({shown}, and {} more)", count - 3),
    };
    let noun = if total == 1 { "action" } else { "actions" };
    let shown = dangerous.iter().take(3).cloned().collect::<Vec<_>>().join(", ");
    let dangerous = match dangerous.len() {
        0 => String::new(),
        1 => format!(", including dangerous profile {shown}"),
        2..=3 => format!(", including dangerous profiles {shown}"),
        count => format!(", including dangerous profiles {shown}, and {} more", count - 3),
    };
    format!("approve {total} Locket {noun} for {projects}{dangerous}: {actions}")
}

#[cfg(test)]
#[path = "grant_batch_tests.rs"]
mod tests;
