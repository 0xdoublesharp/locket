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
    format_unlock_vault_label,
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
        let mut grant = authorize_grant_request(&item_envelope, state, peer)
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
        let AuthorizedGrant { payload, peer, secret, prepared_policy } = grant;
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
        pending.push((payload, peer, prepared_policy));
    }

    // Re-check every vault and publish all grants under the cache and grant locks.
    let cache =
        if secret_projects.is_empty() { None } else { Some(state.unlock_cache.lock().await) };
    let mut grants = state.grants.lock().await;
    let now = current_unix_nanos();
    if let Some(cache) = &cache
        && secret_projects.iter().any(|project| cache.lookup(project).is_none())
    {
        return Err(error_response(
            envelope,
            "UnlockRequired",
            "unlock every project in the batch before requesting grants",
        ));
    }
    // A verification covers the revisions selected before prompting.
    // Refuse the entire batch if any of those approvals changed.
    for (index, (payload, _, approved)) in pending.iter().enumerate() {
        if let Some(approved) = approved {
            crate::prepare_exec::recheck_preparation(
                envelope,
                state,
                payload,
                cache.as_ref().and_then(|cache| cache.lookup(&payload.project_id)),
                approved,
            )
            .map_err(|response| item_error(envelope, index, total, &items[index], response))?;
        }
    }
    let mut issued: Vec<crate::grant::GrantRecord> = Vec::with_capacity(total);
    for ((payload, peer, approved), required) in pending.into_iter().zip(required) {
        let ttl_nanos = i128::from(payload.ttl_seconds).saturating_mul(1_000_000_000);
        let project_id = payload.project_id.clone();
        let Ok(record) = grants.issue_with_peer(
            payload,
            now,
            now.saturating_add(ttl_nanos),
            peer,
            None,
            approved.map(|approved| approved.revision),
        ) else {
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

/// Project and profile labels the agent read from its own store for the batch prompt.
#[derive(Default)]
pub struct BatchNames {
    labels: BTreeMap<(String, String), String>,
}

impl BatchNames {
    fn record(&mut self, store: &locket_store::Store, project_id: &str, profile_id: &str) {
        let key = (project_id.to_owned(), profile_id.to_owned());
        self.labels.entry(key).or_insert_with(|| {
            format_unlock_vault_label(Some(store), project_id, Some(profile_id))
        });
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
    let mut groups = BTreeMap::<_, (_, BTreeMap<_, usize>)>::new();
    for (index, grant) in authorized.iter().enumerate() {
        let scope = (grant.payload.project_id.clone(), grant.payload.profile_id.clone());
        let (_, actions) = groups.entry(scope).or_insert_with(|| (index, BTreeMap::new()));
        *actions.entry(grant.payload.action.prompt_phrase()).or_default() += 1;
    }
    let mut groups = groups.into_iter().collect::<Vec<_>>();
    groups.sort_by_key(|(_, (index, _))| *index);
    let groups = groups
        .into_iter()
        .map(|(scope, (_, actions))| {
            let label = names
                .labels
                .get(&scope)
                .map_or_else(|| format_unlock_vault_label(None, &scope.0, None), Clone::clone);
            let actions = actions
                .into_iter()
                .map(|(action, count)| format!("{action} ({count})"))
                .collect::<Vec<_>>()
                .join(", ");
            format!("{label}: {actions}")
        })
        .collect::<Vec<_>>()
        .join("; ");
    let noun = if total == 1 { "grant" } else { "grants" };
    format!("approve {total} Locket {noun}: {groups}")
}

#[cfg(test)]
#[path = "grant_batch_tests.rs"]
mod tests;
