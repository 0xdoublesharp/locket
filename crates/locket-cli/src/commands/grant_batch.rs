//! Asks the agent once for every grant a multi-item command will need, so the
//! whole command costs at most one user verification instead of one per item.
//!
//! The grants land in [`RuntimeContext::preissued_grants`], where each item
//! takes the one whose scope matches exactly what it would have requested.
//! [`GrantBatch::revoke_used`] revokes an item's grants once it finishes, and
//! dropping the batch revokes whatever is left.

use locket_agent::{RequestGrantBatchResponse, RequestGrantPayload};
use locket_core::LocketError;

use crate::runtime::RuntimeContext;
use crate::runtime::error::{CliError, typed_cli_error};

/// Lifetime of batched grants: their clock starts before the first item, so
/// it covers the batch's expected run, capped at the agent's one-hour limit.
#[must_use]
pub fn batch_ttl_seconds(base_seconds: u64, per_item_seconds: u64, items: usize) -> u64 {
    let items = u64::try_from(items).unwrap_or(u64::MAX);
    base_seconds.saturating_add(per_item_seconds.saturating_mul(items)).clamp(1, 3_600)
}

/// Grants issued by one approval, revoked when this is dropped.
#[must_use = "dropping the batch revokes its grants"]
pub struct GrantBatch {
    context: RuntimeContext,
    ids: Vec<String>,
}

impl GrantBatch {
    /// Revokes the grants items have taken so far.
    pub fn revoke_used(&self) {
        for grant_id in self.context.preissued_grants.drain_taken(&self.ids) {
            crate::commands::exec::run::revoke_agent_grant(&self.context, &grant_id);
        }
    }
}

impl Drop for GrantBatch {
    fn drop(&mut self) {
        for grant_id in self.context.preissued_grants.drain(&self.ids) {
            crate::commands::exec::run::revoke_agent_grant(&self.context, &grant_id);
        }
    }
}

/// Requests `requests` in one `RequestGrantBatch`, skipping any a live pooled
/// grant already covers. Returns `None` when nothing is needed. Each grant
/// lives `ttl_seconds`, capped at the TTL its own request carries (a
/// policy's `ttl` for a reference grant), so batching never extends a grant
/// past what a single request would get. An item whose pooled grant expired
/// first requests its own.
///
/// # Errors
///
/// Fails, and issues nothing, when the agent refuses any item, the user
/// declines the verification, or the running agent predates batches.
pub fn request_grant_batch(
    context: &RuntimeContext,
    requests: Vec<RequestGrantPayload>,
    ttl_seconds: u64,
) -> Result<Option<GrantBatch>, CliError> {
    let requests = context.preissued_grants.missing(requests, i128::from(crate::now_unix_nanos()?));
    if requests.is_empty() {
        return Ok(None);
    }
    let mut batch = GrantBatch { context: context.clone(), ids: Vec::new() };
    // A batch larger than the agent accepts takes one approval per chunk.
    for chunk in requests.chunks(locket_agent::MAX_GRANT_BATCH) {
        let chunk: Vec<RequestGrantPayload> =
            chunk.iter().cloned().map(|request| batch_item(request, ttl_seconds)).collect();
        let response: RequestGrantBatchResponse = crate::commands::exec::run::agent_invoke(
            context,
            locket_agent::AgentMethod::RequestGrantBatch,
            &serde_json::json!({ "grants": chunk }),
            "request grant batch",
        )
        .map_err(old_agent_error)?;
        let now = i128::from(crate::now_unix_nanos()?);
        let valid = response.grants.len() == chunk.len()
            && response.grants.iter().zip(&chunk).all(|(grant, request)| {
                grant.project_id == request.project_id
                    && grant.profile_id == request.profile_id
                    && grant.action == request.action
                    && grant.binding == request.binding
                    && locket_core::id::GrantId::new(&grant.grant_id).is_ok()
                    && grant.expires_at_unix_nanos.parse::<i128>().is_ok_and(|expiry| expiry > now)
            });
        batch.ids.extend(response.grants.iter().map(|grant| grant.grant_id.clone()));
        if !valid {
            for grant in &response.grants {
                crate::commands::exec::run::revoke_agent_grant(context, &grant.grant_id);
            }
            return Err(typed_cli_error(
                LocketError::GrantRequired,
                "agent returned an invalid grant batch",
            ));
        }
        for (request, grant) in chunk.into_iter().zip(response.grants) {
            context.preissued_grants.add(request, grant);
        }
    }
    Ok(Some(batch))
}

/// `request` as one batch item with the batch's lifetime.
///
/// A reference grant stays capped at its own request's lifetime, which comes
/// from the policy TTL. Import grants carry only a 60-second default, so they
/// take the batch lifetime: a long fleet archive keeps its single approval,
/// and each grant is still revoked as soon as its item finishes.
fn batch_item(request: RequestGrantPayload, ttl_seconds: u64) -> RequestGrantPayload {
    let ttl_seconds = if request.action == locket_agent::GrantAction::ResolveReference {
        ttl_seconds.min(request.ttl_seconds)
    } else {
        ttl_seconds
    };
    RequestGrantPayload { ttl_seconds, ..request }
}

/// An agent that predates `RequestGrantBatch` answers with an unknown-method
/// error; say how to fix it instead.
fn old_agent_error(error: CliError) -> CliError {
    let message = error.to_string();
    if message.contains("unknown agent method")
        || message.contains("is not implemented in this build")
    {
        return typed_cli_error(
            LocketError::AgentUnavailable,
            "the running Locket agent is older than this CLI and cannot approve grants in one batch; run `locket agent restart` and try again",
        );
    }
    error
}

/// A grant takes from the pool when one matches; otherwise `None`.
pub fn take_preissued(context: &RuntimeContext, request: &RequestGrantPayload) -> Option<String> {
    let now = crate::now_unix_nanos().ok().map(i128::from)?;
    context.preissued_grants.take(request, now).map(|grant| grant.grant_id)
}

#[cfg(test)]
mod tests {
    use super::{batch_item, batch_ttl_seconds, old_agent_error};
    use crate::runtime::error::typed_cli_error;
    use locket_core::LocketError;

    #[test]
    fn an_agent_without_batches_gets_a_restart_hint() {
        for message in [
            "AgentUnavailable: ProtocolError: unknown agent method",
            "AgentUnavailable: ProtocolError: method RequestGrantBatch is not implemented in this build",
        ] {
            let error = old_agent_error(typed_cli_error(LocketError::AgentUnavailable, message));
            assert!(error.to_string().contains("locket agent restart"), "{error}");
        }
        let refused = typed_cli_error(LocketError::UnlockRequired, "UnlockRequired: grant 1 of 2");
        assert_eq!(old_agent_error(refused).locket_kind(), Some(LocketError::UnlockRequired));
    }

    #[test]
    fn a_batched_reference_grant_never_outlives_its_policy_ttl() {
        let request = |ttl_seconds| locket_agent::RequestGrantPayload {
            project_id: "one".to_owned(),
            profile_id: "one-profile".to_owned(),
            policy_name: None,
            action: locket_agent::GrantAction::ResolveReference,
            confirm_dangerous: false,
            ttl_seconds,
            binding: locket_agent::GrantBinding::new(7, "start"),
        };
        let batch = batch_ttl_seconds(60, 600, 4);
        assert_eq!(batch, 2_460);
        // A policy with a 5-minute TTL keeps it inside a 41-minute batch.
        assert_eq!(batch_item(request(300), batch).ttl_seconds, 300);
        // A shorter batch still bounds a longer single request.
        assert_eq!(batch_item(request(3_600), 120).ttl_seconds, 120);
        // An import grant takes the whole batch lifetime, not its 60-second default.
        let import = locket_agent::RequestGrantPayload {
            action: locket_agent::GrantAction::ImportDotenv,
            ..request(60)
        };
        assert_eq!(batch_item(import, batch).ttl_seconds, batch);
    }
}
