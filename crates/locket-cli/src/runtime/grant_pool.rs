//! Agent grants approved together by one `RequestGrantBatch` and waiting for
//! the per-item operations that would otherwise each request (and prompt
//! for) their own.
//!
//! An operation takes a pooled grant only when the grant's scope is exactly
//! the one it would have requested: project, profile, action, policy name,
//! dangerous-profile confirmation, and process binding (including any
//! execution scope). Anything else falls back to its own `RequestGrant`.

use std::sync::{Arc, Mutex, PoisonError};

use locket_agent::{IssuedGrant, RequestGrantPayload};

/// Grants still waiting in the pool expire this long before the agent says,
/// so a grant is never handed out moments before it lapses.
const EXPIRY_MARGIN_NANOS: i128 = 5_000_000_000;

/// Pre-approved grants shared by every clone of one `RuntimeContext`.
#[derive(Clone, Default)]
pub struct PreissuedGrants(Arc<Mutex<PoolState>>);

#[derive(Default)]
struct PoolState {
    ready: Vec<(RequestGrantPayload, IssuedGrant)>,
    taken: Vec<String>,
}

impl std::fmt::Debug for PreissuedGrants {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let ready = self.0.lock().map_or(0, |state| state.ready.len());
        formatter.debug_struct("PreissuedGrants").field("ready", &ready).finish()
    }
}

/// Whether a pooled grant covers exactly the scope `wanted` asks for. The
/// lifetime may differ: the batch chose it, capped at `wanted`'s own.
fn same_scope(pooled: &RequestGrantPayload, wanted: &RequestGrantPayload) -> bool {
    pooled.project_id == wanted.project_id
        && pooled.profile_id == wanted.profile_id
        && pooled.policy_name == wanted.policy_name
        && pooled.action == wanted.action
        && pooled.confirm_dangerous == wanted.confirm_dangerous
        && pooled.binding == wanted.binding
}

/// Whether `grant` is still good to hand out at `now_unix_nanos`.
fn live(grant: &IssuedGrant, now_unix_nanos: i128) -> bool {
    grant
        .expires_at_unix_nanos
        .parse::<i128>()
        .is_ok_and(|expiry| expiry.saturating_sub(EXPIRY_MARGIN_NANOS) > now_unix_nanos)
}

impl PreissuedGrants {
    fn with_state<T>(&self, apply: impl FnOnce(&mut PoolState) -> T) -> T {
        apply(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }

    /// Adds a grant the agent issued for `request`.
    pub fn add(&self, request: RequestGrantPayload, grant: IssuedGrant) {
        self.with_state(|state| state.ready.push((request, grant)));
    }

    /// Hands out a live pooled grant for exactly `wanted`'s scope.
    pub fn take(&self, wanted: &RequestGrantPayload, now_unix_nanos: i128) -> Option<IssuedGrant> {
        self.with_state(|state| {
            let index = state.ready.iter().position(|(pooled, grant)| {
                same_scope(pooled, wanted) && live(grant, now_unix_nanos)
            })?;
            let (_, grant) = state.ready.remove(index);
            state.taken.push(grant.grant_id.clone());
            Some(grant)
        })
    }

    /// The requests in `wanted` that no waiting grant [`take`](Self::take)
    /// would hand out at `now_unix_nanos` covers, counting repeated requests
    /// once per grant.
    #[must_use]
    pub fn missing(
        &self,
        wanted: Vec<RequestGrantPayload>,
        now_unix_nanos: i128,
    ) -> Vec<RequestGrantPayload> {
        self.with_state(|state| {
            let mut spare: Vec<&RequestGrantPayload> = state
                .ready
                .iter()
                .filter(|(_, grant)| live(grant, now_unix_nanos))
                .map(|(pooled, _)| pooled)
                .collect();
            wanted
                .into_iter()
                .filter(|request| {
                    let covered = spare.iter().position(|pooled| same_scope(pooled, request));
                    covered.map(|index| spare.swap_remove(index)).is_none()
                })
                .collect()
        })
    }

    /// Removes and returns the ids of handed-out grants among `ids`.
    pub fn drain_taken(&self, ids: &[String]) -> Vec<String> {
        self.with_state(|state| {
            let (drained, kept) = state.taken.drain(..).partition(|id| ids.contains(id));
            state.taken = kept;
            drained
        })
    }

    /// Removes and returns every waiting or handed-out grant among `ids`.
    pub fn drain(&self, ids: &[String]) -> Vec<String> {
        self.with_state(|state| {
            let mut drained = Vec::new();
            state.ready.retain(|(_, grant)| {
                let mine = ids.contains(&grant.grant_id);
                if mine {
                    drained.push(grant.grant_id.clone());
                }
                !mine
            });
            let (taken, kept): (Vec<_>, Vec<_>) =
                state.taken.drain(..).partition(|id| ids.contains(id));
            state.taken = kept;
            drained.extend(taken);
            drained
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::PreissuedGrants;
    use locket_agent::{GrantAction, GrantBinding, IssuedGrant, RequestGrantPayload};

    fn request(project: &str, action: GrantAction) -> RequestGrantPayload {
        RequestGrantPayload {
            project_id: project.to_owned(),
            profile_id: format!("{project}-profile"),
            policy_name: None,
            action,
            confirm_dangerous: true,
            ttl_seconds: 60,
            binding: GrantBinding::new(7, "start"),
        }
    }

    fn issued(id: &str, request: &RequestGrantPayload, expiry: i128) -> IssuedGrant {
        IssuedGrant {
            grant_id: id.to_owned(),
            expires_at_unix_nanos: expiry.to_string(),
            project_id: request.project_id.clone(),
            profile_id: request.profile_id.clone(),
            action: request.action,
            ttl_seconds: 600,
            binding: request.binding.clone(),
        }
    }

    #[test]
    fn grants_match_only_their_exact_scope_and_are_handed_out_once() {
        let pool = PreissuedGrants::default();
        let import = request("one", GrantAction::ImportDotenv);
        pool.add(import.clone(), issued("g1", &import, 100_000_000_000));
        pool.add(import.clone(), issued("g2", &import, 100_000_000_000));

        let mut unconfirmed = import.clone();
        unconfirmed.confirm_dangerous = false;
        let mut other_process = import.clone();
        other_process.binding = GrantBinding::new(8, "start");
        let mut scoped = import.clone();
        scoped.binding = scoped.binding.with_execution("test", "/tmp".into());
        for wanted in [
            request("two", GrantAction::ImportDotenv),
            request("one", GrantAction::ResolveReference),
            unconfirmed,
            other_process,
            scoped,
        ] {
            assert!(pool.take(&wanted, 0).is_none(), "{wanted:?}");
        }
        assert_eq!(pool.missing(vec![import.clone(); 3], 0).len(), 1);
        assert_eq!(pool.take(&import, 0).unwrap().grant_id, "g1");
        assert_eq!(pool.take(&import, 0).unwrap().grant_id, "g2");
        assert!(pool.take(&import, 0).is_none());
        let ids = vec!["g1".to_owned(), "g2".to_owned()];
        assert_eq!(pool.drain_taken(&ids), ids);
        assert_eq!(pool.drain(&ids).len(), 0);
    }

    #[test]
    fn expiring_grants_are_not_handed_out_and_are_drained_for_revocation() {
        let pool = PreissuedGrants::default();
        let import = request("one", GrantAction::ImportDotenv);
        pool.add(import.clone(), issued("old", &import, 4_000_000_000));
        assert_eq!(pool.missing(vec![import.clone()], 0).len(), 1, "an expiring grant is missing");
        assert!(pool.take(&import, 0).is_none(), "within the expiry margin");
        assert_eq!(pool.drain(&["old".to_owned()]), ["old"]);
    }
}
