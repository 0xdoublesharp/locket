//! Typed payloads for the `PrepareExec` agent RPC.
//!
//! `PrepareExec` resolves a saved command policy into the precise set of
//! environment variable names the trusted CLI execution path is
//! authorized to inject, plus a TTL hint for the resulting grant. See
//! `docs/specs/agent.md:91-92` and `docs/specs/runtime.md:5-122` for
//! the contract this handler satisfies.
//!
//! The handler enforces unlock + policy lookup, derives the allowed
//! env-name set from the policy's normalized `allowed_secrets` union,
//! picks the `command_kind` from the policy's command spec, issues a
//! live [`GrantAction::PrepareExec`] grant in the in-memory grant
//! table, and surfaces the grant id on the response so callers
//! (`policy doctor`, the CLI execution path) can reuse it for the
//! follow-up `ResolveReference` calls without issuing a second
//! `RequestGrant` round-trip.
//!
//! No audit row is emitted at the prepare-exec stage. The data-model
//! spec (`docs/specs/data-model.md:296-300`) classifies `PrepareExec`
//! as agent-internal, with the externally observable audit row written
//! at the eventual `RUN`/`EXEC` step. The audit ledger therefore
//! intentionally remains untouched here.

use std::path::{Path, PathBuf};

use locket_core::{CommandPolicy, CommandSpec, LocketError};
use serde::{Deserialize, Serialize};

use crate::envelope::{ErrorEnvelope, RequestEnvelope, ResponseEnvelope, SuccessEnvelope};
use crate::grant::{GrantAction, GrantBinding, RequestGrantPayload};
use crate::policies::{TrustedPolicySource, indexed_policy_source_path};
use crate::server::AgentSocketState;
use crate::unlock_cache::UnlockEntry;

/// Wire `error` value used when the vault is locked.
const ERROR_UNLOCK_REQUIRED: &str = "UnlockRequired";
/// Wire `error` value used when the named policy cannot be resolved.
const ERROR_POLICY_NOT_FOUND: &str = "PolicyNotFound";
/// Wire `error` value used for transient grant id generation failures.
const ERROR_PROTOCOL: &str = "ProtocolError";

/// Redacted denial message returned to clients when the vault is
/// locked.
const UNLOCK_REQUIRED_MESSAGE: &str =
    "vault is locked; unlock required before preparing a command policy";
/// Redacted denial message returned to clients when the policy is
/// missing.
const POLICY_NOT_FOUND_MESSAGE: &str = "command policy not found";

/// Request payload for `PrepareExec`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PrepareExecRequest {
    /// Name of the saved command policy to prepare.
    pub policy_name: String,
    /// Profile id whose secrets the policy should resolve against.
    pub profile_id: String,
    /// Project id whose durable policy approval should be consulted.
    pub project_id: String,
    /// Explicit confirmation to prepare execution against a dangerous profile.
    #[serde(default)]
    pub confirm_dangerous: bool,
    /// Caller's process binding for the issued grant.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binding: Option<GrantBinding>,
}

/// Response payload for `PrepareExec`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct PrepareExecResponse {
    /// Environment variable names the executor is authorized to inject.
    /// The list is metadata only: no values are exposed here.
    pub allowed_env_names: Vec<String>,
    /// Shape of the command invocation, e.g. `"argv"` or `"shell"`.
    pub command_kind: String,
    /// Time-to-live hint, in seconds, for the prepared invocation.
    pub ttl_seconds: u32,
    /// Opaque id of the live [`GrantAction::PrepareExec`] grant the
    /// agent issued for this prepare.
    pub grant_id: String,
}

/// Handler for `PrepareExec`.
///
/// Looks up the named policy for the active project, validates that
/// the agent is unlocked, issues a live grant for
/// [`GrantAction::PrepareExec`], and returns the policy's allowed env
/// names, command kind, grant TTL, and live grant id.
#[cfg(test)]
pub async fn handle_prepare_exec(
    request: &RequestEnvelope,
    state: &crate::server::AgentSocketState,
    now_unix_nanos: i128,
    observed_pid: Option<u32>,
) -> ResponseEnvelope {
    let peer = observed_pid.map(|pid| crate::PeerIdentity::new(state.daemon_uid, Some(pid), 0));
    handle_prepare_exec_with_peer(request, state, now_unix_nanos, peer).await
}

/// Handle a prepare request with the identity observed by the local transport.
#[allow(clippy::too_many_lines)]
pub async fn handle_prepare_exec_with_peer(
    request: &RequestEnvelope,
    state: &crate::server::AgentSocketState,
    now_unix_nanos: i128,
    peer: Option<crate::PeerIdentity>,
) -> ResponseEnvelope {
    let observed_pid = peer.and_then(|peer| peer.pid);
    let Ok(typed) = serde_json::from_value::<PrepareExecRequest>(request.payload.clone()) else {
        return protocol_error(request, "invalid PrepareExec payload");
    };
    let project_id = typed.project_id.as_str();

    // Verify the project is unlocked. The unlock cache lookup is the
    // same gate the reveal/copy/resolve handlers use, so prepare-exec
    // shares the same fail-closed semantics.
    let unlocked = {
        let cache = state.unlock_cache.lock().await;
        cache.lookup(project_id).is_some()
    };
    if !unlocked {
        crate::degraded_audit::record_locked_refusal(
            "PREPARE_EXEC",
            Some(project_id),
            "agent.PrepareExec",
            state.canonical_store_path(),
            now_unix_nanos,
        );
        return typed_error(
            request,
            ERROR_UNLOCK_REQUIRED,
            UNLOCK_REQUIRED_MESSAGE,
            LocketError::UnlockRequired,
        );
    }

    let Some(binding) = typed.binding.or_else(|| prepare_binding(observed_pid)) else {
        return typed_error(
            request,
            "AccessDenied",
            "connecting process identity is unavailable",
            LocketError::AccessDenied,
        );
    };
    let mut grant_payload = RequestGrantPayload {
        project_id: project_id.to_owned(),
        profile_id: typed.profile_id.clone(),
        policy_name: Some(typed.policy_name),
        action: GrantAction::PrepareExec,
        confirm_dangerous: typed.confirm_dangerous,
        ttl_seconds: 1,
        binding,
    };
    let approved = match authorize_preparation(request, state, &grant_payload).await {
        Ok(approved) => approved,
        Err(response) => return response,
    };
    grant_payload.ttl_seconds = approved.policy.ttl.as_secs();
    let Some(peer) = peer.filter(|peer| peer.pid.is_some()) else {
        return typed_error(
            request,
            "AccessDenied",
            "connecting process identity is unavailable",
            LocketError::AccessDenied,
        );
    };
    let delegated = peer.pid != Some(grant_payload.binding.pid);
    let delegated_by = if delegated {
        prepare_binding(peer.pid).filter(|binding| peer.matches_binding(binding))
    } else {
        None
    };
    if !crate::grant::constrain_peer_grant(&mut grant_payload, peer)
        || (delegated && delegated_by.is_none())
    {
        return typed_error(
            request,
            "AccessDenied",
            "grant binding does not match the connecting process",
            LocketError::AccessDenied,
        );
    }
    let grant_audit = match crate::server::authorize_prepared_grant(
        request,
        state,
        &grant_payload,
        now_unix_nanos,
        approved.policy.require_user_verification,
    )
    .await
    {
        Ok(audit) => audit,
        Err(response) => return response,
    };
    let ttl_seconds = grant_payload.ttl_seconds;
    let ttl_nanos = i128::from(ttl_seconds).saturating_mul(1_000_000_000);
    let cache = state.unlock_cache.lock().await;
    let issue_now =
        if grant_audit.is_some() { crate::server::current_unix_nanos() } else { now_unix_nanos };
    let grant_id = {
        let mut grants = state.grants.lock().await;
        if let Err(response) =
            recheck_preparation(request, state, &grant_payload, cache.lookup(project_id), &approved)
        {
            return response;
        }
        if let Ok(record) = grants.issue_with_peer(
            grant_payload,
            issue_now,
            issue_now.saturating_add(ttl_nanos),
            peer,
            delegated_by,
        ) {
            if let Some(mut audit) = grant_audit
                && crate::server::append_grant_verification_audit(&mut audit, &record, issue_now)
                    .is_err()
            {
                let _ = grants.revoke(&record.grant_id);
                drop(grants);
                return crate::server::error_response(
                    request,
                    "AuditIntegrityFailed",
                    "could not audit grant approval",
                );
            }
            drop(grants);
            record.grant_id
        } else {
            drop(grants);
            return typed_error(
                request,
                ERROR_PROTOCOL,
                "failed to allocate grant id",
                LocketError::CorruptDb,
            );
        }
    };
    drop(cache);

    let response = PrepareExecResponse {
        allowed_env_names: approved
            .policy
            .allowed_secrets
            .iter()
            .map(ToString::to_string)
            .collect(),
        command_kind: match approved.policy.command {
            CommandSpec::Argv(_) => "argv".to_owned(),
            CommandSpec::Shell(_) => "shell".to_owned(),
        },
        ttl_seconds: u32::try_from(ttl_seconds).unwrap_or(u32::MAX),
        grant_id,
    };
    serde_json::to_value(&response).map_or_else(
        |_| protocol_error(request, "failed to serialize PrepareExec response"),
        |payload| ResponseEnvelope::Success(SuccessEnvelope::new(request.id.clone(), payload)),
    )
}

fn prepare_binding(observed_pid: Option<u32>) -> Option<GrantBinding> {
    let pid = observed_pid?;
    let live = locket_platform::process_binding_for_pid(pid).ok()?;
    Some(GrantBinding::new(pid, live.process_start_time))
}

#[derive(Eq, PartialEq)]
pub struct ApprovedPreparation {
    pub policy: CommandPolicy,
    digest: String,
    root: PathBuf,
    unlock_generation: u64,
}

pub async fn authorize_preparation(
    request: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &RequestGrantPayload,
) -> Result<ApprovedPreparation, ResponseEnvelope> {
    let cache = state.unlock_cache.lock().await;
    load_preparation(request, state, payload, cache.lookup(&payload.project_id))
}

pub fn recheck_preparation(
    request: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &RequestGrantPayload,
    entry: Option<&UnlockEntry>,
    approved: &ApprovedPreparation,
) -> Result<(), ResponseEnvelope> {
    let current = load_preparation(request, state, payload, entry)?;
    if &current != approved {
        return Err(policy_scope_denied(request));
    }
    Ok(())
}

fn load_preparation(
    request: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &RequestGrantPayload,
    entry: Option<&UnlockEntry>,
) -> Result<ApprovedPreparation, ResponseEnvelope> {
    let entry = entry.ok_or_else(|| {
        typed_error(
            request,
            ERROR_UNLOCK_REQUIRED,
            UNLOCK_REQUIRED_MESSAGE,
            LocketError::UnlockRequired,
        )
    })?;
    let policy_name = payload.policy_name.as_deref().ok_or_else(|| policy_scope_denied(request))?;
    let path = state
        .canonical_store_path()
        .or_else(|| entry.audit_context().map(|context| context.store_path.as_path()))
        .ok_or_else(|| policy_scope_denied(request))?;
    let (store, _) = state
        .open_store(path, entry.store_identity.as_ref(), true)
        .map_err(|_| policy_scope_denied(request))?;
    let index = store
        .get_command_policy_index(&payload.project_id, policy_name)
        .map_err(|_| policy_scope_denied(request))?
        .ok_or_else(|| {
            typed_error(
                request,
                ERROR_POLICY_NOT_FOUND,
                POLICY_NOT_FOUND_MESSAGE,
                LocketError::PolicyNotFound,
            )
        })?;
    let source = indexed_policy_source_path(&index)
        .and_then(|path| TrustedPolicySource::read(&store, &payload.project_id, path))
        .ok_or_else(|| policy_scope_denied(request))?;
    let digest = source.approved_digest(&index).ok_or_else(|| policy_scope_denied(request))?;
    let cwd = preparation_directory(payload, policy_name, &source.root)
        .ok_or_else(|| policy_scope_denied(request))?;
    let expected = crate::resolve::effective_policy_profile_name(
        &source.document,
        &source.root,
        cwd,
        source.default_profile(),
    )
    .ok_or_else(|| policy_scope_denied(request))?;
    let profile = store
        .get_profile_by_name(&payload.project_id, expected)
        .map_err(|_| policy_scope_denied(request))?
        .filter(|profile| profile.id == payload.profile_id)
        .ok_or_else(|| policy_scope_denied(request))?;
    if profile.dangerous && !payload.confirm_dangerous {
        return Err(typed_error(
            request,
            "ConfirmationFailed",
            "dangerous profile requires explicit confirmation",
            LocketError::ConfirmationFailed,
        ));
    }
    let policy = source
        .document
        .effective_command(policy_name, &source.root, cwd)
        .ok_or_else(|| policy_scope_denied(request))?;
    Ok(ApprovedPreparation {
        policy,
        digest: digest.to_owned(),
        root: source.root,
        unlock_generation: entry.unlock_generation(),
    })
}

fn preparation_directory<'a>(
    payload: &'a RequestGrantPayload,
    policy_name: &str,
    root: &'a Path,
) -> Option<&'a Path> {
    let Some(scope) = &payload.binding.execution else { return Some(root) };
    (scope.policy_name == policy_name
        && scope.cwd.starts_with(root)
        && scope.cwd.canonicalize().ok().as_ref() == Some(&scope.cwd)
        && scope.cwd.is_dir())
    .then_some(scope.cwd.as_path())
}

fn policy_scope_denied(request: &RequestEnvelope) -> ResponseEnvelope {
    typed_error(
        request,
        "AccessDenied",
        "command policy must have a current approval for this directory and profile; review locket.toml and run `locket policy refresh <name>`",
        LocketError::AccessDenied,
    )
}

#[cfg(test)]
pub fn install_approved_policy_fixture(
    store: &mut locket_store::Store,
    root: &Path,
    source: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest as _, Sha256};

    let root = root.canonicalize()?;
    let path = root.join("locket.toml");
    let document: toml::Value = toml::from_str(source)?;
    let project_id = document.get("project_id").and_then(toml::Value::as_str).ok_or("project")?;
    let policies = document.get("commands").and_then(toml::Value::as_table).ok_or("commands")?;
    let root_hash = Sha256::digest(root.to_string_lossy().as_bytes()).into();
    store.trust_project_root(project_id, &root_hash, root.to_str(), 1)?;
    std::fs::write(&path, source)?;
    for (name, policy) in policies {
        store.upsert_command_policy_index(
            project_id,
            name,
            &serde_json::to_value(policy)?,
            &serde_json::json!({
                "source_path": path,
                "source_digest": locket_core::policy::policy_source_digest(&document, name)?,
            }),
            1,
            None,
        )?;
    }
    Ok(())
}

fn protocol_error(request: &RequestEnvelope, message: &str) -> ResponseEnvelope {
    ResponseEnvelope::Error(ErrorEnvelope::new(request.id.clone(), ERROR_PROTOCOL, message, false))
}

fn typed_error(
    request: &RequestEnvelope,
    error: &'static str,
    message: impl Into<String>,
    _kind: LocketError,
) -> ResponseEnvelope {
    ResponseEnvelope::Error(ErrorEnvelope::new(request.id.clone(), error, message, false))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    #![allow(clippy::panic)]

    use super::{PrepareExecRequest, PrepareExecResponse, handle_prepare_exec};
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::grant::GrantBinding;
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use crate::unlock_cache::{UnlockEntry, UnlockMethod};
    use serde_json::json;
    use std::time::Duration;

    const PROJECT_ID: &str = "lk_proj_prepare_exec";
    const PROFILE_ID: &str = "lk_prof_dev";
    const POLICY_NAME: &str = "deploy-staging";

    async fn unlocked_state(
        directory: &tempfile::TempDir,
        policy: &str,
    ) -> Result<AgentSocketState, Box<dyn std::error::Error>> {
        let store_path = directory.path().join("store.db");
        let mut store = locket_store::Store::open(&store_path)?;
        store.initialize_schema()?;
        store.insert_project_if_absent(PROJECT_ID, "Prepare fixture", 1)?;
        store.insert_profile_if_absent(PROFILE_ID, PROJECT_ID, "dev", false, 1)?;
        super::install_approved_policy_fixture(
            &mut store,
            directory.path(),
            &format!(
                "schema_version=1\nproject_id='{PROJECT_ID}'\ndefault_profile='dev'\n[commands.{POLICY_NAME}]\n{policy}"
            ),
        )?;
        let state = AgentSocketState::locked("test-version").with_canonical_store_path(store_path);
        state.unlock_cache.lock().await.insert(
            PROJECT_ID.to_owned(),
            UnlockEntry::new(vec![7_u8; 32], 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        Ok(state)
    }

    fn request_payload(project_id: Option<&str>) -> serde_json::Value {
        let mut payload = json!({
            "policy_name": POLICY_NAME,
            "profile_id": PROFILE_ID,
        });
        if let Some(project_id) = project_id {
            payload.as_object_mut().unwrap().insert("project_id".to_owned(), json!(project_id));
        }
        payload
    }

    #[test]
    fn prepare_exec_request_round_trips_through_json() -> Result<(), serde_json::Error> {
        let request = PrepareExecRequest {
            policy_name: "deploy-staging".to_owned(),
            profile_id: "profile-staging".to_owned(),
            project_id: PROJECT_ID.to_owned(),
            confirm_dangerous: false,
            binding: Some(GrantBinding::new(123, "start")),
        };

        let value = serde_json::to_value(&request)?;
        let decoded: PrepareExecRequest = serde_json::from_value(value.clone())?;

        assert_eq!(decoded, request);
        assert_eq!(value["policy_name"], "deploy-staging");
        assert_eq!(value["profile_id"], "profile-staging");
        assert_eq!(value["project_id"], PROJECT_ID);
        Ok(())
    }

    #[test]
    fn prepare_exec_response_round_trips_through_json() -> Result<(), serde_json::Error> {
        let response = PrepareExecResponse {
            allowed_env_names: vec!["DATABASE_URL".to_owned(), "API_TOKEN".to_owned()],
            command_kind: "argv".to_owned(),
            ttl_seconds: 60,
            grant_id: "lk_grant_0123456789abcdef0123456789abcdef".to_owned(),
        };

        let value = serde_json::to_value(&response)?;
        let decoded: PrepareExecResponse = serde_json::from_value(value.clone())?;

        assert_eq!(decoded, response);
        assert_eq!(value["command_kind"], "argv");
        assert_eq!(value["ttl_seconds"], 60);
        assert_eq!(value["grant_id"], "lk_grant_0123456789abcdef0123456789abcdef");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_prepare_exec_returns_policy_env_names_and_ttl()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let state = unlocked_state(
            &directory,
            "argv=['deploy']\nrequired_secrets=['DATABASE_URL','API_TOKEN']\nttl='900s'\n",
        )
        .await?;
        let envelope = RequestEnvelope::new(
            "req-prepare",
            AgentMethod::PrepareExec,
            request_payload(Some(PROJECT_ID)),
        );

        let response = handle_prepare_exec(&envelope, &state, 1, Some(std::process::id())).await;
        let ResponseEnvelope::Success(success) = response else {
            return Err("expected success envelope".into());
        };
        assert_eq!(success.id, "req-prepare");
        let decoded: PrepareExecResponse = serde_json::from_value(success.payload)?;
        assert_eq!(decoded.allowed_env_names, vec!["API_TOKEN", "DATABASE_URL"]);
        assert_eq!(decoded.command_kind, "argv");
        assert_eq!(decoded.ttl_seconds, 900);

        // The response surfaces the live grant id so callers can
        // resolve `lk://` references without a second RequestGrant
        // round-trip. The id must match the typed `lk_grant_<32 hex>`
        // shape minted by `locket_core::id::GrantId::generate`.
        assert!(
            decoded.grant_id.starts_with("lk_grant_"),
            "grant_id must be lk_grant_ prefixed: {}",
            decoded.grant_id
        );
        let suffix = decoded.grant_id.strip_prefix("lk_grant_").ok_or("grant_id prefix missing")?;
        assert_eq!(suffix.len(), 32, "lk_grant_ suffix must be 32 hex chars");
        assert!(suffix.chars().all(|c| c.is_ascii_hexdigit()));

        // Issuing a grant must record exactly one record in the table,
        // and the live record must have the PrepareExec action.
        let action = {
            let grants = state.grants.lock().await;
            assert_eq!(grants.len(), 1);
            grants.get(&decoded.grant_id).ok_or("grant record missing")?.action
        };
        assert_eq!(action, crate::grant::GrantAction::PrepareExec);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_prepare_exec_emits_shell_command_kind() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let state = unlocked_state(
            &directory,
            "shell='deploy'\nrequired_secrets=['DEPLOY_TOKEN']\nttl='120s'\n",
        )
        .await?;
        let envelope = RequestEnvelope::new(
            "req-shell",
            AgentMethod::PrepareExec,
            request_payload(Some(PROJECT_ID)),
        );

        let response = handle_prepare_exec(&envelope, &state, 1, Some(std::process::id())).await;
        let ResponseEnvelope::Success(success) = response else {
            return Err("expected success envelope".into());
        };
        let decoded: PrepareExecResponse = serde_json::from_value(success.payload)?;
        assert_eq!(decoded.command_kind, "shell");
        assert_eq!(decoded.ttl_seconds, 120);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_prepare_exec_uses_the_parsed_policy_default_ttl()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let state = unlocked_state(&directory, "argv=['deploy']\n").await?;
        let envelope = RequestEnvelope::new(
            "req-default-ttl",
            AgentMethod::PrepareExec,
            request_payload(Some(PROJECT_ID)),
        );

        let response = handle_prepare_exec(&envelope, &state, 1, Some(std::process::id())).await;
        let ResponseEnvelope::Success(success) = response else {
            return Err("expected success envelope".into());
        };
        let decoded: PrepareExecResponse = serde_json::from_value(success.payload)?;
        assert_eq!(
            u64::from(decoded.ttl_seconds),
            locket_core::policy::DEFAULT_COMMAND_POLICY_TTL_SECONDS
        );
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_prepare_exec_returns_unlock_required_when_locked()
    -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let store_path = dir.path().join("store.db");
        let state = AgentSocketState::locked("test-version").with_canonical_store_path(store_path);
        let envelope = RequestEnvelope::new(
            "req-locked",
            AgentMethod::PrepareExec,
            request_payload(Some(PROJECT_ID)),
        );

        let response = handle_prepare_exec(&envelope, &state, 1, None).await;
        let ResponseEnvelope::Error(error) = response else {
            return Err("expected error envelope".into());
        };
        assert_eq!(error.error, "UnlockRequired");
        assert!(state.grants.lock().await.is_empty());

        let log_path = dir.path().join(locket_platform::DEGRADED_AUDIT_LOG_FILENAME);
        let body = std::fs::read_to_string(&log_path)?;
        assert!(body.contains("PREPARE_EXEC"), "{body}");
        assert!(body.contains(PROJECT_ID), "{body}");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_prepare_exec_returns_policy_not_found_for_missing_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let state = unlocked_state(&directory, "argv=['deploy']\n").await?;
        let store = locket_store::Store::open(directory.path().join("store.db"))?;
        store.connection().execute("DELETE FROM command_policies", [])?;
        let envelope = RequestEnvelope::new(
            "req-missing",
            AgentMethod::PrepareExec,
            request_payload(Some(PROJECT_ID)),
        );

        let response = handle_prepare_exec(&envelope, &state, 1, Some(std::process::id())).await;
        let ResponseEnvelope::Error(error) = response else {
            panic!("expected error envelope");
        };
        assert_eq!(error.error, "PolicyNotFound");
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_prepare_exec_rejects_malformed_payload_with_protocol_error() {
        let state = AgentSocketState::locked("test-version");
        let envelope = RequestEnvelope::new(
            "req-bad",
            AgentMethod::PrepareExec,
            json!({"policy_name": 1, "profile_id": null}),
        );

        let response = handle_prepare_exec(&envelope, &state, 1, None).await;
        let ResponseEnvelope::Error(error) = response else {
            panic!("expected error envelope");
        };
        assert_eq!(error.error, "ProtocolError");
    }

    #[tokio::test(flavor = "current_thread")]
    async fn handle_prepare_exec_requires_project_id() {
        let state = AgentSocketState::locked("test-version");
        let envelope =
            RequestEnvelope::new("req-no-project", AgentMethod::PrepareExec, request_payload(None));

        let response = handle_prepare_exec(&envelope, &state, 1, None).await;
        let ResponseEnvelope::Error(error) = response else {
            panic!("expected error envelope");
        };
        assert_eq!(error.error, "ProtocolError");
    }
}
