//! Writes approved command policy index rows and their `POLICY_UPDATE` audit.
//!
//! When the project's audit key loads without any keychain dialog, the CLI
//! writes the rows itself, at no prompt. Otherwise, when the agent holds the
//! project vault unlocked, the agent's `ApproveCommandPolicies` writes them
//! with its audit key, so approval shows no keychain dialog. The human's
//! typed confirmation stays in the CLI; the `ApplyPolicy` grant that
//! authorizes the agent write is requested only after it. Without either,
//! the CLI loads the audit key as before, which may show a dialog.

use std::collections::BTreeMap;

use locket_agent::{
    ApproveCommandPoliciesRequest, ApproveCommandPoliciesResponse, GrantAction, GrantBinding,
    MutationScope, PolicyApproval, PolicyApprovalOperation, RequestGrantPayload,
};
use locket_core::PolicyDocument;
use locket_crypto::KeyPurpose;
use locket_store::{AuditContext, AuditWrite, Store};
use serde_json::json;

use crate::commands::agent::{AgentVaultState, probe_current_agent_vault};
use crate::commands::exec::run::{agent_invoke, revoke_agent_grant};
use crate::commands::grant_batch::{GrantBatch, batch_ttl_seconds, request_grant_batch};
use crate::commands::policy::{policy_json, policy_update_metadata};
use crate::runtime::error::typed_cli_error;
use crate::runtime::key_access::load_project_key_silently;
use crate::{
    CliError, LOCKET_TOML, ResolvedProject, RuntimeContext, default_profile, load_project_key,
    metadata_invalid_error, now_unix_nanos, open_store,
};

/// Lifetime of one approval grant: it covers a single agent write.
const APPROVAL_GRANT_TTL_SECONDS: u64 = 60;

/// Writes the approved index rows of one project.
pub enum PolicyIndexWriter {
    /// The agent holds the vault unlocked and writes with its audit key.
    Agent(Box<AgentApproval>),
    /// The audit key was loaded locally.
    Local { store: Store, audit_key: zeroize::Zeroizing<locket_crypto::KeyBytes> },
}

/// An `ApplyPolicy` grant held for one project's approval, revoked on drop.
pub struct AgentApproval {
    context: RuntimeContext,
    scope: MutationScope,
}

impl Drop for AgentApproval {
    fn drop(&mut self) {
        if let Some(grant_id) = &self.scope.grant_id {
            revoke_agent_grant(&self.context, grant_id);
        }
    }
}

impl PolicyIndexWriter {
    /// Gets ready to approve policies of `resolved`: loads the audit key
    /// when it needs no keychain dialog, else takes or requests the agent
    /// grant when the agent holds the vault unlocked, else loads the audit
    /// key interactively. Returns `None` when the project is not registered.
    ///
    /// Call it after the user confirmed: the grant request may verify the
    /// user, and either path fails here, before any file is written.
    pub fn open(
        context: &RuntimeContext,
        resolved: &ResolvedProject,
    ) -> Result<Option<Self>, CliError> {
        let project_id = resolved.config.project_id.as_str();
        let store = open_store(context)?;
        if store.get_project(project_id)?.is_none() {
            return Ok(None);
        }
        if let Some(audit_key) =
            load_project_key_silently(context, &store, project_id, KeyPurpose::Audit)
        {
            return Ok(Some(Self::Local { store, audit_key }));
        }
        if agent_holds_vault(context, project_id)? {
            let request = approval_grant_request(&store, resolved)?;
            let grant_id = approval_grant(context, &request)?;
            let scope = MutationScope {
                store_path: context.store_path.clone(),
                project_root: resolved.root.clone(),
                project_id: request.project_id,
                profile_id: request.profile_id,
                grant_id: Some(grant_id),
                binding: Some(request.binding),
                allow_explicit_profile: false,
            };
            let approval = AgentApproval { context: context.clone(), scope };
            return Ok(Some(Self::Agent(Box::new(approval))));
        }
        let audit_key = load_project_key(context, &store, project_id, KeyPurpose::Audit)?;
        Ok(Some(Self::Local { store, audit_key }))
    }

    /// Approves `names` exactly as they stand in `raw_document`, which the
    /// user reviewed and which must still be the saved `locket.toml`.
    pub fn approve(
        &mut self,
        source: &ResolvedProject,
        raw_document: &toml::Value,
        policy_document: &PolicyDocument,
        names: &[String],
        operation: PolicyApprovalOperation,
    ) -> Result<(), CliError> {
        self.approve_reviewed(
            source,
            raw_document,
            policy_document,
            names,
            operation,
            &BTreeMap::new(),
        )
    }

    pub fn approve_reviewed(
        &mut self,
        source: &ResolvedProject,
        raw_document: &toml::Value,
        policy_document: &PolicyDocument,
        names: &[String],
        operation: PolicyApprovalOperation,
        script_hashes: &BTreeMap<String, String>,
    ) -> Result<(), CliError> {
        match self {
            Self::Agent(approval) => {
                if operation == PolicyApprovalOperation::SetupSimple {
                    return Err(metadata_invalid_error(
                        "setup_simple policy approval is only permitted during local setup",
                    ));
                }
                let policies = names
                    .iter()
                    .map(|name| {
                        Ok(PolicyApproval {
                            name: name.clone(),
                            source_digest: locket_core::policy::policy_source_digest(
                                raw_document,
                                name,
                            )?,
                            script_sha256: script_hashes.get(name).cloned(),
                        })
                    })
                    .collect::<Result<Vec<_>, CliError>>()?;
                let request = ApproveCommandPoliciesRequest {
                    scope: approval.scope.clone(),
                    operation,
                    policies,
                };
                let response: ApproveCommandPoliciesResponse = agent_invoke(
                    &approval.context,
                    locket_agent::AgentMethod::ApproveCommandPolicies,
                    &request,
                    "approve command policies",
                )?;
                if response.approved != names {
                    return Err(metadata_invalid_error(
                        "agent approved a different set of command policies",
                    ));
                }
            }
            Self::Local { store, audit_key } => {
                store.with_atomic_write(|store| {
                    for name in names {
                        let mut metadata = policy_update_metadata(operation.as_str(), name);
                        operation.add_setup_audit_fields(
                            &mut metadata,
                            script_hashes.get(name).map(String::as_str),
                        );
                        upsert_local(
                            store,
                            audit_key,
                            source,
                            raw_document,
                            policy_document,
                            name,
                            &metadata,
                        )?;
                    }
                    Ok::<_, CliError>(())
                })?;
            }
        }
        Ok(())
    }
}

fn upsert_local(
    store: &mut Store,
    audit_key: &locket_crypto::KeyBytes,
    source: &ResolvedProject,
    raw_document: &toml::Value,
    policy_document: &PolicyDocument,
    policy_name: &str,
    metadata: &serde_json::Value,
) -> Result<(), CliError> {
    let project_id = source.config.project_id.as_str();
    let raw_policy_json = policy_json(raw_document, policy_name)?;
    let policy = policy_document.commands.get(policy_name).ok_or_else(|| {
        metadata_invalid_error(format!("command policy missing after validation: {policy_name}"))
    })?;
    let mut normalized_json = locket_agent::normalized_policy_json(policy);
    normalized_json["source_path"] = json!(source.root.join(LOCKET_TOML));
    normalized_json["source_digest"] =
        json!(locket_core::policy::policy_source_digest(raw_document, policy_name)?);
    let timestamp = now_unix_nanos()?;
    let audit = AuditWrite {
        project_id,
        profile_id: None,
        action: "POLICY_UPDATE",
        status: "SUCCESS",
        secret_name: None,
        command: Some("policy"),
        metadata_json: metadata,
        timestamp,
    };
    store.upsert_command_policy_index(
        project_id,
        policy_name,
        &raw_policy_json,
        &normalized_json,
        timestamp,
        Some(AuditContext { key: audit_key, write: &audit }),
    )?;
    Ok(())
}

/// Whether approval of `project_id` goes through the agent. An agent of
/// another version is refused rather than bypassed.
fn agent_holds_vault(context: &RuntimeContext, project_id: &str) -> Result<bool, CliError> {
    Ok(probe_current_agent_vault(context, project_id, "approve command policies")?
        == AgentVaultState::Unlocked)
}

/// The `ApplyPolicy` grant one project's approval requests, for its default
/// profile and this process.
fn approval_grant_request(
    store: &Store,
    resolved: &ResolvedProject,
) -> Result<RequestGrantPayload, CliError> {
    let profile = default_profile(store, &resolved.config)?;
    let process = locket_platform::current_process_binding()?;
    Ok(RequestGrantPayload {
        project_id: resolved.config.project_id.to_string(),
        profile_id: profile.id,
        policy_name: None,
        action: GrantAction::ApplyPolicy,
        // The user typed the approval phrase, which is the confirmation a
        // dangerous default profile needs.
        confirm_dangerous: profile.dangerous,
        ttl_seconds: APPROVAL_GRANT_TTL_SECONDS,
        binding: GrantBinding::new(process.pid, process.process_start_time),
    })
}

/// A pooled grant for `request`, or a fresh one.
fn approval_grant(
    context: &RuntimeContext,
    request: &RequestGrantPayload,
) -> Result<String, CliError> {
    if let Some(grant_id) = crate::commands::grant_batch::take_preissued(context, request) {
        return Ok(grant_id);
    }
    let response: serde_json::Value = agent_invoke(
        context,
        locket_agent::AgentMethod::RequestGrant,
        request,
        "request policy approval grant",
    )?;
    response["grant_id"].as_str().map(str::to_owned).ok_or_else(|| {
        typed_cli_error(locket_core::LocketError::GrantRequired, "agent issued no approval grant")
    })
}

/// Asks the agent once for the approval grant of every project in
/// `projects` whose audit key needs a keychain dialog and which the agent
/// holds unlocked, so approving several projects costs at most one user
/// verification. Call it after the typed confirmation.
pub fn request_approval_grants<'a>(
    context: &RuntimeContext,
    projects: impl IntoIterator<Item = &'a ResolvedProject>,
) -> Result<Option<GrantBatch>, CliError> {
    let store = open_store(context)?;
    let mut requests = Vec::new();
    for resolved in projects {
        let project_id = resolved.config.project_id.as_str();
        if store.get_project(project_id)?.is_some()
            && load_project_key_silently(context, &store, project_id, KeyPurpose::Audit).is_none()
            && agent_holds_vault(context, project_id)?
        {
            requests.push(approval_grant_request(&store, resolved)?);
        }
    }
    if requests.is_empty() {
        return Ok(None);
    }
    let ttl = batch_ttl_seconds(APPROVAL_GRANT_TTL_SECONDS, 10, requests.len());
    request_grant_batch(context, requests, ttl)
}
