//! Where a `locket run` writes its `RUN_POLICY` audit row.
//!
//! The capability is acquired before the child spawns. When the agent holds
//! the vault unlocked it reserves the row and keeps only the audit key, so the
//! CLI never reads the OS keychain and a run that outlives the unlock TTL
//! still records its outcome. Otherwise the audit key is loaded locally before
//! the spawn, so no keychain dialog appears after a long run ends.

use locket_crypto::{KeyBytes, KeyPurpose};
use locket_store::{AuditWrite, ProfileRecord, Store};
use zeroize::Zeroizing;

use crate::commands::exec::run::agent_invoke;
use crate::runtime::RuntimeContext;
use crate::runtime::error::CliError;
use crate::{ResolvedProject, load_project_key, now_unix_nanos};

/// Pre-spawn capability to append one `RUN_POLICY` row.
pub enum RunAuditWriter {
    /// The project is not registered in this store; nothing is audited.
    Unregistered,
    /// The agent reserved the row and holds the audit key.
    Agent { reservation_id: String, binding: locket_agent::GrantBinding },
    /// The audit key was loaded locally before the spawn, or loading failed.
    Local(Result<Zeroizing<KeyBytes>, CliError>),
}

impl RunAuditWriter {
    /// Acquires the audit capability for a run of `policy_name` under `profile`.
    /// `agent_unlocked` is the run's single agent probe.
    pub fn acquire(
        context: &RuntimeContext,
        store: &Store,
        resolved: &ResolvedProject,
        profile: &ProfileRecord,
        policy_name: &str,
        agent_unlocked: bool,
    ) -> Self {
        let project_id = resolved.config.project_id.as_str();
        match store.get_project(project_id) {
            Ok(Some(_)) => {}
            Ok(None) => return Self::Unregistered,
            Err(error) => return Self::Local(Err(error.into())),
        }
        if agent_unlocked
            && let Ok(writer) = reserve_via_agent(context, resolved, profile, policy_name)
        {
            return writer;
        }
        Self::Local(load_project_key(context, store, project_id, KeyPurpose::Audit))
    }

    /// Appends the row. Consumes the reservation or local key.
    pub fn write(
        self,
        context: &RuntimeContext,
        store: &mut Store,
        resolved: &ResolvedProject,
        profile: &ProfileRecord,
        audit: &locket_agent::RunPolicyAudit,
    ) -> Result<(), CliError> {
        match self {
            Self::Unregistered => Ok(()),
            Self::Agent { reservation_id, binding } => {
                let request = locket_agent::RecordRunPolicyRequest {
                    reservation_id,
                    binding,
                    audit: audit.clone(),
                };
                let recorded: Result<locket_agent::RecordRunPolicyResponse, _> = agent_invoke(
                    context,
                    locket_agent::AgentMethod::RecordRunPolicy,
                    &request,
                    "record policy run through the agent",
                );
                match recorded {
                    Ok(_) => Ok(()),
                    // The reservation is gone (explicit lock, agent restart):
                    // fall back to the local audit key, as before reservations.
                    Err(error) => {
                        let key = load_project_key(
                            context,
                            store,
                            resolved.config.project_id.as_str(),
                            KeyPurpose::Audit,
                        )
                        .map_err(|_| error);
                        Self::Local(key).write(context, store, resolved, profile, audit)
                    }
                }
            }
            Self::Local(audit_key) => {
                let audit_key = audit_key?;
                let metadata = audit.metadata_json();
                store.append_audit(
                    audit_key.as_ref(),
                    &AuditWrite {
                        project_id: resolved.config.project_id.as_str(),
                        profile_id: Some(&profile.id),
                        action: "RUN_POLICY",
                        status: audit.status.as_str(),
                        secret_name: None,
                        command: Some("run"),
                        metadata_json: &metadata,
                        timestamp: now_unix_nanos()?,
                    },
                )?;
                Ok(())
            }
        }
    }
}

fn reserve_via_agent(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy_name: &str,
) -> Result<RunAuditWriter, CliError> {
    let process = locket_platform::current_process_binding()?;
    let binding = locket_agent::GrantBinding::new(process.pid, process.process_start_time);
    let request = locket_agent::ReserveRunAuditRequest {
        store_path: context.store_path.clone(),
        project_root: resolved.root.clone(),
        project_id: resolved.config.project_id.to_string(),
        profile_id: profile.id.clone(),
        policy_name: policy_name.to_owned(),
        binding: binding.clone(),
    };
    let response: locket_agent::ReserveRunAuditResponse = agent_invoke(
        context,
        locket_agent::AgentMethod::ReserveRunAudit,
        &request,
        "reserve policy run audit",
    )?;
    Ok(RunAuditWriter::Agent { reservation_id: response.reservation_id, binding })
}
