//! Where a `locket run` writes its `RUN_POLICY` audit row.
//!
//! The capability is acquired before the child spawns, after the run's live
//! `RunPolicy` grant. When the agent holds the vault unlocked it reserves the
//! row against that grant and keeps only the audit key, so the CLI never
//! reads the OS keychain and a run that outlives the unlock TTL still records
//! its outcome. Otherwise the audit key is loaded locally before the spawn,
//! so no keychain dialog appears after a long run ends.
//!
//! Each run carries a run id chosen before the spawn, and every writer
//! appends at most one row per run id. The agent keeps a reservation until
//! its row commits, so the CLI retries a failed record once before falling
//! back. If the agent committed the row but its reply was lost, the local
//! fallback finds that row and writes no second one.
//! If the reservation is gone (an explicit lock) and the keychain refuses,
//! the run reports that its row could not be written now and spools the
//! row's metadata to `run-audit-pending/<run_id>.json` beside `store.db`
//! (0600, never a value). The next writer holding the project's audit key
//! appends it with its original timestamp and `delayed: true`: a local-key
//! run, `locket doctor`, or the agent when it next reserves a row for the
//! project. Appending is idempotent on the run id.

use std::io::Write as _;

use locket_crypto::{KeyBytes, KeyPurpose};
use locket_store::{AuditWrite, PendingRunAudit, ProfileRecord, Store};
use zeroize::Zeroizing;

use crate::commands::exec::run::{RunPolicyGrant, agent_invoke};
use crate::runtime::RuntimeContext;
use crate::runtime::error::{CliError, project_not_found_error};
use crate::{ResolvedProject, load_project_key, now_unix_nanos};

/// The run a `RUN_POLICY` row describes.
pub struct RunAuditScope<'a> {
    /// Saved command policy name.
    pub policy_name: &'a str,
    /// Run id chosen before the spawn.
    pub run_id: &'a str,
    /// The run's live launch grant.
    pub grant: &'a RunPolicyGrant,
}

/// Pre-spawn capability to append one `RUN_POLICY` row.
pub enum RunAuditWriter {
    /// The agent reserved the row and holds the audit key.
    Agent { reservation_id: String, binding: locket_agent::GrantBinding },
    /// The audit key was loaded locally before the spawn.
    Local(Zeroizing<KeyBytes>),
}

impl RunAuditWriter {
    /// Acquires the audit capability for one run under `profile`.
    /// `agent_unlocked` is the run's single agent probe.
    ///
    /// Every spawned child must leave exactly one row, so a run that could not
    /// write one (an unregistered project, an audit key that will not load) is
    /// refused here, before the spawn.
    pub fn acquire(
        context: &RuntimeContext,
        store: &Store,
        resolved: &ResolvedProject,
        profile: &ProfileRecord,
        run: &RunAuditScope<'_>,
        agent_unlocked: bool,
    ) -> Result<Self, CliError> {
        let project_id = resolved.config.project_id.as_str();
        if store.get_project(project_id)?.is_none() {
            return Err(project_not_found_error());
        }
        if agent_unlocked && let Ok(writer) = reserve_via_agent(context, resolved, profile, run) {
            return Ok(writer);
        }
        Ok(Self::Local(load_project_key(context, store, project_id, KeyPurpose::Audit)?))
    }

    /// Tells the agent the spawned child's PID, so it observes the child's
    /// lifetime itself. Best effort: a run the agent did not observe is still
    /// recorded, with `observed_by_agent: false`. A local writer has no one to
    /// tell.
    pub fn observe_child(&self, context: &RuntimeContext, run_id: &str, child_pid: u32) {
        let Self::Agent { reservation_id, binding } = self else { return };
        let request = locket_agent::ObserveRunChildRequest {
            reservation_id: reservation_id.clone(),
            binding: binding.clone(),
            run_id: run_id.to_owned(),
            child_pid,
        };
        let _ignored: Result<locket_agent::ObserveRunChildResponse, CliError> = agent_invoke(
            context,
            locket_agent::AgentMethod::ObserveRunChild,
            &request,
            "report the policy child to the agent",
        );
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
        let project_id = resolved.config.project_id.as_str();
        match self {
            Self::Agent { reservation_id, binding } => {
                let request = locket_agent::RecordRunPolicyRequest {
                    reservation_id,
                    binding,
                    audit: audit.clone(),
                };
                let record = || -> Result<locket_agent::RecordRunPolicyResponse, CliError> {
                    agent_invoke(
                        context,
                        locket_agent::AgentMethod::RecordRunPolicy,
                        &request,
                        "record policy run through the agent",
                    )
                };
                // The agent keeps the reservation until the row commits and
                // records idempotently on the run id, so one retry recovers a
                // transient append failure without reading the keychain.
                let Err(error) = record().or_else(|_| record()) else { return Ok(()) };
                // The agent may have committed the row before its reply was
                // lost. Look before loading the key, so a refusing keychain
                // cannot turn a recorded run into an error.
                if store.audit_run_recorded(project_id, "RUN_POLICY", &audit.run_id)? {
                    return Ok(());
                }
                // The reservation is gone (explicit lock, agent restart):
                // fall back to the local audit key, as before reservations.
                let local = load_project_key(context, store, project_id, KeyPurpose::Audit)
                    .and_then(|key| {
                        Self::Local(key).write(context, store, resolved, profile, audit)
                    });
                // Neither writer could append the row: keep its metadata for
                // the next writer that holds the audit key.
                local.map_err(|_| {
                    spool_run_audit(context, project_id, profile, audit);
                    error
                })
            }
            Self::Local(audit_key) => {
                // Rows earlier runs spooled go first, in the order they ran.
                flush_pending_run_audits(context, store, project_id, audit_key.as_ref());
                let metadata = audit.metadata_json();
                store.append_audit_once(
                    audit_key.as_ref(),
                    &AuditWrite {
                        project_id,
                        profile_id: Some(&profile.id),
                        action: "RUN_POLICY",
                        status: audit.status.as_str(),
                        secret_name: None,
                        command: Some("run"),
                        metadata_json: &metadata,
                        timestamp: now_unix_nanos()?,
                    },
                    &audit.run_id,
                )?;
                Ok(())
            }
        }
    }
}

/// Appends rows earlier runs spooled for `project_id`, now that the audit key
/// is in hand. Best effort: a row that cannot be appended stays pending.
pub fn flush_pending_run_audits(
    context: &RuntimeContext,
    store: &mut Store,
    project_id: &str,
    audit_key: &[u8],
) {
    let flushed = store.flush_pending_run_audits(&context.store_path, project_id, audit_key);
    if flushed.appended > 0 {
        let _ignored = writeln!(
            std::io::stderr(),
            "note: recorded {} delayed RUN_POLICY row(s) from earlier runs",
            flushed.appended
        );
    }
}

/// Spools a row no writer could append. Metadata only.
fn spool_run_audit(
    context: &RuntimeContext,
    project_id: &str,
    profile: &ProfileRecord,
    audit: &locket_agent::RunPolicyAudit,
) {
    let pending = PendingRunAudit {
        project_id: project_id.to_owned(),
        profile_id: profile.id.clone(),
        run_id: audit.run_id.clone(),
        status: audit.status.as_str().to_owned(),
        metadata: audit.metadata_json(),
        timestamp: now_unix_nanos().unwrap_or_default(),
    };
    let message = match locket_store::write_pending_run_audit(&context.store_path, &pending) {
        Ok(_) => "warning: the RUN_POLICY row could not be written now; it is queued and \
                  the next `locket run` or `locket doctor` that can read the audit key records it"
            .to_owned(),
        Err(error) => {
            format!("warning: the RUN_POLICY row could not be written or queued: {error}")
        }
    };
    let _ignored = writeln!(std::io::stderr(), "{message}");
}

fn reserve_via_agent(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    run: &RunAuditScope<'_>,
) -> Result<RunAuditWriter, CliError> {
    // The reservation is bound to the grant's binding: this process and the
    // grant's execution scope.
    let binding = run.grant.metadata.binding.clone();
    let request = locket_agent::ReserveRunAuditRequest {
        store_path: context.store_path.clone(),
        project_root: resolved.root.clone(),
        project_id: resolved.config.project_id.to_string(),
        profile_id: profile.id.clone(),
        policy_name: run.policy_name.to_owned(),
        grant_id: run.grant.grant_id.clone(),
        run_id: run.run_id.to_owned(),
        binding: binding.clone(),
    };
    let response: locket_agent::ReserveRunAuditResponse = agent_invoke(
        context,
        locket_agent::AgentMethod::ReserveRunAudit,
        &request,
        "reserve policy run audit",
    )?;
    // The agent stamps the row with the revision it approved itself.
    Ok(RunAuditWriter::Agent { reservation_id: response.reservation_id, binding })
}
