//! Agent-held `RUN_POLICY` audit reservations.
//!
//! `locket run` reserves its audit row before it spawns the child. A
//! reservation needs the run's live `RunPolicy` grant for the same project,
//! profile, policy and process binding, and the agent itself checks that the
//! policy is approved for that profile. While the vault is unlocked, the
//! agent unwraps only the project's audit key and keeps it against a
//! single-use reservation bound to the launching CLI process, project,
//! profile, policy, approved policy revision, and run id. When the child
//! ends, `RecordRunPolicy` has the agent build and append the row itself,
//! stamped with the approved revision, so the CLI never reads the OS keychain
//! and a run that outlives the unlock TTL still records its outcome. The
//! reservation is consumed only once the row commits: a failed append leaves
//! it in place for the CLI's retry. Recording is idempotent on the run id: a
//! retry after a lost reply returns `recorded` without a second row.
//!
//! Once the child exists, `ObserveRunChild` reports its PID. The agent checks
//! that the PID is alive and that its parent is the reserving CLI process,
//! then polls it every 250 ms itself. When the row is recorded, an
//! uptime-based success (`ended_by` `interrupt` or `deadline`) needs an
//! agent-observed lifetime of at least the row's `ready_after_ms`, less
//! 500 ms of slack; the row carries `observed_by_agent` and
//! `observed_uptime_ms`. A run whose child was never reported is recorded with
//! `observed_by_agent: false`, and fleet readiness does not count its
//! uptime-based success. Exit codes stay launcher-reported: the agent sees
//! the child live and die, not how it exited.
//!
//! The reserved key can only append audit rows: it cannot decrypt secrets.
//! An idle-timeout expiry keeps reservations so long dev servers still record
//! their outcome; an explicit lock, an OS session lock, a team-sync
//! invalidation, and agent shutdown discard them. Reservations of launchers
//! that exited without recording are purged on the next reservation.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use locket_crypto::KeyBytes;
use locket_platform::LocalUserVerificationMethod;
use locket_store::{AuditWrite, Store};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::{MUTATION_LOCK, MutationError, MutationScope, context, failure, metadata, storage};
use crate::envelope::{RequestEnvelope, ResponseEnvelope};
use crate::grant::{GrantAction, GrantBinding, GrantValidation};
use crate::keys::{StoreFileIdentity, master_key_array, unwrap_audit_key_with_master};
use crate::peer_cred::PeerIdentity;

/// Longest time a reservation waits for its run to finish.
pub const RUN_AUDIT_RESERVATION_MAX_SECONDS: u64 = 24 * 60 * 60;
/// Live reservations kept at once; older expired entries are purged first.
const MAX_LIVE_RESERVATIONS: usize = 256;
const MAX_NAME_LIST: usize = 512;
const MAX_LABEL_BYTES: usize = 4096;

/// Request to reserve one `RUN_POLICY` audit row before a policy child starts.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ReserveRunAuditRequest {
    /// User-scoped store holding the project.
    pub store_path: PathBuf,
    /// Trusted project folder containing `locket.toml`.
    pub project_root: PathBuf,
    /// Registered project id.
    pub project_id: String,
    /// Profile the policy runs under.
    pub profile_id: String,
    /// Saved command policy name.
    pub policy_name: String,
    /// Live `RunPolicy` grant the run obtained for this launch.
    pub grant_id: String,
    /// Run id chosen before the spawn; the recorded row must carry it.
    pub run_id: String,
    /// Binding of the `RunPolicy` grant (launching process and execution
    /// scope); must match the connecting peer.
    pub binding: GrantBinding,
}

/// Metadata-only result of [`ReserveRunAuditRequest`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ReserveRunAuditResponse {
    /// Single-use reservation id passed back to `RecordRunPolicy`.
    pub reservation_id: String,
    /// Unix nanoseconds after which the reservation is discarded.
    pub expires_at_unix_nanos: String,
    /// Approved policy revision the row will record.
    pub policy_digest: String,
}

/// Request to append the reserved `RUN_POLICY` row once the child has ended.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecordRunPolicyRequest {
    /// Reservation returned by `ReserveRunAudit`.
    pub reservation_id: String,
    /// Launching CLI process; must equal the reservation's binding.
    pub binding: GrantBinding,
    /// Typed, metadata-only row fields.
    pub audit: RunPolicyAudit,
}

/// Request to observe the spawned policy child of a reserved run.
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ObserveRunChildRequest {
    /// Reservation returned by `ReserveRunAudit`.
    pub reservation_id: String,
    /// Launching CLI process; must equal the reservation's binding.
    pub binding: GrantBinding,
    /// The reservation's run id.
    pub run_id: String,
    /// PID of the child the CLI spawned for the run.
    pub child_pid: u32,
}

/// Metadata-only result of [`ObserveRunChildRequest`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct ObserveRunChildResponse {
    /// `true` once the agent is observing the child.
    pub observed: bool,
}

/// Metadata-only result of [`RecordRunPolicyRequest`].
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct RecordRunPolicyResponse {
    /// `true` once the audit row is committed.
    pub recorded: bool,
}

/// Outcome recorded for a policy run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum RunPolicyAuditStatus {
    /// The run counts as verified.
    Success,
    /// The run failed or ended too early.
    Failed,
}

impl RunPolicyAuditStatus {
    /// Audit-log status string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Success => "SUCCESS",
            Self::Failed => "FAILED",
        }
    }
}

/// How a policy child ended.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunEndedBy {
    /// The child exited on its own.
    Exit,
    /// The user interrupted the run.
    Interrupt,
    /// `--verify-for` stopped the child at its deadline.
    Deadline,
    /// A verification timeout stopped the child.
    Timeout,
}

/// Outcome of a policy's `ready_when` probe during a `--verify-for` run.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunReadyWhenOutcome {
    /// The probe succeeded at least once before the deadline.
    Passed,
    /// The probe never succeeded before the deadline.
    Failed,
}

/// A verification that checked delivery without running the policy's command.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunVerificationKind {
    /// `fleet verify --env-only`: Locket's own probe child reported which
    /// names arrived, and the CLI compared their values with the source files.
    EnvProbe,
}

/// Names-only result of an env probe. Never a value.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunEnvProbeAudit {
    /// Source env files compared, relative to the project root.
    pub files: Vec<String>,
    /// Names the files provide that the policy delivers.
    pub checked: Vec<String>,
    /// Checked names that did not arrive in the probe child.
    pub missing: Vec<String>,
    /// Checked names that arrived with a value other than the file's.
    pub mismatched: Vec<String>,
}

/// Saved command shape.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RunCommandType {
    /// Exact argv.
    Argv,
    /// Shell string.
    Shell,
}

/// Per-name selection metadata (never a value).
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunPolicySecretAudit {
    /// Secret or link name.
    pub name: String,
    /// Whether the policy requires it.
    pub required: bool,
    /// Candidate sources considered.
    pub sources: Vec<String>,
    /// Source that supplied the value, when one did.
    pub selected_source: Option<String>,
    /// Version that supplied the value, when one did.
    pub selected_version: Option<u32>,
}

/// User-verification gate result.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunUserVerificationAudit {
    /// Whether the policy requires verification.
    pub required: bool,
    /// Whether verification succeeded.
    pub satisfied: bool,
    /// Mechanism that satisfied the gate.
    pub method: Option<LocalUserVerificationMethod>,
}

/// How long the child stayed up and whether it was stopped.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunEndAuditFields {
    /// How the child ended.
    pub ended_by: RunEndedBy,
    /// Milliseconds from spawn until the child exited.
    pub uptime_ms: u64,
    /// Uptime an interrupted or stopped run needed to count as verified.
    pub ready_after_ms: Option<u64>,
}

/// Launch grant metadata.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunGrantAudit {
    /// Live grant TTL from the command policy.
    pub ttl_seconds: u64,
    /// Launcher process id.
    pub process_id: u32,
    /// Launcher process start token.
    pub process_start_time: String,
    /// SHA-256 of the execution directory, lowercase hex.
    pub directory_hash: Option<String>,
}

/// Typed fields of a `RUN_POLICY` audit row.
///
/// Both the CLI (local audit key) and the agent (reserved audit key) render
/// rows through [`RunPolicyAudit::metadata_json`], so the two writers cannot
/// drift.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RunPolicyAudit {
    /// Run id chosen before the spawn. One run leaves at most one row.
    pub run_id: String,
    /// Approved policy revision (`source_digest`) the run executed. The agent
    /// writer stamps the revision it checked at reservation.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    /// Run outcome.
    pub status: RunPolicyAuditStatus,
    /// Saved command policy name.
    pub policy: String,
    /// Saved command shape.
    pub command_type: RunCommandType,
    /// Policy environment mode.
    pub env_mode: String,
    /// Policy override behavior.
    pub override_behavior: String,
    /// Whether the override was set explicitly.
    pub override_explicit: bool,
    /// Summarized injected names.
    pub secret_names: Vec<String>,
    /// Per-name selection metadata.
    pub secrets: Vec<RunPolicySecretAudit>,
    /// Summarized allowed names.
    pub allowed_secret_names: Vec<String>,
    /// Summarized required names.
    pub required_secret_names: Vec<String>,
    /// External environment source labels.
    pub external_env_sources: Vec<String>,
    /// Summarized external environment names.
    pub external_env_names: Vec<String>,
    /// Confirmation source, such as `interactive`.
    pub confirmation_source: Option<String>,
    /// User-verification gate result.
    pub user_verification: RunUserVerificationAudit,
    /// Child exit code, when it exited normally.
    pub child_exit: Option<i32>,
    /// Whether references were substituted into argv.
    pub insecure_argv: bool,
    /// Supervision outcome.
    pub run_end: Option<RunEndAuditFields>,
    /// Launch grant metadata.
    pub grant: Option<RunGrantAudit>,
    /// Why Locket's own bookkeeping failed the run, such as
    /// `runtime_session_insert_failed`. Such a run is always `FAILED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub failure_reason: Option<String>,
    /// `ready_when` probe outcome of a `--verify-for` run.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ready_when: Option<RunReadyWhenOutcome>,
    /// Set when the run verified delivery without running the command.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification: Option<RunVerificationKind>,
    /// Names-only result of an env probe.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_probe: Option<RunEnvProbeAudit>,
}

impl RunPolicyAudit {
    /// Renders the row's metadata JSON, as a writer that did not observe the
    /// child renders it (`observed_by_agent: false`).
    #[must_use]
    pub fn metadata_json(&self) -> Value {
        self.metadata_json_observed(None)
    }

    /// Renders the row's metadata JSON with the child lifetime the agent
    /// observed itself, when it did.
    #[must_use]
    pub fn metadata_json_observed(&self, observed_uptime_ms: Option<u64>) -> Value {
        let mut metadata = json!({
            "schema_version": 1,
            "action": "RUN_POLICY",
            "status": self.status.as_str(),
            "command": "run",
            "run_id": self.run_id,
            "policy": self.policy,
            "policy_id": self.policy,
            "command_type": self.command_type,
            "env_mode": self.env_mode,
            "override": self.override_behavior,
            "override_explicit": self.override_explicit,
            "secret_names": self.secret_names,
            "secrets": self.secrets.iter().map(secret_entry_json).collect::<Vec<_>>(),
            "allowed_secret_names": self.allowed_secret_names,
            "required_secret_names": self.required_secret_names,
            "external_env_sources": self.external_env_sources,
            "external_sources": self.external_env_sources,
            "external_env_names": self.external_env_names,
            "confirmation_source": self.confirmation_source,
            "user_verification": {
                "required": self.user_verification.required,
                "satisfied": self.user_verification.satisfied,
                "method": self.user_verification.method,
            },
            "child_exit": self.child_exit,
        });
        if self.insecure_argv {
            metadata["delivery_mode"] = json!("insecure_argv");
        }
        if let Some(run_end) = &self.run_end {
            metadata["ended_by"] = json!(run_end.ended_by);
            metadata["uptime_ms"] = json!(run_end.uptime_ms);
            metadata["ready_after_ms"] = json!(run_end.ready_after_ms);
        }
        metadata["observed_by_agent"] = json!(observed_uptime_ms.is_some());
        if let Some(observed) = observed_uptime_ms {
            metadata["observed_uptime_ms"] = json!(observed);
        }
        if let Some(reason) = &self.failure_reason {
            metadata["failure_reason"] = json!(reason);
        }
        if let Some(ready_when) = self.ready_when {
            metadata["ready_when"] = json!(ready_when);
        }
        if let Some(verification) = self.verification {
            metadata["verification"] = json!(verification);
        }
        if let Some(probe) = &self.env_probe {
            metadata["env_probe"] = json!({
                "files": probe.files,
                "checked": probe.checked,
                "missing": probe.missing,
                "mismatched": probe.mismatched,
            });
        }
        if let Some(digest) = &self.policy_digest {
            metadata["policy_digest"] = json!(digest);
        }
        if let Some(grant) = &self.grant
            && let Some(object) = metadata.as_object_mut()
        {
            object.insert("grant_actions".to_owned(), json!(["RunPolicy"]));
            object.insert("ttl_seconds".to_owned(), json!(grant.ttl_seconds));
            object.insert("process_id".to_owned(), json!(grant.process_id));
            object.insert("process_start_time".to_owned(), json!(grant.process_start_time));
            if let Some(hash) = &grant.directory_hash {
                object.insert("directory_hash".to_owned(), json!(hash));
            }
        }
        metadata
    }

    /// Rejects oversized or malformed client-supplied fields.
    fn validate(&self, policy_name: &str) -> Result<(), MutationError> {
        let invalid = || failure("MetadataInvalid", "run audit fields are invalid");
        if self.policy != policy_name {
            return Err(failure("AccessDenied", "run audit policy does not match reservation"));
        }
        let label_ok =
            |value: &str| value.len() <= MAX_LABEL_BYTES && !value.chars().any(char::is_control);
        let list_ok =
            |values: &[String]| values.len() <= MAX_NAME_LIST && values.iter().all(|v| label_ok(v));
        let labels = [self.env_mode.as_str(), self.override_behavior.as_str()];
        let lists = [
            &self.secret_names,
            &self.allowed_secret_names,
            &self.required_secret_names,
            &self.external_env_sources,
            &self.external_env_names,
        ];
        let secrets_ok = self.secrets.len() <= MAX_NAME_LIST
            && self.secrets.iter().all(|entry| {
                label_ok(&entry.name)
                    && list_ok(&entry.sources)
                    && entry.selected_source.as_deref().is_none_or(label_ok)
            });
        let probe_ok = self.env_probe.as_ref().is_none_or(|probe| {
            [&probe.files, &probe.checked, &probe.missing, &probe.mismatched]
                .iter()
                .all(|list| list_ok(list))
                && (self.status == RunPolicyAuditStatus::Failed
                    || (probe.missing.is_empty()
                        && probe.mismatched.is_empty()
                        && !probe.checked.is_empty()))
        }) && self.env_probe.is_some() == self.verification.is_some()
            && (self.ready_when != Some(RunReadyWhenOutcome::Failed)
                || self.status == RunPolicyAuditStatus::Failed);
        let grant_ok = self.grant.as_ref().is_none_or(|grant| {
            label_ok(&grant.process_start_time)
                && grant.directory_hash.as_deref().is_none_or(valid_digest)
        });
        if valid_run_id(&self.run_id)
            && self.policy_digest.as_deref().is_none_or(valid_digest)
            && labels.iter().all(|label| label_ok(label))
            && lists.iter().all(|list| list_ok(list))
            && secrets_ok
            && probe_ok
            && grant_ok
            && self.confirmation_source.as_deref().is_none_or(label_ok)
            && self.failure_reason.as_deref().is_none_or(label_ok)
            && (self.failure_reason.is_none() || self.status == RunPolicyAuditStatus::Failed)
            && (self.status == RunPolicyAuditStatus::Failed
                || self.uptime_threshold_ms().is_none_or(|threshold| {
                    self.run_end.as_ref().is_some_and(|end| end.uptime_ms >= threshold)
                }))
        {
            Ok(())
        } else {
            Err(invalid())
        }
    }
}

impl RunPolicyAudit {
    /// For a row that passes by uptime (`ended_by` `interrupt` or
    /// `deadline`), the uptime it needed. A success with no threshold cannot
    /// pass by uptime, so it gets an unreachable one.
    fn uptime_threshold_ms(&self) -> Option<u64> {
        let end = self.run_end.as_ref()?;
        matches!(end.ended_by, RunEndedBy::Interrupt | RunEndedBy::Deadline)
            .then(|| end.ready_after_ms.unwrap_or(u64::MAX))
    }
}

/// Whether `value` is a well-formed run id (`lk_run_` and a short suffix).
fn valid_run_id(value: &str) -> bool {
    value.strip_prefix(locket_core::id::RunId::PREFIX).is_some_and(|suffix| {
        (1..=64).contains(&suffix.len())
            && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

/// Whether `value` is a lowercase or uppercase SHA-256 hex digest.
fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn secret_entry_json(entry: &RunPolicySecretAudit) -> Value {
    let mut object = serde_json::Map::new();
    object.insert("name".to_owned(), json!(entry.name));
    object.insert("required".to_owned(), json!(entry.required));
    object.insert("sources".to_owned(), json!(entry.sources));
    if entry.selected_source.is_some() || entry.selected_version.is_some() {
        object.insert("selected_source".to_owned(), json!(entry.selected_source));
        object.insert("selected_version".to_owned(), json!(entry.selected_version));
    }
    Value::Object(object)
}

/// One reserved audit row.
struct RunAuditReservation {
    project_id: String,
    profile_id: String,
    policy_name: String,
    grant_id: String,
    run_id: String,
    policy_digest: String,
    binding: GrantBinding,
    store_path: PathBuf,
    store_identity: StoreFileIdentity,
    audit_key: Zeroizing<KeyBytes>,
    expires_at: i128,
    /// The reported child, once the agent observes it.
    observation: Option<Arc<ChildObservation>>,
}

/// Slack for the agent's later start and coarser polling: an uptime-based
/// success needs an observed lifetime of at least the threshold less this.
const OBSERVATION_SLACK: Duration = Duration::from_millis(500);
/// How often the agent checks that an observed child is still alive.
const OBSERVATION_POLL: Duration = Duration::from_millis(250);

/// A policy child the agent watches. The reservation and the polling task
/// share it; the task stops once the reservation is gone, on every path that
/// removes one.
struct ChildObservation {
    started: Instant,
    ended: Mutex<Option<Instant>>,
}

impl ChildObservation {
    /// How long the child was seen alive, up to `now` if it still is.
    fn lifetime(&self, now: Instant) -> Duration {
        let ended = *self.ended.lock().unwrap_or_else(PoisonError::into_inner);
        ended.unwrap_or(now).saturating_duration_since(self.started)
    }
}

/// Polls `pid` until it exits or the reservation holding `observation` is
/// dropped.
fn spawn_child_poll(pid: u32, observation: &Arc<ChildObservation>) {
    let observation = Arc::clone(observation);
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(OBSERVATION_POLL).await;
            if Arc::strong_count(&observation) == 1 {
                return;
            }
            if !process_alive(pid) {
                *observation.ended.lock().unwrap_or_else(PoisonError::into_inner) =
                    Some(Instant::now());
                return;
            }
        }
    });
}

#[cfg(unix)]
fn process_alive(pid: u32) -> bool {
    use rustix::process::{Pid, test_kill_process};
    i32::try_from(pid)
        .ok()
        .and_then(Pid::from_raw)
        .is_some_and(|pid| test_kill_process(pid).is_ok())
}

#[cfg(not(unix))]
const fn process_alive(_pid: u32) -> bool {
    false
}

/// A consumed reservation, kept without its key so a retried
/// `RecordRunPolicy` for the same run answers `recorded` instead of failing.
struct RecordedRun {
    project_id: String,
    run_id: String,
    binding: GrantBinding,
    expires_at: i128,
}

/// Live single-use reservations keyed by id.
#[derive(Default)]
pub struct RunAuditReservations {
    entries: BTreeMap<String, RunAuditReservation>,
    recorded: BTreeMap<String, RecordedRun>,
    #[cfg(any(test, feature = "test-seams"))]
    failing_appends: usize,
}

#[cfg(any(test, feature = "test-seams"))]
impl RunAuditReservations {
    /// Test seam: the next `count` `RUN_POLICY` appends fail as a transient
    /// store error would, after the request is validated.
    pub const fn fail_next_appends(&mut self, count: usize) {
        self.failing_appends = count;
    }

    const fn injected_append_failure(&mut self) -> bool {
        let failing = self.failing_appends > 0;
        self.failing_appends = self.failing_appends.saturating_sub(1);
        failing
    }
}

#[cfg(not(any(test, feature = "test-seams")))]
impl RunAuditReservations {
    #[allow(clippy::unused_self)]
    const fn injected_append_failure(&self) -> bool {
        false
    }
}

impl RunAuditReservations {
    fn insert(&mut self, id: String, reservation: RunAuditReservation, now: i128) -> bool {
        // A reservation whose launcher exited without recording is abandoned.
        self.entries
            .retain(|_, entry| entry.expires_at > now && entry.binding.matches_live_process());
        self.recorded
            .retain(|_, entry| entry.expires_at > now && entry.binding.matches_live_process());
        if self.entries.len() >= MAX_LIVE_RESERVATIONS {
            return false;
        }
        self.entries.insert(id, reservation);
        true
    }

    fn take(&mut self, id: &str) -> Option<RunAuditReservation> {
        self.entries.remove(id)
    }

    /// Remembers a consumed reservation, without its key, for retries.
    fn mark_recorded(&mut self, id: String, reservation: &RunAuditReservation) {
        if self.recorded.len() >= MAX_LIVE_RESERVATIONS
            && let Some(oldest) = self
                .recorded
                .iter()
                .min_by_key(|(_, entry)| entry.expires_at)
                .map(|(id, _)| id.clone())
        {
            self.recorded.remove(&oldest);
        }
        self.recorded.insert(
            id,
            RecordedRun {
                project_id: reservation.project_id.clone(),
                run_id: reservation.run_id.clone(),
                binding: reservation.binding.clone(),
                expires_at: reservation.expires_at,
            },
        );
    }

    /// Whether `id` was already recorded for this binding and run.
    fn already_recorded(&self, id: &str, binding: &GrantBinding, run_id: &str, now: i128) -> bool {
        self.recorded.get(id).is_some_and(|entry| {
            entry.binding == *binding && entry.run_id == run_id && entry.expires_at > now
        })
    }

    /// Discards one project's reservations (explicit or session lock).
    pub fn revoke_for_project(&mut self, project_id: &str) -> usize {
        let before = self.entries.len();
        self.entries.retain(|_, entry| entry.project_id != project_id);
        self.recorded.retain(|_, entry| entry.project_id != project_id);
        before - self.entries.len()
    }

    /// Discards every reservation.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.recorded.clear();
    }

    /// Number of live reservations.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether no reservation is live.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

fn peer_matches(peer: Option<PeerIdentity>, binding: &GrantBinding) -> bool {
    peer.is_some_and(|peer| peer.matches_binding(binding))
}

/// Checks the run's live `RunPolicy` grant for the same project, profile,
/// policy and binding. Returns whether it confirmed a dangerous profile.
async fn live_run_grant(
    state: &crate::AgentSocketState,
    request: &ReserveRunAuditRequest,
    now: i128,
) -> Result<bool, MutationError> {
    let grants = state.grants.lock().await;
    let validation = grants.validate_any_for_policy(
        &request.grant_id,
        &request.project_id,
        &request.profile_id,
        &[GrantAction::RunPolicy],
        &request.policy_name,
        now,
        Some(&request.binding),
    );
    if !matches!(validation, GrantValidation::Valid) {
        return Err(failure(
            "GrantRequired",
            "a live RunPolicy grant for this project, profile and policy is required",
        ));
    }
    Ok(grants.get(&request.grant_id).is_some_and(|grant| grant.confirm_dangerous))
}

/// Reserve a `RUN_POLICY` audit row while the project is unlocked.
pub async fn handle_reserve_run_audit(
    request: &RequestEnvelope,
    state: &crate::AgentSocketState,
    peer: Option<PeerIdentity>,
    now: i128,
) -> ResponseEnvelope {
    let result = async {
        let typed: ReserveRunAuditRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| metadata())?;
        if !peer_matches(peer, &typed.binding) {
            return Err(failure("AccessDenied", "binding does not match the connecting process"));
        }
        super::archive_policy_name(&typed.policy_name)?;
        if !valid_run_id(&typed.run_id) {
            return Err(failure("MetadataInvalid", "run id is invalid"));
        }
        // The execution scope (policy and directory) comes from the grant:
        // `validate_any_for_policy` compares the whole binding.
        let execution = typed
            .binding
            .execution
            .clone()
            .filter(|scope| scope.policy_name == typed.policy_name)
            .ok_or_else(|| {
                failure("AccessDenied", "run audit binding must carry the policy's execution scope")
            })?;
        let confirm_dangerous = live_run_grant(state, &typed, now).await?;
        let cache = state.unlock_cache.lock().await;
        let entry = cache.lookup(&typed.project_id, now).ok_or_else(|| {
            failure("UnlockRequired", "unlock the selected project before retrying")
        })?;
        let master = master_key_array(entry.key_bytes()).map_err(|_| storage())?;
        // Hold the unlock cache until the reservation is inserted: `Lock`
        // evicts the cache before it clears reservations, so a lock cannot
        // slip between the two and leave a reserved key behind.
        let (store, identity) = state
            .open_store(&typed.store_path, entry.store_identity.as_ref(), true)
            .map_err(|_| failure("AccessDenied", "could not verify run audit store"))?;
        let scope = MutationScope {
            store_path: typed.store_path.clone(),
            project_root: typed.project_root.clone(),
            project_id: typed.project_id.clone(),
            profile_id: typed.profile_id.clone(),
            grant_id: None,
            binding: Some(typed.binding.clone()),
            allow_explicit_profile: true,
        };
        context(&store, &scope)?;
        // A live grant does not prove approval: grants are checked against the
        // approved `locket.toml` only when daemon user verification is on.
        let approved = crate::resolve::approved_run_scope(
            &store,
            &typed.project_id,
            &typed.profile_id,
            &execution,
            confirm_dangerous,
        )
        .map_err(|()| {
            failure("AccessDenied", "the policy is not approved to run under this profile")
        })?;
        let audit_key = unwrap_audit_key_with_master(&store, &typed.project_id, &master)
            .map_err(|_| storage())?;
        drop(store);
        // Pending rows are flushed once the unlock cache is released, below.
        let flush = (typed.store_path.clone(), identity.clone(), typed.project_id.clone());
        let flush_key = audit_key.clone();
        let reservation_id = locket_core::id::GrantId::generate()
            .map_err(|_| storage())?
            .as_str()
            .replacen("lk_grant_", "lk_runaudit_", 1);
        let ttl = i128::from(RUN_AUDIT_RESERVATION_MAX_SECONDS) * 1_000_000_000;
        let expires_at = now.saturating_add(ttl);
        let reservation = RunAuditReservation {
            project_id: typed.project_id,
            profile_id: typed.profile_id,
            policy_name: typed.policy_name,
            grant_id: typed.grant_id,
            run_id: typed.run_id,
            policy_digest: approved.policy_digest.clone(),
            binding: typed.binding,
            store_path: typed.store_path,
            store_identity: identity,
            audit_key,
            expires_at,
            observation: None,
        };
        let inserted =
            state.run_audits.lock().await.insert(reservation_id.clone(), reservation, now);
        drop(cache);
        if !inserted {
            return Err(failure("ResourceExhausted", "too many pending run audit reservations"));
        }
        flush_pending_run_audits(state, &flush.0, &flush.1, &flush.2, &flush_key);
        Ok(ReserveRunAuditResponse {
            reservation_id,
            expires_at_unix_nanos: expires_at.to_string(),
            policy_digest: approved.policy_digest,
        })
    }
    .await;
    super::response(request, result)
}

/// Append the reserved `RUN_POLICY` row. The reservation is consumed only
/// once the row commits, so a transient append failure leaves it for a retry.
pub async fn handle_record_run_policy(
    request: &RequestEnvelope,
    state: &crate::AgentSocketState,
    peer: Option<PeerIdentity>,
    now: i128,
) -> ResponseEnvelope {
    let result = async {
        let typed: RecordRunPolicyRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| metadata())?;
        if !peer_matches(peer, &typed.binding) {
            return Err(failure("AccessDenied", "binding does not match the connecting process"));
        }
        let missing = || failure("GrantRequired", "a matching run audit reservation is required");
        // The guard is held through the append, so no lock or retry can race
        // the row: the reservation leaves the table only once it commits.
        let mut reservations = state.run_audits.lock().await;
        // A retry after a lost reply: the row is already committed.
        if reservations.already_recorded(
            &typed.reservation_id,
            &typed.binding,
            &typed.audit.run_id,
            now,
        ) {
            return Ok(RecordRunPolicyResponse { recorded: true });
        }
        let entry = reservations
            .entries
            .get(&typed.reservation_id)
            .filter(|entry| entry.binding == typed.binding && entry.expires_at > now)
            .ok_or_else(missing)?;
        typed.audit.validate(&entry.policy_name)?;
        if typed.audit.run_id != entry.run_id {
            return Err(failure("AccessDenied", "run audit run id does not match reservation"));
        }
        let observed = entry.observation.as_ref().map(|observation| {
            let lifetime = observation.lifetime(Instant::now());
            u64::try_from(lifetime.as_millis()).unwrap_or(u64::MAX)
        });
        if typed.audit.status == RunPolicyAuditStatus::Success
            && let (Some(threshold), Some(observed)) = (typed.audit.uptime_threshold_ms(), observed)
        {
            let slack = u64::try_from(OBSERVATION_SLACK.as_millis()).unwrap_or(u64::MAX);
            if observed.saturating_add(slack) < threshold {
                return Err(failure(
                    "AccessDenied",
                    "the agent observed the child for less than the uptime threshold",
                ));
            }
        }
        let mut audit = typed.audit;
        audit.policy_digest = Some(entry.policy_digest.clone());
        let recorded = if reservations.injected_append_failure() {
            Err(storage())
        } else {
            let entry = reservations.entries.get(&typed.reservation_id).ok_or_else(missing)?;
            state
                .open_store(&entry.store_path, Some(&entry.store_identity), false)
                .map_err(|_| failure("AccessDenied", "could not verify run audit store"))
                .and_then(|(mut store, _)| {
                    append_run_policy_row(&mut store, entry, &audit, observed, now)
                })
        };
        if recorded.is_ok()
            && let Some(reservation) = reservations.take(&typed.reservation_id)
        {
            reservations.mark_recorded(typed.reservation_id, &reservation);
        }
        drop(reservations);
        recorded
    }
    .await;
    super::response(request, result)
}

/// Starts observing the child of a reserved run. The PID must be alive and a
/// child of the reserving CLI process, the reservation's launch grant must
/// still be live, and a reservation observes one child only.
pub async fn handle_observe_run_child(
    request: &RequestEnvelope,
    state: &crate::AgentSocketState,
    peer: Option<PeerIdentity>,
    now: i128,
) -> ResponseEnvelope {
    let result = async {
        let typed: ObserveRunChildRequest =
            serde_json::from_value(request.payload.clone()).map_err(|_| metadata())?;
        if !peer_matches(peer, &typed.binding) {
            return Err(failure("AccessDenied", "binding does not match the connecting process"));
        }
        let missing = || failure("GrantRequired", "a matching run audit reservation is required");
        let (grant_id, project_id, profile_id, policy_name) = {
            let reservations = state.run_audits.lock().await;
            let entry = reservations
                .entries
                .get(&typed.reservation_id)
                .filter(|entry| {
                    entry.binding == typed.binding
                        && entry.run_id == typed.run_id
                        && entry.expires_at > now
                })
                .ok_or_else(missing)?;
            let scope = (
                entry.grant_id.clone(),
                entry.project_id.clone(),
                entry.profile_id.clone(),
                entry.policy_name.clone(),
            );
            drop(reservations);
            scope
        };
        let validation = state.grants.lock().await.validate_any_for_policy(
            &grant_id,
            &project_id,
            &profile_id,
            &[GrantAction::RunPolicy],
            &policy_name,
            now,
            Some(&typed.binding),
        );
        if !matches!(validation, GrantValidation::Valid) {
            return Err(failure("GrantRequired", "the run's launch grant is no longer live"));
        }
        // The parent lookup may run `ps`, so keep it off the async workers.
        let child_pid = typed.child_pid;
        let parent =
            tokio::task::spawn_blocking(move || locket_platform::parent_process_id(child_pid))
                .await
                .map_err(|_| storage())?;
        if child_pid == typed.binding.pid || parent != Some(typed.binding.pid) {
            return Err(failure(
                "AccessDenied",
                "the reported child is not a live child of the reserving process",
            ));
        }
        let mut reservations = state.run_audits.lock().await;
        let entry = reservations
            .entries
            .get_mut(&typed.reservation_id)
            .filter(|entry| entry.binding == typed.binding && entry.run_id == typed.run_id)
            .ok_or_else(missing)?;
        if entry.observation.is_some() {
            return Err(failure("AccessDenied", "the run's child is already observed"));
        }
        let observation =
            Arc::new(ChildObservation { started: Instant::now(), ended: Mutex::new(None) });
        spawn_child_poll(child_pid, &observation);
        entry.observation = Some(observation);
        drop(reservations);
        Ok(ObserveRunChildResponse { observed: true })
    }
    .await;
    super::response(request, result)
}

/// Appends `RUN_POLICY` rows that earlier runs of the project spooled
/// because neither the agent nor the CLI could write them, now that the
/// agent holds the audit key. Best effort; a failure leaves them pending.
fn flush_pending_run_audits(
    state: &crate::AgentSocketState,
    store_path: &std::path::Path,
    identity: &StoreFileIdentity,
    project_id: &str,
    audit_key: &KeyBytes,
) {
    if locket_store::list_pending_run_audits(store_path).is_empty() {
        return;
    }
    let _guard = MUTATION_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if let Ok((mut store, _)) = state.open_store(store_path, Some(identity), false) {
        store.flush_pending_run_audits(store_path, project_id, audit_key.as_ref());
    }
}

fn append_run_policy_row(
    store: &mut Store,
    reservation: &RunAuditReservation,
    audit: &RunPolicyAudit,
    observed_uptime_ms: Option<u64>,
    now: i128,
) -> Result<RecordRunPolicyResponse, MutationError> {
    let _guard = MUTATION_LOCK.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    if !store
        .list_profiles(&reservation.project_id)?
        .iter()
        .any(|profile| profile.id == reservation.profile_id)
    {
        return Err(failure("ProfileNotFound", "run profile no longer exists"));
    }
    let metadata_json = audit.metadata_json_observed(observed_uptime_ms);
    let write = AuditWrite {
        project_id: &reservation.project_id,
        profile_id: Some(&reservation.profile_id),
        action: "RUN_POLICY",
        status: audit.status.as_str(),
        secret_name: None,
        command: Some("run"),
        metadata_json: &metadata_json,
        timestamp: i64::try_from(now).map_err(|_| storage())?,
    };
    // Idempotent on the run id: a row this run already left is not repeated.
    store.append_audit_once(reservation.audit_key.as_ref(), &write, &audit.run_id)?;
    Ok(RecordRunPolicyResponse { recorded: true })
}

#[cfg(test)]
mod tests {
    use super::{RunCommandType, RunPolicyAudit, RunPolicyAuditStatus, RunUserVerificationAudit};

    fn fields(status: RunPolicyAuditStatus, failure_reason: Option<&str>) -> RunPolicyAudit {
        RunPolicyAudit {
            run_id: "lk_run_test".into(),
            policy_digest: None,
            status,
            policy: "dev".into(),
            command_type: RunCommandType::Argv,
            env_mode: "minimal".into(),
            override_behavior: "locket".into(),
            override_explicit: false,
            secret_names: Vec::new(),
            secrets: Vec::new(),
            allowed_secret_names: Vec::new(),
            required_secret_names: Vec::new(),
            external_env_sources: Vec::new(),
            external_env_names: Vec::new(),
            confirmation_source: None,
            user_verification: RunUserVerificationAudit {
                required: false,
                satisfied: false,
                method: None,
            },
            child_exit: None,
            insecure_argv: false,
            run_end: None,
            grant: None,
            failure_reason: failure_reason.map(str::to_owned),
            ready_when: None,
            verification: None,
            env_probe: None,
        }
    }

    #[test]
    fn readiness_and_env_probe_fields_are_bounded_and_rendered() {
        use super::{RunEnvProbeAudit, RunReadyWhenOutcome, RunVerificationKind};
        let failed_probe = RunPolicyAudit {
            ready_when: Some(RunReadyWhenOutcome::Failed),
            ..fields(RunPolicyAuditStatus::Success, None)
        };
        assert!(failed_probe.validate("dev").is_err(), "a failed ready_when cannot succeed");
        let failed_row =
            RunPolicyAudit { status: RunPolicyAuditStatus::Failed, ..failed_probe.clone() };
        assert!(failed_row.validate("dev").is_ok());
        assert_eq!(failed_row.metadata_json()["ready_when"], "failed");
        assert!(
            fields(RunPolicyAuditStatus::Success, None).metadata_json().get("ready_when").is_none()
        );

        let probe = |checked: &[&str], mismatched: &[&str]| RunEnvProbeAudit {
            files: vec![".env".into()],
            checked: checked.iter().map(|name| (*name).to_owned()).collect(),
            missing: Vec::new(),
            mismatched: mismatched.iter().map(|name| (*name).to_owned()).collect(),
        };
        let passed = RunPolicyAudit {
            verification: Some(RunVerificationKind::EnvProbe),
            env_probe: Some(probe(&["API_KEY"], &[])),
            ..fields(RunPolicyAuditStatus::Success, None)
        };
        assert!(passed.validate("dev").is_ok());
        let metadata = passed.metadata_json();
        assert_eq!(metadata["verification"], "env_probe");
        assert_eq!(metadata["env_probe"]["checked"][0], "API_KEY");
        let mismatch =
            RunPolicyAudit { env_probe: Some(probe(&["API_KEY"], &["API_KEY"])), ..passed.clone() };
        assert!(mismatch.validate("dev").is_err(), "a mismatch cannot succeed");
        let vacuous = RunPolicyAudit { env_probe: Some(probe(&[], &[])), ..passed.clone() };
        assert!(vacuous.validate("dev").is_err(), "a probe that checked nothing cannot succeed");
        let unpaired = RunPolicyAudit { verification: None, ..passed };
        assert!(unpaired.validate("dev").is_err());
    }

    #[test]
    fn failure_reason_is_accepted_only_on_failed_rows_and_rendered() {
        let failed = fields(RunPolicyAuditStatus::Failed, Some("runtime_session_insert_failed"));
        assert!(failed.validate("dev").is_ok());
        assert_eq!(failed.metadata_json()["failure_reason"], "runtime_session_insert_failed");

        let success = fields(RunPolicyAuditStatus::Success, Some("runtime_session_insert_failed"));
        assert!(success.validate("dev").is_err(), "a SUCCESS row cannot carry a failure_reason");

        let plain = fields(RunPolicyAuditStatus::Success, None);
        assert!(plain.validate("dev").is_ok());
        assert!(plain.metadata_json().get("failure_reason").is_none());

        let control = fields(RunPolicyAuditStatus::Failed, Some("bad\nreason"));
        assert!(control.validate("dev").is_err());
    }
}
