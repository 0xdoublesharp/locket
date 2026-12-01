//! Implementation of the `locket run` command and runtime session helpers
//! shared with the `exec` command.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, IsTerminal, Read, Write};
use std::path::Path;
use std::process::{Child, Command as ProcessCommand, ExitStatus, Stdio};
use std::str::FromStr;
use std::thread;
use std::time::{Duration, Instant};

use locket_core::{
    CommandPolicy, CommandSpec, ExternalEnvSource, LkReferenceUri, LocketError, OutputRedaction,
    PolicyDocument, SecretName, SessionId,
};
use locket_crypto::KeyPurpose;
use locket_exec::{
    EgressEvent, EgressProxyBroker, EgressProxyConfig, EgressSecretBinding, StreamingRedactor,
    StreamingRedactorConfig, redact_child_output,
};
use locket_platform::{LocalUserVerificationRequest, PlatformError};
use locket_store::{
    ProfileRecord, RuntimeSessionRecord, RuntimeSessionSecretNameRetention, SecretRecord, Store,
};
use serde::Serialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use zeroize::Zeroizing;

use super::auto_unlock::ExecutionUnlock;
use super::child_signals::{ChildSignal, ChildSignalWatch, SignalTarget, send_signal};
use crate::commands::agent::{
    AgentVaultState, ensure_agent_running_for_execution, probe_agent_vault,
    request_project_status_snapshot,
};
use crate::commands::config::spec::{config_get_value, read_user_config};
use crate::commands::policy::{
    ApprovedPolicySource, read_locket_toml, require_approved_policy_source,
};
use crate::runtime::RuntimeContext;
use crate::runtime::error::{
    CliError, child_exit_error, confirmation_failed_error, corrupt_db_error, exec_prepare_error,
    external_source_unavailable_error, ide_env_session_unavailable_error, invalid_policy_error,
    metadata_invalid_error, typed_cli_error, user_verification_failed_error,
};
use crate::runtime::key_access::{default_profile, load_profile_key, load_project_key_silently};
use crate::runtime::prompts::{automatic_unlock_allowed, display_text, preview_user_verification};
use crate::support::secret_helpers::{
    PolicySecretSelection, decrypt_secret_version, policy_secret_selections,
};
use crate::{
    EffectiveCommandPolicy, ResolvedProject, RunArgs, effective_command_policy_for_argv,
    effective_command_policy_with_extra_args, effective_policy_profile,
    ensure_trusted_project_root, now_unix_nanos, open_store, require_project,
    runtime_policy_audit_fields, write_runtime_policy_denial_audit_if_available,
};
use locket_core::dotenv::{DotenvOptions, parse_dotenv};

/// Inputs needed to run a prepared command under a runtime session record.
pub struct RuntimeExecutionRequest<'a> {
    /// The opened backing store used to track the runtime session.
    pub store: &'a Store,
    /// Profile whose secrets are being injected.
    pub profile: &'a ProfileRecord,
    /// Optional policy name when the execution is policy-driven.
    pub policy_name: Option<&'a str>,
    /// Sorted, deduplicated secret names that were injected.
    pub secret_names: &'a [String],
    /// Prepared execution plan ready to spawn.
    pub prepared: &'a locket_exec::PreparedExecution,
    /// Optional working directory to apply when spawning.
    pub current_dir: Option<&'a Path>,
    /// Optional live grant request for policy-driven `locket run`.
    pub run_policy_grant: Option<RunPolicyGrantRequest<'a>>,
    /// Global Vault unlock scope required for shared-secret delivery.
    pub shared_projects: BTreeSet<&'a str>,
}

/// Policy-grant data needed before spawning a runtime child.
#[derive(Clone, Copy, Debug)]
pub struct RunPolicyGrantRequest<'a> {
    /// Trusted project configuration used to verify the approved policy.
    pub resolved: &'a ResolvedProject,
    /// Source whose policy and access rules were used to prepare the child.
    source: &'a ApprovedPolicySource,
    /// Live grant TTL from the command policy.
    pub ttl_seconds: u64,
}

/// Metadata-only grant fields included in the runtime audit row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunPolicyGrantMetadata {
    /// Live grant TTL from the command policy.
    pub ttl_seconds: u64,
    /// Exact launcher process binding and execution scope returned by the agent.
    pub binding: locket_agent::GrantBinding,
}

/// Live `RunPolicy` grant for one launch, requested before the audit row is
/// reserved and revoked once the child has been reaped.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RunPolicyGrant {
    pub grant_id: String,
    pub metadata: RunPolicyGrantMetadata,
}

/// Result of a runtime child execution.
pub struct RuntimeExecutionOutcome {
    /// Child exit status, or the error from waiting for it.
    status: io::Result<ExitStatus>,
    /// Failure after the child spawned (session bookkeeping or output
    /// redaction). Reported only after the run's audit row is written.
    deferred_error: Option<CliError>,
    /// Audit slug for `deferred_error`. A run with one is never verified.
    failure_reason: Option<&'static str>,
    /// Metadata-only grant fields when a policy run issued a live grant.
    pub run_policy_grant: Option<RunPolicyGrantMetadata>,
    ended_by: EndedBy,
    uptime: Duration,
}

impl RuntimeExecutionOutcome {
    fn exit_code(&self) -> Option<i32> {
        self.status.as_ref().ok().and_then(ExitStatus::code)
    }

    /// Whether the run counts as verified under the uptime rule.
    fn verified(&self, ready_after: Option<Duration>) -> bool {
        self.failure_reason.is_none()
            && self.status.as_ref().is_ok_and(|status| {
                run_verified(self.ended_by, status.success(), self.uptime, ready_after)
            })
    }

    fn into_status(self) -> Result<ExitStatus, CliError> {
        let status = self.status?;
        self.deferred_error.map_or(Ok(status), Err)
    }
}

/// How a supervised child run ended, recorded as `ended_by` in `RUN_POLICY`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum EndedBy {
    /// The child exited on its own.
    Exit,
    /// Locket received `SIGINT` or `SIGTERM`, or the child exited with 130 or
    /// 143 or was killed by one of those signals.
    Interrupt,
    /// Locket stopped the child at its `--verify-for` deadline.
    Deadline,
    /// A finite verification policy exceeded `--verify-timeout`.
    Timeout,
}

impl EndedBy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Exit => "exit",
            Self::Interrupt => "interrupt",
            Self::Deadline => "deadline",
            Self::Timeout => "timeout",
        }
    }
}

/// How long an interactive run must stay up before an interrupt counts as a
/// verified run (D1 uptime rule).
pub const DEFAULT_READY_AFTER: Duration = Duration::from_secs(15);

/// How far below the uptime threshold an interrupt with no listener time is
/// placed, so the recorded `uptime_ms` reads as short of `ready_after_ms`.
const UNRECORDED_INTERRUPT_MARGIN: Duration = Duration::from_millis(1);

/// Grace period between the `--verify-for` interrupt and `SIGKILL`.
const VERIFY_FOR_KILL_GRACE: Duration = Duration::from_secs(5);

/// Scores a run: a child that exits on its own must exit 0. A run that was
/// interrupted or stopped at its deadline passes only after staying up for
/// `ready_after`, whatever its exit status, so a server that exits cleanly on
/// an early Ctrl-C still fails. Timeouts never pass.
pub fn run_verified(
    ended_by: EndedBy,
    exit_success: bool,
    uptime: Duration,
    ready_after: Option<Duration>,
) -> bool {
    match ended_by {
        EndedBy::Exit => exit_success,
        EndedBy::Interrupt | EndedBy::Deadline => {
            ready_after.is_some_and(|ready_after| uptime >= ready_after)
        }
        EndedBy::Timeout => false,
    }
}

/// Classifies how a child ended. `limit_reached` means Locket's deadline
/// fired while the child was still running; `interrupted` means Locket
/// received `SIGINT` or `SIGTERM` before the child ended and before any
/// deadline fired, so it wins over the deadline; `interrupt_exit`
/// means the child exited with 130 or 143 or was killed by `SIGINT` or
/// `SIGTERM`. A terminal Ctrl-C can end the child before Locket's own
/// listener has seen the signal, so the child's status counts as well.
pub const fn classify_child_end(
    limit: Option<ChildLimit>,
    limit_reached: bool,
    interrupted: bool,
    interrupt_exit: bool,
) -> EndedBy {
    match limit {
        _ if interrupted => EndedBy::Interrupt,
        Some(ChildLimit::Timeout(_)) if limit_reached => EndedBy::Timeout,
        Some(ChildLimit::VerifyFor(_)) if limit_reached => EndedBy::Deadline,
        _ if interrupt_exit => EndedBy::Interrupt,
        _ => EndedBy::Exit,
    }
}

/// Whether a child status looks like the end of an interrupt: exit code 130
/// or 143, or death by `SIGINT` or `SIGTERM`.
fn is_interrupt_exit(status: ExitStatus) -> bool {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if matches!(status.signal(), Some(2 | 15)) {
            return true;
        }
    }
    matches!(status.code(), Some(130 | 143))
}

/// Deadline applied to a runtime child.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ChildLimit {
    /// Finite check: kill the process group at the deadline; the run fails.
    Timeout(Duration),
    /// Service check: interrupt the child at the deadline, `SIGKILL` it after
    /// a grace period, and score the run by its uptime.
    VerifyFor(Duration),
}

impl ChildLimit {
    /// The deadline or required uptime.
    pub(in crate::commands) const fn duration(self) -> Duration {
        match self {
            Self::Timeout(duration) | Self::VerifyFor(duration) => duration,
        }
    }

    /// Uptime that makes an interrupted or stopped run count as verified.
    const fn ready_after(limit: Option<Self>) -> Option<Duration> {
        match limit {
            None => Some(DEFAULT_READY_AFTER),
            Some(Self::VerifyFor(duration)) => Some(duration),
            Some(Self::Timeout(_)) => None,
        }
    }
}

/// How `run_policy_status` loads the policy and bounds the child.
#[derive(Clone, Copy, Debug)]
struct RunMode<'a> {
    /// Import verification: load an approved policy without prompting and
    /// require the vault to be unlocked already.
    verification: bool,
    limit: Option<ChildLimit>,
    /// Set once the child process exists, so a caller can tell an error
    /// before the spawn from one after it.
    spawned: Option<&'a std::cell::Cell<bool>>,
    /// `fleet verify --env-only`: run Locket's probe child instead of the
    /// policy's command and compare what arrived with these files.
    env_probe: Option<&'a super::env_probe::EnvProbeExpectation>,
}

/// Process supervision for one runtime child.
#[derive(Clone, Copy, Default)]
struct ChildSupervision<'a> {
    limit: Option<ChildLimit>,
    signals: Option<&'a ChildSignalWatch>,
    /// Called with the child's PID once it is spawned and attached.
    on_spawn: Option<&'a dyn Fn(u32)>,
    /// The child's stdout, for an env probe's report. Its stderr is discarded.
    stdout_file: Option<&'a fs::File>,
}

impl ChildSupervision<'_> {
    /// Bounded children lead their own process group so the deadline signal
    /// reaches every descendant, such as the server behind `npm run dev`.
    const fn own_process_group(&self) -> bool {
        self.limit.is_some()
    }
}

/// Outcome of a policy run after its audit row is written.
pub(in crate::commands) struct PolicyRun {
    pub(in crate::commands) status: ExitStatus,
    pub(in crate::commands) verified: bool,
    /// The written row counts toward fleet readiness: verified, and for an
    /// uptime success observed by the agent.
    pub(in crate::commands) counted: bool,
    pub(in crate::commands) ended_by: EndedBy,
    pub(in crate::commands) uptime: Duration,
    ready_after: Option<Duration>,
    /// Outcome of the policy's `ready_when` probe, when a `--verify-for`
    /// run polled one.
    pub(in crate::commands) ready_when: Option<locket_agent::RunReadyWhenOutcome>,
    /// Names-only result of an env probe run.
    pub(in crate::commands) env_probe: Option<locket_agent::RunEnvProbeAudit>,
}

pub(in crate::commands) enum VerificationPolicyError {
    Failed(CliError),
    TimedOut(CliError),
    /// The user interrupted the run before it could count as verified.
    Interrupted(CliError),
}

struct PreparedPolicyExecution {
    selections: Vec<PolicySecretSelection>,
    secret_names: Vec<String>,
    /// Names sourced from `policy.external_env_sources` (Parent/File/Compose/Ide).
    /// Recorded as metadata-only `external_env_names` in the `RUN_POLICY`
    /// audit row; never includes values.
    external_env_names: Vec<String>,
    protection_inputs: Option<ProtectionInputs>,
    prepared: locket_exec::PreparedExecution,
    /// The agent reported this vault unlocked, so the run reserves its audit
    /// row there, whatever delivers its values.
    agent_unlocked: bool,
}

struct ApprovedRunPolicy {
    source: ApprovedPolicySource,
    effective: EffectiveCommandPolicy,
}

struct ProtectionInputs {
    injected_env_names: BTreeSet<String>,
    known_secrets: Vec<(String, Zeroizing<String>)>,
}

impl ProtectionInputs {
    fn collect(
        request: &locket_exec::ExecutionRequest,
        prepared: &locket_exec::PreparedExecution,
        policy: &CommandPolicy,
    ) -> Self {
        let mut known_secrets = request
            .locket_env
            .iter()
            .chain(&request.external_env)
            .map(|(name, value)| (name.clone(), value.clone()))
            .collect::<Vec<_>>();
        if let CommandSpec::Argv(arguments) = &policy.command {
            known_secrets.extend(
                arguments
                    .iter()
                    .zip(&request.argv)
                    .filter(|(original, _)| original.contains("lk://"))
                    .map(|(_, value)| (String::new(), Zeroizing::new(value.clone()))),
            );
        }
        let mut injected_env_names = BTreeSet::new();
        for (name, value) in &prepared.env {
            let locket = request.locket_env.get(name);
            let external = request.external_env.get(name);
            if locket.is_some() || external.is_some() {
                injected_env_names.insert(name.clone());
                if locket != Some(value) && external != Some(value) {
                    known_secrets.push((name.clone(), value.clone()));
                }
            }
        }
        Self { injected_env_names, known_secrets }
    }
}

pub(super) fn child_output_redaction(
    context: &RuntimeContext,
    flags: &crate::OutputRedactionArgs,
    project_mode: Option<OutputRedaction>,
    egress: bool,
) -> Result<Option<OutputRedaction>, CliError> {
    let mode = if egress || flags.redact_output {
        OutputRedaction::Always
    } else if flags.no_redact_output {
        OutputRedaction::Never
    } else if let Some(value) = std::env::var_os("LOCKET_REDACT_OUTPUT") {
        match value.to_str().unwrap_or_default().to_ascii_lowercase().as_str() {
            "1" | "true" | "always" => OutputRedaction::Always,
            "0" | "false" | "never" => OutputRedaction::Never,
            "auto" => OutputRedaction::Auto,
            _ => {
                return Err(metadata_invalid_error(
                    "LOCKET_REDACT_OUTPUT must be auto, always, or never",
                ));
            }
        }
    } else if let Some(mode) = project_mode {
        mode
    } else {
        let config = read_user_config(context)?;
        config_get_value(&config, "run.redact_output")
            .map(|value| {
                value.as_str().unwrap_or_default().parse().map_err(|_| {
                    metadata_invalid_error("run.redact_output must be auto, always, or never")
                })
            })
            .transpose()?
            .unwrap_or_default()
    };
    match mode {
        OutputRedaction::Always => Ok(Some(mode)),
        OutputRedaction::Auto if !io::stdout().is_terminal() || !io::stderr().is_terminal() => {
            Ok(Some(mode))
        }
        OutputRedaction::Auto | OutputRedaction::Never => Ok(None),
    }
}

/// Names `[variables.NAME]` classifies `public`: child output never
/// redacts their values.
pub(super) fn public_variable_names(document: &PolicyDocument) -> BTreeSet<String> {
    document
        .variables
        .iter()
        .filter(|(_, contract)| {
            contract.classification == locket_core::VariableClassification::Public
        })
        .map(|(name, _)| name.clone())
        .collect()
}

/// Redaction settings for a child's output. Trivial values of
/// non-sensitive names and public variables are not matched; see
/// [`locket_exec::redaction_candidates`].
pub(super) fn child_redactor(
    mode: OutputRedaction,
    known_secrets: Vec<(String, Zeroizing<String>)>,
    public_names: &BTreeSet<String>,
) -> StreamingRedactorConfig {
    let strict = mode == OutputRedaction::Always;
    StreamingRedactorConfig {
        known_secrets: locket_exec::redaction_candidates(known_secrets, public_names),
        include_encoded_variants: true,
        redact_generic_patterns: strict,
        min_secret_len: if strict { 1 } else { 8 },
        ..StreamingRedactorConfig::default()
    }
}

struct RunProtection {
    redactor: StreamingRedactorConfig,
    broker: Option<EgressProxyBroker>,
}

impl RunProtection {
    fn configure(
        args: &RunArgs,
        policy: &mut PreparedPolicyExecution,
        redaction: Option<OutputRedaction>,
        public_names: &BTreeSet<String>,
    ) -> Result<Option<Self>, CliError> {
        let (Some(ProtectionInputs { injected_env_names, mut known_secrets }), Some(mode)) =
            (policy.protection_inputs.take(), redaction)
        else {
            return Ok(None);
        };
        let broker = if args.egress_host.is_empty() {
            None
        } else {
            let broker = EgressProxyBroker::start(
                egress_bindings(&args.egress_host, &policy.prepared, &injected_env_names)?,
                EgressProxyConfig {
                    allow_private_destinations_for_allowed_hosts: false,
                    strict_connect_allowlist: !args.egress_allow_unlisted_connect,
                    tls_mitm_enabled: !args.no_egress_tls_mitm,
                    ..EgressProxyConfig::default()
                },
            )
            .map_err(|error| {
                metadata_invalid_error(format!("could not start egress broker: {error}"))
            })?;
            let overrides = broker.child_env_overrides();
            // Redact the broker's credentials and placeholders from child output as well.
            if let Some(proxy) = overrides.get("HTTP_PROXY")
                && let Some((credentials, _)) =
                    proxy.strip_prefix("http://").and_then(|url| url.split_once('@'))
            {
                known_secrets.push((String::new(), Zeroizing::new(credentials.to_owned())));
                if let Some((_, password)) = credentials.split_once(':') {
                    known_secrets.push((String::new(), Zeroizing::new(password.to_owned())));
                }
            }
            known_secrets.extend(
                overrides
                    .iter()
                    .filter(|(name, _)| injected_env_names.contains(*name))
                    .map(|(name, value)| (name.clone(), value.clone())),
            );
            policy.prepared.env.extend(overrides);
            if !args.allow_uncontained_egress {
                policy.prepared = locket_exec::wrap_command_with_network_containment(
                    &policy.prepared,
                    &locket_exec::NetworkContainmentPolicy {
                        allowed_loopback_ports: vec![broker.local_addr().port()],
                        allow_unix_sockets: false,
                    },
                )
                .map_err(|error| {
                    metadata_invalid_error(format!(
                        "{error}; pass --allow-uncontained-egress to run without kernel network containment"
                    ))
                })?;
            }
            Some(broker)
        };
        Ok(Some(Self { redactor: child_redactor(mode, known_secrets, public_names), broker }))
    }
}

fn egress_bindings(
    specs: &[String],
    prepared: &locket_exec::PreparedExecution,
    injected_env_names: &BTreeSet<String>,
) -> Result<Vec<EgressSecretBinding>, CliError> {
    let mut hosts_by_name = BTreeMap::<&str, Vec<String>>::new();
    for spec in specs {
        let (name, host) = spec.split_once('=').ok_or_else(|| {
            metadata_invalid_error("--egress-host requires SECRET_NAME=HOST_PATTERN")
        })?;
        if SecretName::new(name).is_err() || host.is_empty() || host.contains('=') {
            return Err(metadata_invalid_error("--egress-host requires SECRET_NAME=HOST_PATTERN"));
        }
        hosts_by_name.entry(name).or_default().push(host.to_owned());
    }
    let bound_names: BTreeSet<_> = hosts_by_name.keys().copied().collect();
    hosts_by_name
        .into_iter()
        .map(|(name, allowed_hosts)| {
            let Some(value) = prepared.env.get(name).filter(|_| injected_env_names.contains(name))
            else {
                return Err(metadata_invalid_error(
                    "--egress-host must name a secret injected by the run policy",
                ));
            };
            if !value.is_empty()
                && (prepared.program == value.as_str()
                    || prepared.args.iter().any(|arg| arg == value.as_str())
                    || prepared.env.iter().any(|(other_name, other_value)| {
                        other_value.as_str() == value.as_str()
                            && !bound_names.contains(other_name.as_str())
                    }))
            {
                return Err(metadata_invalid_error(
                    "egress-bound secret would also be delivered outside its binding",
                ));
            }
            Ok(EgressSecretBinding {
                env_name: name.to_owned(),
                secret_value: value.clone(),
                allowed_hosts,
            })
        })
        .collect()
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ExpandedRunnerCommand {
    policy_name: String,
    argv: Vec<String>,
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) struct AgentPolicyAccess {
    pub(super) resolve_grant_id: Option<String>,
    binding: locket_agent::GrantBinding,
}

/// Revokes a run's `ResolveReference` grant once its values are prepared.
pub(super) struct ReferenceGrant<'a> {
    context: &'a RuntimeContext,
    grant_id: Option<String>,
}

impl<'a> ReferenceGrant<'a> {
    pub(super) const fn new(context: &'a RuntimeContext, grant_id: Option<String>) -> Self {
        Self { context, grant_id }
    }
}

impl Drop for ReferenceGrant<'_> {
    fn drop(&mut self) {
        if let Some(grant_id) = &self.grant_id {
            revoke_agent_grant(self.context, grant_id);
        }
    }
}

#[derive(serde::Deserialize)]
struct AgentGrantResponse {
    grant_id: String,
}

pub fn run_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    run_args: &RunArgs,
) -> Result<(), CliError> {
    run_command_with_diagnostics(context, output, &mut io::stderr(), run_args)
}

pub fn run_command_with_diagnostics(
    context: &RuntimeContext,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
    run_args: &RunArgs,
) -> Result<(), CliError> {
    if !run_args.report_keychain {
        return run_and_score(context, output, diagnostics, run_args);
    }
    let (result, keychain) = crate::runtime::keychain_report::with_keychain_counts(|| {
        run_and_score(context, output, diagnostics, run_args)
    });
    // Reported on every exit path; the run's own error still wins.
    let written = keychain.write_line(diagnostics);
    result.and(written)
}

fn run_and_score(
    context: &RuntimeContext,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
    run_args: &RunArgs,
) -> Result<(), CliError> {
    if run_args.policy.is_none() && run_args.argv.is_empty() {
        return Err(invalid_policy_error(
            "provide a saved command or -- <command> (for example: `locket run dev` or `locket run --secret API_KEY -- env`)",
        ));
    }
    let resolved = require_project(context)?;
    let mode = RunMode {
        verification: false,
        limit: run_args.verify_for.map(ChildLimit::VerifyFor),
        spawned: None,
        env_probe: None,
    };
    let run = run_policy_status(
        context,
        output,
        diagnostics,
        &resolved,
        run_args,
        (io::stdout(), io::stderr()),
        mode,
    )?;
    if run.ended_by != EndedBy::Exit {
        write_run_verdict(diagnostics, &run)?;
    }
    if run.status.success() || (run.verified && run.ended_by == EndedBy::Deadline) {
        return Ok(());
    }
    writeln!(output, "child exited with status {}", run.status)?;
    Err(run_exit_error(run.status))
}

/// Reports how an interrupted or deadline-stopped run was scored.
fn write_run_verdict(diagnostics: &mut impl Write, run: &PolicyRun) -> io::Result<()> {
    let uptime = run.uptime.as_secs();
    let ended_by = run.ended_by.as_str();
    if run.ready_when == Some(locket_agent::RunReadyWhenOutcome::Failed) {
        return writeln!(
            diagnostics,
            "run not verified: ended_by={ended_by} after {uptime}s; the policy's ready_when probe never succeeded before the deadline"
        );
    }
    match run.ready_after {
        Some(ready_after) if run.verified => writeln!(
            diagnostics,
            "run verified: ended_by={ended_by}, stayed up {uptime}s (needed {}s); fleet readiness counts it only if the agent held the vault unlocked and observed the child",
            ready_after.as_secs()
        ),
        Some(ready_after) => writeln!(
            diagnostics,
            "run not verified: ended_by={ended_by} after {uptime}s; it must stay up at least {}s",
            ready_after.as_secs()
        ),
        None => writeln!(diagnostics, "run not verified: ended_by={ended_by} after {uptime}s"),
    }
}

/// Exit error for a failed child. A child killed by a signal maps to the
/// shell convention `128 + signal`.
fn run_exit_error(status: ExitStatus) -> CliError {
    #[cfg(unix)]
    {
        use std::os::unix::process::ExitStatusExt as _;
        if let Some(code) = status.signal().and_then(|signal| u8::try_from(128 + signal).ok()) {
            return CliError::ChildExit(code);
        }
    }
    child_exit_error(status)
}

/// Where a verification child's redacted stdout and stderr go.
#[derive(Clone)]
pub(in crate::commands) enum ChildStream {
    /// Locket's own stderr, as `import --verify-policy` streams it.
    Stderr,
    /// A shared writer, such as `fleet verify`'s per-run log.
    Shared(std::sync::Arc<std::sync::Mutex<dyn Write + Send>>),
    /// Locket's own stderr, noting that something was written, so `fleet
    /// verify` can start its result on a fresh line.
    Noted(std::sync::Arc<std::sync::atomic::AtomicBool>),
}

impl Write for ChildStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Stderr => io::stderr().write(buf),
            Self::Noted(written) => {
                written.store(true, std::sync::atomic::Ordering::SeqCst);
                io::stderr().write(buf)
            }
            Self::Shared(shared) => shared
                .lock()
                .map_err(|_| io::Error::other("child output writer poisoned"))?
                .write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Stderr | Self::Noted(_) => io::stderr().flush(),
            Self::Shared(shared) => {
                shared.lock().map_err(|_| io::Error::other("child output writer poisoned"))?.flush()
            }
        }
    }
}

/// Result of an import verification run.
pub(in crate::commands) struct VerificationRun {
    pub(in crate::commands) status: ExitStatus,
    pub(in crate::commands) verified: bool,
    /// See [`PolicyRun::counted`].
    pub(in crate::commands) counted: bool,
    pub(in crate::commands) ended_by: EndedBy,
    /// See [`PolicyRun::ready_when`].
    pub(in crate::commands) ready_when: Option<locket_agent::RunReadyWhenOutcome>,
    /// See [`PolicyRun::env_probe`].
    pub(in crate::commands) env_probe: Option<locket_agent::RunEnvProbeAudit>,
}

/// Runs a saved policy for import verification, keeping child output off stdout.
pub(in crate::commands) fn run_verification_policy(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    policy_name: &str,
    limit: ChildLimit,
) -> Result<VerificationRun, VerificationPolicyError> {
    run_verification_policy_tracked(
        context,
        resolved,
        policy_name,
        limit,
        &std::cell::Cell::new(false),
        (&ChildStream::Stderr, &ChildStream::Stderr),
    )
}

/// [`run_verification_policy`] that sets `spawned` once the child process
/// exists, whatever the result. `streams` are the child's redacted output
/// and Locket's own messages (prompts and warnings).
pub(in crate::commands) fn run_verification_policy_tracked(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    policy_name: &str,
    limit: ChildLimit,
    spawned: &std::cell::Cell<bool>,
    streams: (&ChildStream, &ChildStream),
) -> Result<VerificationRun, VerificationPolicyError> {
    run_verification(context, resolved, policy_name, limit, spawned, streams, None)
}

/// `fleet verify --env-only`: runs Locket's probe child under the policy's
/// grant and environment construction instead of the policy's command, and
/// compares the names that arrived, and their delivered values, with the
/// source files. Sets `spawned` once the probe child exists.
pub(in crate::commands) fn run_env_probe_policy(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    policy_name: &str,
    timeout: Duration,
    expectation: &super::env_probe::EnvProbeExpectation,
    spawned: &std::cell::Cell<bool>,
    notes: &ChildStream,
) -> Result<VerificationRun, VerificationPolicyError> {
    run_verification(
        context,
        resolved,
        policy_name,
        ChildLimit::Timeout(timeout),
        spawned,
        (&ChildStream::Stderr, notes),
        Some(expectation),
    )
}

fn run_verification(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    policy_name: &str,
    limit: ChildLimit,
    spawned: &std::cell::Cell<bool>,
    (output, notes): (&ChildStream, &ChildStream),
    env_probe: Option<&super::env_probe::EnvProbeExpectation>,
) -> Result<VerificationRun, VerificationPolicyError> {
    let args = RunArgs {
        policy: Some(policy_name.to_owned()),
        output_redaction: crate::OutputRedactionArgs { redact_output: true, ..Default::default() },
        ..Default::default()
    };
    let run = run_policy_status(
        context,
        &mut notes.clone(),
        &mut notes.clone(),
        resolved,
        &args,
        (output.clone(), output.clone()),
        RunMode { verification: true, limit: Some(limit), spawned: Some(spawned), env_probe },
    )
    .map_err(VerificationPolicyError::Failed)?;
    match run.ended_by {
        EndedBy::Timeout => Err(VerificationPolicyError::TimedOut(typed_cli_error(
            LocketError::PolicyValidationIncomplete,
            format!(
                "verify policy '{policy_name}' timed out after {}s; use a finite check policy such as test, typecheck, or build, or pass --verify-for for a long-running server",
                limit.duration().as_secs(),
            ),
        ))),
        EndedBy::Interrupt if !run.verified && run.status.success() => {
            Err(VerificationPolicyError::Interrupted(typed_cli_error(
                LocketError::PolicyValidationIncomplete,
                format!("verify policy '{policy_name}' was interrupted before it finished"),
            )))
        }
        _ => Ok(VerificationRun {
            status: run.status,
            verified: run.verified,
            counted: run.counted,
            ended_by: run.ended_by,
            ready_when: run.ready_when,
            env_probe: run.env_probe,
        }),
    }
}

#[allow(clippy::too_many_lines)]
fn run_policy_status(
    context: &RuntimeContext,
    output: &mut impl Write,
    diagnostics: &mut impl Write,
    resolved: &ResolvedProject,
    run_args: &RunArgs,
    (child_stdout, child_stderr): (impl Write + Send, impl Write + Send),
    mode: RunMode<'_>,
) -> Result<PolicyRun, CliError> {
    let mut store = open_store(context)?;
    ensure_trusted_project_root(&store, resolved)?;
    // A plain run makes its one agent probe before any prompt: an agent from
    // another version would refuse the audit reservation and send every run
    // to the keychain, so it gets the restart hint instead. Verification runs
    // keep their probe after the unlock check; their callers gate the agent.
    let agent_probe = if mode.verification {
        AgentProbe::Probe
    } else {
        AgentProbe::Known(crate::commands::agent::probe_matching_agent_vault(
            context,
            resolved.config.project_id.as_str(),
            "run a policy",
        )?)
    };
    let (approved, freshly_created) = if mode.verification {
        let policy_name = run_args.policy.as_deref().unwrap_or_default();
        (load_command_policy_or_audit_denial(context, &mut store, resolved, policy_name)?, false)
    } else {
        resolve_run_policy(context, output, &mut store, resolved, run_args)?
    };
    let policy = &approved.effective.policy;
    let profile = effective_policy_profile(&store, resolved, &approved.effective)?;
    let audit_denial = |store: &mut Store, failure_reason| {
        let _ignored = write_runtime_policy_denial_audit_if_available(
            context,
            store,
            resolved,
            Some(&profile),
            Some(policy),
            &policy.name,
            failure_reason,
        );
    };
    let insecure_argv = argv_reference_access(&policy.command, run_args.allow_insecure_argv)
        .inspect_err(|_| audit_denial(&mut store, "insecure_argv_denied"))?;

    // Dangerous profiles never auto-unlock; fail fast if a required vault is locked
    // instead of asking the user to type a confirmation that will immediately fail.
    if profile.dangerous && !mode.verification {
        let selections = policy_secret_selections(&store, resolved, &profile, policy)?;
        let state = agent_probe.vault_state(context, resolved, &profile);
        agent_delivers_values(context, &profile, policy, &selections, state, false)?;
    }

    let auto_unlock = !mode.verification && !freshly_created;
    if auto_unlock
        && policy.require_user_verification
        && !profile.dangerous
        && automatic_unlock_allowed()
    {
        let selections = policy_secret_selections(&store, resolved, &profile, policy)?;
        let state = agent_probe.vault_state(context, resolved, &profile);
        let unlock = ExecutionUnlock {
            context,
            store: &store,
            profile: &profile,
            policy,
            selections: &selections,
        };
        if agent_delivers_values(context, &profile, policy, &selections, state, false)
            .is_err_and(|error| error.locket_kind() == Some(LocketError::UnlockRequired))
            && unlock.unlock_targets().is_ok_and(|targets| {
                targets
                    .is_some_and(|(_, profiles)| profiles.iter().all(|profile| !profile.dangerous))
            })
        {
            writeln!(
                diagnostics,
                "locket: two verifications are required, one to confirm the command and one to unlock the vault."
            )?;
            diagnostics.flush()?;
        }
    }
    let (confirmation_source, user_verification) =
        authorize_run_invocation(context, output, resolved, policy, &profile)?;
    if insecure_argv {
        writeln!(
            diagnostics,
            "warning: secret values in process argv are visible via ps or /proc"
        )?;
    }
    let redaction = child_output_redaction(
        context,
        &run_args.output_redaction,
        approved.source.document.output_redaction,
        !run_args.egress_host.is_empty(),
    )?;
    let vault_access = if mode.verification {
        require_verification_vault_unlocked(context, &profile.project_id)
    } else {
        Ok(())
    };
    let mut prepared_policy = vault_access
        .and_then(|()| {
            prepare_policy_execution(
                context,
                output,
                &store,
                resolved,
                &profile,
                &approved,
                PrepareOptions {
                    protect_output: redaction.is_some(),
                    agent_probe,
                    agent_values_first: mode.verification,
                },
                auto_unlock.then_some(diagnostics as &mut dyn Write),
            )
        })
        .inspect_err(|error| {
            // A refusal to unlock must not open a second Keychain or
            // passphrase prompt just to write the denial row.
            if error.locket_kind() != Some(LocketError::UnlockRequired)
                || load_project_key_silently(
                    context,
                    &store,
                    resolved.config.project_id.as_str(),
                    KeyPurpose::Audit,
                )
                .is_some()
            {
                audit_denial(&mut store, denial_failure_reason(error));
            }
        })?;
    // An env probe runs Locket's own probe child in place of the command,
    // under the same environment, and reports names on an unredacted file.
    let mut probe_stdout = None;
    let protection = if mode.env_probe.is_some() {
        let (program, args) = super::env_probe::probe_command()?;
        prepared_policy.prepared.program = program;
        prepared_policy.prepared.args = args;
        probe_stdout = Some(tempfile::tempfile()?);
        None
    } else {
        RunProtection::configure(
            run_args,
            &mut prepared_policy,
            redaction,
            &public_variable_names(&approved.source.document),
        )?
    };
    let grant_request = RunPolicyGrantRequest {
        resolved,
        source: &approved.source,
        ttl_seconds: policy.ttl.as_secs(),
    };
    // The launch grant comes first: the agent reserves the audit row only
    // for a run that holds a live `RunPolicy` grant.
    let run_policy_grant =
        request_run_policy_grant(context, &store, &profile, &policy.name, grant_request)?;
    // Acquire the audit capability before the spawn: a run may outlive the
    // agent unlock, and a keychain read after it ends could prompt or fail.
    // A run that could not record its row is refused here, before the spawn.
    let run_id = locket_core::id::RunId::generate()
        .map_err(|_| corrupt_db_error("run id generation failed"))?
        .into_string();
    let audit_writer = super::run_audit::RunAuditWriter::acquire(
        context,
        &store,
        resolved,
        &profile,
        &super::run_audit::RunAuditScope {
            policy_name: &policy.name,
            run_id: &run_id,
            grant: &run_policy_grant,
        },
        prepared_policy.agent_unlocked,
    )
    .inspect_err(|_| revoke_run_policy_grant(context, Some(&run_policy_grant)))?;
    let supervision = ChildSupervision {
        limit: mode.limit,
        signals: None,
        on_spawn: None,
        stdout_file: probe_stdout.as_ref(),
    };
    // Catch Ctrl-C only once the child is about to start, so prompts above
    // still end Locket. The watch lives until the audit row is written.
    let stdin_is_terminal = io::stdin().is_terminal();
    #[cfg(test)]
    let stdin_is_terminal =
        stdin_is_terminal || super::child_signals::test_seams::assume_terminal();
    let forward_interrupt = supervision.own_process_group() || !stdin_is_terminal;
    let signals = ChildSignalWatch::begin(forward_interrupt);
    // A `--verify-for` run of a policy with `ready_when` polls the probe from
    // the spawn until the deadline.
    let ready_probe = std::cell::RefCell::new(None);
    let ready_when = match (mode.limit, policy.ready_when.as_ref()) {
        (Some(ChildLimit::VerifyFor(duration)), Some(ready_when)) => Some((ready_when, duration)),
        _ => None,
    };
    // The agent observes the child's lifetime itself, from its PID.
    let observe_child = |pid| {
        if let Some((ready_when, duration)) = ready_when {
            ready_probe.replace(Some(super::ready_probe::ReadinessProbe::start(
                ready_when,
                Instant::now() + duration,
            )));
        }
        audit_writer.observe_child(context, &run_id, pid);
    };
    let outcome = execute_runtime_child(
        context,
        &RuntimeExecutionRequest {
            store: &store,
            profile: &profile,
            policy_name: Some(&policy.name),
            secret_names: &prepared_policy.secret_names,
            prepared: &prepared_policy.prepared,
            current_dir: Some(&context.cwd),
            run_policy_grant: Some(grant_request),
            shared_projects: shared_projects(&prepared_policy.selections),
        },
        Some(run_policy_grant),
        protection,
        (child_stdout, child_stderr),
        ChildSupervision { signals: Some(&signals), on_spawn: Some(&observe_child), ..supervision },
    )?;
    // `execute_runtime_child` returns `Ok` whenever the child was spawned.
    if let Some(spawned) = mode.spawned {
        spawned.set(true);
    }
    let ready_after = ChildLimit::ready_after(mode.limit);
    // The probe gates a pass by uptime (`deadline` or `interrupt`). A child
    // that exited on its own is scored by its exit status, as without one.
    let ready_when = ready_probe.take().and_then(|probe| {
        let passed = probe.finish();
        if passed {
            Some(locket_agent::RunReadyWhenOutcome::Passed)
        } else if outcome.ended_by == EndedBy::Exit {
            None
        } else {
            Some(locket_agent::RunReadyWhenOutcome::Failed)
        }
    });
    let env_probe = match (mode.env_probe, probe_stdout.as_mut()) {
        (Some(expectation), Some(file)) => {
            let arrived = super::env_probe::read_report(file).ok().flatten().unwrap_or_default();
            let policy_names = policy
                .allowed_secrets
                .iter()
                .chain(&policy.shared_secrets)
                .map(|name| name.as_str().to_owned())
                .collect();
            Some(super::env_probe::compare(
                expectation,
                &policy_names,
                &prepared_policy.prepared.env,
                &arrived,
            ))
        }
        _ => None,
    };
    // A pass by uptime needs the policy's `ready_when` probe to have
    // succeeded, and an env probe must have found every checked name with
    // the file's value.
    let verified = outcome.verified(ready_after)
        && ready_when != Some(locket_agent::RunReadyWhenOutcome::Failed)
        && env_probe.as_ref().is_none_or(super::env_probe::passed);
    let audit_status = if verified {
        locket_agent::RunPolicyAuditStatus::Success
    } else {
        locket_agent::RunPolicyAuditStatus::Failed
    };
    let run_end = crate::RunEndAudit {
        ended_by: outcome.ended_by.as_str(),
        uptime: outcome.uptime,
        ready_after,
    };
    let fields = runtime_policy_audit_fields(&crate::RuntimePolicyAuditInput {
        run_id: &run_id,
        policy_digest: Some(approved.source.digest()),
        policy,
        status: audit_status,
        selections: &prepared_policy.selections,
        external_env_names: &prepared_policy.external_env_names,
        child_exit: outcome.exit_code(),
        confirmation_source,
        user_verification: user_verification.as_ref(),
        run_policy_grant: outcome.run_policy_grant.as_ref(),
        insecure_argv,
        run_end: Some(&run_end),
        failure_reason: outcome.failure_reason,
        ready_when,
        env_probe: env_probe.as_ref(),
    });
    let audit = audit_writer.write(context, &mut store, resolved, &profile, &fields);
    drop(signals);
    let ended_by = outcome.ended_by;
    let uptime = outcome.uptime;
    let status = outcome.into_status()?;
    audit?;
    // Only verification runs report it; a plain run skips the query.
    let counted = mode.verification
        && verified
        && if env_probe.is_some() {
            crate::commands::project::status::env_probe_counts_toward_readiness(
                &store,
                resolved.config.project_id.as_str(),
                &run_id,
            )
        } else {
            crate::commands::project::status::run_counts_toward_readiness(
                &store,
                resolved.config.project_id.as_str(),
                &run_id,
            )
        };
    Ok(PolicyRun {
        status,
        verified,
        counted,
        ended_by,
        uptime,
        ready_after,
        ready_when,
        env_probe,
    })
}

fn authorize_run_invocation(
    context: &RuntimeContext,
    output: &mut impl Write,
    resolved: &ResolvedProject,
    policy: &CommandPolicy,
    profile: &ProfileRecord,
) -> Result<(Option<&'static str>, Option<locket_platform::LocalUserVerification>), CliError> {
    let confirmation_source = if policy.confirm || profile.dangerous {
        if profile.dangerous {
            writeln!(output, "dangerous_environment: {}", profile.name)?;
        }
        let expected = format!("run {}", policy.name);
        writeln!(output, "type '{expected}' to confirm run")?;
        let confirmation = context.confirmation_reader.read_confirmation("run")?;
        if confirmation.trim_end_matches(['\r', '\n']) != expected {
            return Err(confirmation_failed_error("confirmation did not match run scope"));
        }
        Some("interactive")
    } else {
        None
    };
    let user_verification = if policy.require_user_verification {
        let reason = format!(
            "run the approved command {} for Locket project {} (profile {})",
            display_text(&policy.name, 48),
            display_text(&resolved.config.name, 48),
            display_text(&profile.name, 32),
        );
        preview_user_verification(&reason);
        let request = LocalUserVerificationRequest::new("run", reason);
        match context.user_verifier.verify_user(&request) {
            Ok(verified) => Some(verified),
            Err(
                PlatformError::LocalUserVerificationFailed
                | PlatformError::LocalUserVerificationUnavailable,
            ) => {
                return Err(user_verification_failed_error(
                    "policy requires local user verification",
                ));
            }
            Err(error) => return Err(error.into()),
        }
    } else {
        None
    };
    Ok((confirmation_source, user_verification))
}

/// Reviews and saves a detected project command without running it.
pub fn approve_project_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    resolved: &ResolvedProject,
    argv: Vec<String>,
) -> Result<(), CliError> {
    resolve_run_policy(
        context,
        output,
        &mut open_store(context)?,
        resolved,
        &RunArgs { argv, ..RunArgs::default() },
    )?;
    Ok(())
}

fn is_builtin_runner(name: &str) -> bool {
    matches!(
        name,
        "npm"
            | "pnpm"
            | "yarn"
            | "bun"
            | "cargo"
            | "make"
            | "just"
            | "task"
            | "python"
            | "poetry"
            | "uv"
    )
}

fn find_matching_argv_policy<'a>(
    document: &'a PolicyDocument,
    argv: &[String],
) -> Option<&'a CommandPolicy> {
    if let Some(exact) = document
        .commands
        .get("dev")
        .filter(|policy| policy.command == CommandSpec::Argv(argv.to_vec()))
        .or_else(|| {
            document
                .commands
                .values()
                .find(|policy| policy.command == CommandSpec::Argv(argv.to_vec()))
        })
    {
        return Some(exact);
    }
    let mut best: Option<(&CommandPolicy, usize)> = None;
    for policy in document.commands.values() {
        if !policy.allow_extra_args || !policy.matches_argv(argv) {
            continue;
        }
        let CommandSpec::Argv(prefix) = &policy.command else { continue };
        let prefix_len = prefix.len();
        let replace = match best {
            None => true,
            Some((current, best_len)) => {
                prefix_len > best_len
                    || (prefix_len == best_len && policy.name == "dev" && current.name != "dev")
            }
        };
        if replace {
            best = Some((policy, prefix_len));
        }
    }
    best.map(|(policy, _)| policy)
}

fn resolve_named_policy_with_extra_args(
    context: &RuntimeContext,
    store: &mut Store,
    resolved: &ResolvedProject,
    policy_name: &str,
    run_args: &RunArgs,
) -> Result<ApprovedRunPolicy, CliError> {
    let mut extra = run_args.runner_args.clone();
    extra.extend(run_args.argv.iter().cloned());
    let approved = load_command_policy_with_extra_args_or_audit_denial(
        context,
        store,
        resolved,
        policy_name,
        &extra,
    )?;
    argv_reference_access(&approved.effective.policy.command, run_args.allow_insecure_argv)?;
    Ok(approved)
}

fn resolve_matched_argv_policy(
    context: &RuntimeContext,
    store: &mut Store,
    resolved: &ResolvedProject,
    policy: &CommandPolicy,
    argv: &[String],
    allow_insecure_argv: bool,
) -> Result<ApprovedRunPolicy, CliError> {
    let CommandSpec::Argv(prefix) = &policy.command else {
        return Err(invalid_policy_error("command configuration changed; retry the command"));
    };
    let extra = argv.get(prefix.len()..).unwrap_or(&[]);
    let approved = load_command_policy_with_extra_args_or_audit_denial(
        context,
        store,
        resolved,
        &policy.name,
        extra,
    )?;
    if approved.effective.policy.command != CommandSpec::Argv(argv.to_vec()) {
        return Err(invalid_policy_error("command configuration changed; retry the command"));
    }
    argv_reference_access(&approved.effective.policy.command, allow_insecure_argv)?;
    Ok(approved)
}

fn resolve_run_policy(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &mut Store,
    resolved: &ResolvedProject,
    run_args: &RunArgs,
) -> Result<(ApprovedRunPolicy, bool), CliError> {
    let policy_name = run_args.policy.as_deref().filter(|value| !value.is_empty());
    if let Some(policy_name) = policy_name
        && run_args.runner_args.is_empty()
        && run_args.argv.is_empty()
    {
        return Ok((
            load_command_policy_or_audit_denial(context, store, resolved, policy_name)?,
            false,
        ));
    }
    let source = read_locket_toml(&resolved.root.join(crate::LOCKET_TOML))?;
    let document = PolicyDocument::from_toml_value(&source)
        .map_err(|error| invalid_policy_error(error.to_string()))?;
    if let Some(policy_name) = policy_name
        && document.commands.contains_key(policy_name)
        && (run_args.runner_args.is_empty() || !is_builtin_runner(policy_name))
    {
        return Ok((
            resolve_named_policy_with_extra_args(context, store, resolved, policy_name, run_args)?,
            false,
        ));
    }
    let argv = requested_run_argv(run_args, &resolved.root)?;
    argv_reference_access(&CommandSpec::Argv(argv.clone()), run_args.allow_insecure_argv)?;
    if let Some(policy) = find_matching_argv_policy(&document, &argv) {
        return Ok((
            resolve_matched_argv_policy(
                context,
                store,
                resolved,
                policy,
                &argv,
                run_args.allow_insecure_argv,
            )?,
            false,
        ));
    }
    let approved =
        propose_and_persist_run_policy(context, output, store, resolved, source, document, argv)?;
    Ok((approved, true))
}

fn propose_and_persist_run_policy(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &mut Store,
    resolved: &ResolvedProject,
    source: locket_platform::PolicyFileDocument,
    document: PolicyDocument,
    argv: Vec<String>,
) -> Result<ApprovedRunPolicy, CliError> {
    let policy_name = next_command_name(&document);
    // Match and persist authorization using the same resolved directory. In
    // particular, Windows canonical paths include a verbatim prefix that the
    // caller's cwd spelling may omit.
    let canonical_cwd = context.cwd.canonicalize()?;
    let mut effective =
        effective_command_policy_for_argv(&document, resolved, policy_name, argv, &canonical_cwd)?;
    ensure_trusted_project_root(store, resolved)?;
    let profile = effective_policy_profile(store, resolved, &effective)?;
    let names = crate::active_profile_secret_names(
        store,
        resolved.config.project_id.as_str(),
        &profile.id,
    )?;
    let mut required = names
        .into_iter()
        .map(|name| {
            SecretName::new(name).map_err(|_| invalid_policy_error("invalid secret metadata"))
        })
        .collect::<Result<BTreeSet<_>, _>>()?;
    required.extend(effective.policy.required_secrets.iter().cloned());
    effective.policy.optional_secrets.retain(|name| !required.contains(name));
    effective.policy.required_secrets = required.iter().cloned().collect();
    required.extend(effective.policy.optional_secrets.iter().cloned());
    effective.policy.allowed_secrets = required.into_iter().collect();
    effective.policy.confirm |= profile.dangerous;
    // Re-evaluate ACLs with the proposed names. Existing path-scope requirements are
    // preserved, and the durable writer will validate the full policy again.
    let mut proposed_document = document;
    proposed_document.commands.insert(effective.policy.name.clone(), effective.policy.clone());
    crate::enforce_secret_access_policies(
        &proposed_document,
        &effective.policy,
        &resolved.root,
        &canonical_cwd,
    )?;
    writeln!(output, "proposed_command: {}", effective.policy.name)?;
    writeln!(output, "argv: {}", serde_json::to_string(&policy_argv(&effective.policy))?)?;
    writeln!(output, "working_directory: {}", context.cwd.display())?;
    writeln!(output, "profile: {}", profile.name)?;
    writeln!(
        output,
        "secret_names: {}",
        effective
            .policy
            .required_secrets
            .iter()
            .map(SecretName::as_str)
            .collect::<Vec<_>>()
            .join(",")
    )?;
    if profile.dangerous {
        writeln!(output, "dangerous_profile: {}", profile.name)?;
    }
    let expected = format!("approve {}", effective.policy.name);
    writeln!(output, "type '{expected}' to save this command and approve these names")?;
    output.flush()?;
    let confirmation = context.confirmation_reader.read_confirmation("command approval")?;
    if confirmation.trim_end_matches(['\r', '\n']) != expected {
        return Err(confirmation_failed_error("command approval confirmation did not match"));
    }
    if profile.dangerous {
        writeln!(output, "type '{}' to confirm access to this dangerous profile", profile.name)?;
        output.flush()?;
        let confirmation = context.confirmation_reader.read_confirmation("dangerous profile")?;
        if confirmation.trim_end_matches(['\r', '\n']) != profile.name {
            return Err(confirmation_failed_error("dangerous profile confirmation did not match"));
        }
    }
    let mut base_policy = effective.policy.clone();
    if let Some(scope) = proposed_document.path_scope_for(&resolved.root, &canonical_cwd) {
        let scoped =
            scope.required_secrets.iter().chain(&scope.optional_secrets).collect::<BTreeSet<_>>();
        base_policy.required_secrets.retain(|name| !scoped.contains(name));
        base_policy.optional_secrets.retain(|name| !scoped.contains(name));
        base_policy.allowed_secrets.retain(|name| !scoped.contains(name));
    }
    crate::commands::policy::persist_command_policy(context, resolved, &base_policy, source)?;
    load_command_policy_or_audit_denial(context, store, resolved, &effective.policy.name)
}

fn requested_run_argv(run_args: &RunArgs, project_root: &Path) -> Result<Vec<String>, CliError> {
    let argv = match run_args.policy.as_deref().filter(|value| !value.is_empty()) {
        None => {
            if run_args.argv.is_empty() {
                return Err(invalid_policy_error("provide a saved command or -- <command>"));
            }
            run_args.argv.clone()
        }
        Some(policy_name) => {
            let mut args = run_args.runner_args.clone();
            args.extend(run_args.argv.iter().cloned());
            expand_runner_command(policy_name, &args, project_root)?.argv
        }
    };
    Ok(argv)
}

fn next_command_name(document: &locket_core::PolicyDocument) -> String {
    let mut policy_name = "dev".to_owned();
    if document.commands.contains_key(&policy_name) {
        let mut suffix = 2;
        while document.commands.contains_key(&format!("dev_{suffix}")) {
            suffix += 1;
        }
        policy_name = format!("dev_{suffix}");
    }
    policy_name
}

fn expand_runner_command(
    runner: &str,
    runner_args: &[String],
    project_root: &Path,
) -> Result<ExpandedRunnerCommand, CliError> {
    if runner_args.is_empty() {
        return Err(invalid_policy_error(format!("runner {runner} requires a target")));
    }
    let command_argv = match runner {
        "npm" | "pnpm" | "yarn" | "bun" => expand_node_runner(runner, runner_args, project_root)?,
        "cargo" | "make" | "just" | "task" | "python" => {
            let mut command_argv = Vec::with_capacity(runner_args.len() + 1);
            command_argv.push(runner.to_owned());
            command_argv.extend(runner_args.iter().cloned());
            command_argv
        }
        "poetry" | "uv" => expand_run_prefix_runner(runner, runner_args),
        _ => {
            return Err(invalid_policy_error(format!(
                "unsupported runner adapter: {runner}. Use `locket run <policy>` or `locket run --secret NAME -- <command>`"
            )));
        }
    };
    Ok(ExpandedRunnerCommand {
        policy_name: runner_policy_name(runner, runner_args),
        argv: command_argv,
    })
}

fn expand_node_runner(
    runner: &str,
    runner_args: &[String],
    project_root: &Path,
) -> Result<Vec<String>, CliError> {
    let (script, command_argv) = if runner_args.first().is_some_and(|value| value == "run") {
        let Some(script) = runner_args.get(1) else {
            return Err(invalid_policy_error(format!("{runner} run requires a script name")));
        };
        let mut command_argv = Vec::with_capacity(runner_args.len() + 1);
        command_argv.push(runner.to_owned());
        command_argv.extend(runner_args.iter().cloned());
        (script.as_str(), command_argv)
    } else {
        let script = runner_args[0].as_str();
        let mut command_argv = Vec::with_capacity(runner_args.len() + 2);
        command_argv.push(runner.to_owned());
        command_argv.push("run".to_owned());
        command_argv.extend(runner_args.iter().cloned());
        (script, command_argv)
    };
    validate_package_script(project_root, script)?;
    Ok(command_argv)
}

fn expand_run_prefix_runner(runner: &str, runner_args: &[String]) -> Vec<String> {
    let mut command_argv = Vec::with_capacity(runner_args.len() + 2);
    command_argv.push(runner.to_owned());
    if runner_args.first().is_none_or(|value| value != "run") {
        command_argv.push("run".to_owned());
    }
    command_argv.extend(runner_args.iter().cloned());
    command_argv
}

fn validate_package_script(project_root: &Path, script: &str) -> Result<(), CliError> {
    let package_json = project_root.join("package.json");
    if !package_json.exists() {
        return Ok(());
    }
    let content = fs::read_to_string(&package_json)?;
    let manifest: Value = serde_json::from_str(&content)?;
    if manifest
        .get("scripts")
        .and_then(Value::as_object)
        .is_some_and(|scripts| scripts.contains_key(script))
    {
        return Ok(());
    }
    Err(invalid_policy_error(format!(
        "npm script not found in {}: {script}",
        package_json.display()
    )))
}

fn runner_policy_name(runner: &str, args: &[String]) -> String {
    let target = if args.first().is_some_and(|value| value == "run") {
        args.get(1).map_or("run", String::as_str)
    } else {
        args.first().map_or("run", String::as_str)
    };
    format!("{runner}:{target}")
}

#[cfg(test)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn expand_runner_command_for_tests(
    runner: &str,
    args: &[String],
    project_root: &Path,
) -> Result<Vec<String>, CliError> {
    expand_runner_command(runner, args, project_root).map(|expanded| expanded.argv)
}

#[cfg(test)]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn runner_policy_name_for_tests(runner: &str, args: &[String]) -> String {
    runner_policy_name(runner, args)
}

/// Names whose availability can be checked without running external commands.
pub struct RequiredVariableAvailability {
    pub missing: Vec<String>,
    pub missing_shared: Vec<String>,
    pub unknown: Vec<String>,
}

pub fn required_variable_availability(
    store: &Store,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
) -> Result<RequiredVariableAvailability, CliError> {
    let selections = policy_secret_selections(store, resolved, profile, policy)?;
    let mut external_names = BTreeSet::new();
    let mut deferred_source = false;
    for source in &policy.external_env_sources {
        match source {
            ExternalEnvSource::Parent => {
                external_names.extend(
                    policy
                        .allowed_secrets
                        .iter()
                        .filter(|name| std::env::var_os(name.as_str()).is_some())
                        .map(|name| name.as_str().to_owned()),
                );
            }
            ExternalEnvSource::File(path) => {
                external_names
                    .extend(resolve_external_env_file(path, &resolved.root, policy)?.into_keys());
            }
            ExternalEnvSource::Compose | ExternalEnvSource::Ide => deferred_source = true,
        }
    }
    let document = crate::read_policy_document(&resolved.root.join(crate::LOCKET_TOML))?;
    external_names.extend(
        document
            .variables
            .iter()
            .filter(|(name, contract)| {
                contract.default.is_some()
                    && policy
                        .allowed_secrets
                        .iter()
                        .any(|allowed| allowed.as_str() == name.as_str())
            })
            .map(|(name, _)| name.clone()),
    );
    let parent =
        std::env::vars().map(|(name, value)| (name, locket_exec::env_value(value))).collect();
    let inherit = policy.inherit_env.iter().map(String::as_str).collect::<Vec<_>>();
    let inherited = locket_exec::merge_environment(
        &parent,
        locket_exec::DEFAULT_SAFE_ALLOWLIST,
        &inherit,
        &locket_exec::EnvMap::new(),
        &locket_exec::EnvMap::new(),
        policy.env_mode,
        policy.override_behavior,
    )
    .map_err(|_| invalid_policy_error("environment resolution failed"))?;
    external_names.extend(inherited.into_keys());
    let mut result = RequiredVariableAvailability {
        missing: Vec::new(),
        missing_shared: Vec::new(),
        unknown: Vec::new(),
    };
    for selection in selections {
        if selection.shared && selection.selected.is_none() {
            result.missing_shared.push(selection.name);
        } else if selection.required
            && selection.selected.is_none()
            && !external_names.contains(&selection.name)
        {
            if deferred_source {
                result.unknown.push(selection.name);
            } else {
                result.missing.push(selection.name);
            }
        }
    }
    Ok(result)
}

/// Whether a policy execution asks the agent if it holds the vault unlocked,
/// so the audit row can be reserved in the agent.
#[derive(Clone, Copy, Default)]
enum AgentProbe {
    /// Do not ask.
    #[default]
    Skip,
    /// Ask once while preparing.
    Probe,
    /// The run already asked, for the resolved project, before any prompt.
    Known(crate::commands::agent::AgentVaultState),
}

impl AgentProbe {
    fn vault_state(
        self,
        context: &RuntimeContext,
        resolved: &ResolvedProject,
        profile: &ProfileRecord,
    ) -> AgentVaultState {
        match self {
            Self::Skip => AgentVaultState::Absent,
            Self::Known(state)
                if state != AgentVaultState::Absent
                    && profile.project_id == resolved.config.project_id.as_str() =>
            {
                state
            }
            Self::Known(_) | Self::Probe => probe_agent_vault(context, &profile.project_id),
        }
    }
}

/// How a policy execution is prepared.
#[derive(Clone, Copy, Default)]
struct PrepareOptions {
    /// Child output is redacted.
    protect_output: bool,
    /// How the agent's hold on the vault is learned.
    agent_probe: AgentProbe,
    /// Verification runs (`fleet verify`, `import --verify-policy`) take
    /// values from an agent that holds the vault, under their batched grants.
    /// Other runs decrypt locally when every key loads without a keychain
    /// dialog, and use the agent only when one would be needed.
    agent_values_first: bool,
}

impl PrepareOptions {
    fn check_vaults(
        self,
        unlock: &ExecutionUnlock<'_>,
        resolved: &ResolvedProject,
        source: &ApprovedPolicySource,
        diagnostics: Option<&mut dyn Write>,
    ) -> Result<(bool, bool), CliError> {
        let check = |after_unlock| {
            if after_unlock {
                source.require_current(unlock.store, resolved, &unlock.policy.name)?;
            }
            let probe = if after_unlock { AgentProbe::Probe } else { self.agent_probe };
            let state = probe.vault_state(unlock.context, resolved, unlock.profile);
            let agent_values = agent_delivers_values(
                unlock.context,
                unlock.profile,
                unlock.policy,
                unlock.selections,
                state,
                self.agent_values_first,
            )?;
            Ok((state == AgentVaultState::Unlocked, agent_values))
        };
        diagnostics.map_or_else(
            || check(false),
            |diagnostics| unlock.retry_if_locked(diagnostics, None, check),
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn prepare_policy_execution(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &Store,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    approved: &ApprovedRunPolicy,
    options: PrepareOptions,
    diagnostics: Option<&mut dyn Write>,
) -> Result<PreparedPolicyExecution, CliError> {
    let protect_output = options.protect_output;
    let policy = &approved.effective.policy;
    let document = &approved.source.document;
    approved.source.require_current(store, resolved, &policy.name)?;
    let selections = policy_secret_selections(store, resolved, profile, policy)?;
    check_policy_secret_availability(store, &selections)?;
    ensure_agent_running_for_execution(context)?;
    let unlock = ExecutionUnlock { context, store, profile, policy, selections: &selections };
    let (agent_unlocked, agent_values) =
        options.check_vaults(&unlock, resolved, &approved.source, diagnostics)?;
    let parent_env = std::env::vars()
        .map(|(name, value)| (name, locket_exec::env_value(value)))
        .collect::<locket_exec::EnvMap>();
    let (agent_access, external_env) = prepare_policy_sources(
        context,
        store,
        resolved,
        profile,
        approved,
        &selections,
        &parent_env,
        agent_values,
    )?;
    // Every value is read while preparing; the reference grant ends with it.
    let _reference_grant = ReferenceGrant {
        context,
        grant_id: agent_access.as_ref().and_then(|access| access.resolve_grant_id.clone()),
    };
    write_configuration_warnings(document, policy, output)?;

    let mut locket_env =
        policy_locket_env(context, store, profile, &selections, agent_access.is_some())?;
    if let Some(agent_access) = agent_access.as_ref() {
        locket_env.extend(policy_locket_env_via_agent(
            context,
            resolved,
            profile,
            policy,
            &selections,
            agent_access,
        )?);
    }
    warn_implicit_locket_override_conflicts(
        output,
        policy,
        &parent_env,
        &external_env,
        &locket_env,
    )?;
    let mut reference_secret_names = Vec::new();
    let argv = if let Some(agent_access) = agent_access.as_ref() {
        policy_argv_with_resolved_references(
            context,
            resolved,
            profile,
            policy,
            agent_access,
            &mut reference_secret_names,
        )?
    } else {
        policy_argv(policy)
    };
    let request = locket_exec::ExecutionRequest {
        argv,
        parent_env,
        inherit_env: policy.inherit_env.clone(),
        external_env: external_env.clone(),
        locket_env,
        env_mode: policy.env_mode,
        override_mode: policy.override_behavior,
    };
    let mut prepared = super::prepare_vault_execution(&request)?;
    finalize_configuration_environment(document, policy, &mut prepared.env)?;
    let external_env_names = external_env.keys().map(ToOwned::to_owned).collect::<Vec<_>>();
    let secret_names = unique_secret_names(
        selections
            .iter()
            .filter_map(|selection| selection.selected.as_ref().map(|secret| secret.name.as_str()))
            .chain(external_env_names.iter().map(String::as_str))
            .chain(reference_secret_names.iter().map(String::as_str))
            .chain(
                policy
                    .allowed_secrets
                    .iter()
                    .filter(|name| prepared.env.contains_key(name.as_str()))
                    .map(SecretName::as_str),
            ),
    );
    let external_env_names = unique_secret_names(external_env_names.iter().map(String::as_str));

    let protection_inputs =
        protect_output.then(|| ProtectionInputs::collect(&request, &prepared, policy));
    Ok(PreparedPolicyExecution {
        selections,
        secret_names,
        external_env_names,
        protection_inputs,
        prepared,
        agent_unlocked,
    })
}

#[allow(clippy::too_many_arguments)]
fn prepare_policy_sources(
    context: &RuntimeContext,
    store: &Store,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    approved: &ApprovedRunPolicy,
    selections: &[PolicySecretSelection],
    parent_env: &locket_exec::EnvMap,
    agent_values: bool,
) -> Result<(Option<AgentPolicyAccess>, locket_exec::EnvMap), CliError> {
    let policy = &approved.effective.policy;
    // The IDE source needs a grant for its session map and reference lookups.
    let has_ide_source = policy_has_ide_source(policy);
    let agent_access = if agent_values {
        Some(prepare_agent_policy_access(
            context,
            store,
            resolved,
            profile,
            policy,
            &approved.source,
            selections,
        )?)
    } else {
        None
    };
    let ide_ctx = agent_access.as_ref().filter(|_| has_ide_source).map(|access| {
        IdeEnvSourceContext { context, resolved, profile, policy, agent_access: access }
    });
    let external_env = resolve_policy_external_env_with_compose_config_command(
        policy,
        parent_env,
        &resolved.root,
        &ComposeConfigCommand::docker(),
        ide_ctx.as_ref(),
    )?;
    Ok((agent_access, external_env))
}

/// Checks shared vaults before any grant request or value read, then chooses
/// agent delivery when the policy requires it or a needed local key is locked.
pub(super) fn agent_delivers_values(
    context: &RuntimeContext,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
    selections: &[PolicySecretSelection],
    state: AgentVaultState,
    agent_values_first: bool,
) -> Result<bool, CliError> {
    let shared = shared_projects(selections);
    for project in &shared {
        require_shared_vault_unlocked(context, project)?;
    }
    let needs_agent = policy.require_agent
        || policy_command_has_lk_references(policy)
        || policy_has_ide_source(policy);
    let use_agent = match state {
        AgentVaultState::Unlocked => {
            needs_agent
                || agent_values_first
                || !local_keys_load_silently(context, profile, selections)
        }
        AgentVaultState::Locked => {
            needs_agent
                || !shared.is_empty()
                || !local_keys_load_silently(context, profile, selections)
        }
        AgentVaultState::Absent | AgentVaultState::Unavailable => needs_agent,
    };
    if !use_agent {
        return Ok(false);
    }
    match state {
        AgentVaultState::Unlocked => Ok(true),
        AgentVaultState::Locked => Err(execution_vault_locked(
            context,
            &profile.project_id,
            "the policy's project vault",
            "executing the policy",
        )),
        AgentVaultState::Absent | AgentVaultState::Unavailable => Err(typed_cli_error(
            LocketError::AgentUnavailable,
            "AgentUnavailable: could not verify the unlock for the policy's project vault",
        )),
    }
}

/// Whether every vault key the local value path needs loads without a
/// keychain dialog. A run with no stored value needs none.
pub(super) fn local_keys_load_silently(
    context: &RuntimeContext,
    profile: &ProfileRecord,
    selections: &[PolicySecretSelection],
) -> bool {
    let mut projects = selections
        .iter()
        .filter_map(|selection| selection.selected.as_ref())
        .map(|secret| secret.project_id.as_str())
        .collect::<BTreeSet<_>>();
    // `@shared` delivery also proves access to the consuming vault.
    if !shared_projects(selections).is_empty() {
        projects.insert(profile.project_id.as_str());
    }
    // One `root:local-v1` read covers every vault; each loaded key is cached
    // for the local value path, which then reads no keychain item again.
    locket_platform::with_cached_root_kek(|| {
        projects.into_iter().all(|project| {
            crate::runtime::key_access::load_master_key_silently(context, project).is_some()
        })
    })
}

pub(super) fn check_policy_secret_availability(
    store: &Store,
    selections: &[PolicySecretSelection],
) -> Result<(), CliError> {
    let missing_shared = selections
        .iter()
        .filter(|selection| selection.shared && selection.selected.is_none())
        .map(|selection| selection.name.as_str())
        .collect::<Vec<_>>();
    if !missing_shared.is_empty() {
        return Err(invalid_policy_error(format!(
            "required secret(s) missing from @shared: {}",
            missing_shared.join(", ")
        )));
    }
    for secret in selections.iter().filter_map(|selection| selection.selected.as_ref()) {
        crate::commands::secrets::expiry::check_secret_expiry(store, &secret.id)?;
    }
    Ok(())
}

fn shared_projects(selections: &[PolicySecretSelection]) -> BTreeSet<&str> {
    selections
        .iter()
        .filter(|selection| selection.shared)
        .filter_map(|selection| {
            selection.selected.as_ref().map(|secret| secret.project_id.as_str())
        })
        .collect()
}

pub(super) fn require_shared_policy_vaults_unlocked(
    context: &RuntimeContext,
    store: &Store,
    profile: &ProfileRecord,
    selections: &[PolicySecretSelection],
) -> Result<(), CliError> {
    let shared_projects = shared_projects(selections);
    if !shared_projects.is_empty() {
        for project_id in shared_projects {
            require_vault_unlocked(
                context,
                project_id,
                "the Global Vault",
                "executing with shared secrets",
            )?;
        }
        require_consumer_vault_access(
            context,
            store,
            profile,
            "the policy's project vault",
            "executing with shared secrets",
            false,
        )?;
    }
    Ok(())
}

pub(in crate::commands) fn require_linked_secret_access(
    context: &RuntimeContext,
    store: &Store,
    consumer: &ProfileRecord,
    secret: &SecretRecord,
    consumer_unlock_verified: bool,
) -> Result<(), CliError> {
    if secret.project_id != consumer.project_id {
        require_vault_unlocked(
            context,
            &secret.project_id,
            "the Global Vault",
            "accessing shared secrets",
        )?;
        require_consumer_vault_access(
            context,
            store,
            consumer,
            "the consuming project vault",
            "accessing shared secrets",
            consumer_unlock_verified,
        )?;
    }
    Ok(())
}

fn require_consumer_vault_access(
    context: &RuntimeContext,
    store: &Store,
    profile: &ProfileRecord,
    vault_name: &str,
    action: &str,
    unlock_verified: bool,
) -> Result<(), CliError> {
    if !unlock_verified {
        require_vault_unlocked(context, &profile.project_id, vault_name, action)?;
    }
    load_profile_key(context, store, &profile.project_id, &profile.id, KeyPurpose::ProfileSecret)?;
    Ok(())
}

pub(super) fn require_shared_vault_unlocked(
    context: &RuntimeContext,
    project_id: &str,
) -> Result<(), CliError> {
    require_vault_unlocked(context, project_id, "the Global Vault", "executing with shared secrets")
}

fn require_verification_vault_unlocked(
    context: &RuntimeContext,
    project_id: &str,
) -> Result<(), CliError> {
    crate::commands::vault::lock::ensure_verification_vaults_unlocked(
        context,
        &mut io::sink(),
        &crate::commands::vault::lock::VerificationVaults {
            project_ids: vec![project_id.to_owned()],
            action: "the verification run",
            offer_name: "the verification run",
            unlock_command: verification_unlock_command(context, project_id),
            offer: false,
        },
    )
}

/// `locket unlock --project <selector>` for the vault a verification run of
/// `project_id` needs.
pub(in crate::commands) fn verification_unlock_command(
    context: &RuntimeContext,
    project_id: &str,
) -> String {
    let store = Store::open_read_only(&context.store_path).ok();
    let selector =
        crate::commands::discovery::preferred_unlock_selector(store.as_ref(), project_id, None);
    format!("locket unlock --project {}", crate::support::handoff::shell_quote(&selector))
}

pub(in crate::commands) fn require_vault_unlocked(
    context: &RuntimeContext,
    project_id: &str,
    vault_name: &str,
    action: &str,
) -> Result<(), CliError> {
    // In-process command fixtures without an agent exercise local decryption.
    #[cfg(test)]
    if context.agent_data_dir.is_none() {
        return Ok(());
    }
    let snapshot = request_project_status_snapshot(&crate::agent_socket_path(context), project_id)
        .map_err(|error| {
            typed_cli_error(
                LocketError::AgentUnavailable,
                format!("could not verify the unlock for {vault_name}: {error}"),
            )
        })?;
    if snapshot["project_id"].as_str() != Some(project_id)
        || snapshot["lock_state"].as_str() != Some("unlocked")
    {
        return Err(execution_vault_locked(context, project_id, vault_name, action));
    }
    Ok(())
}

fn execution_vault_locked(
    context: &RuntimeContext,
    project_id: &str,
    vault_name: &str,
    action: &str,
) -> CliError {
    let command = if project_id.starts_with(crate::commands::discovery::SHARED_PROJECT_PREFIX) {
        "locket unlock --shared".to_owned()
    } else {
        verification_unlock_command(context, project_id)
    };
    typed_cli_error(
        LocketError::UnlockRequired,
        format!("unlock {vault_name} with `{command}` before {action}"),
    )
}

pub fn resolve_policy_external_env(
    policy: &CommandPolicy,
    parent_env: &locket_exec::EnvMap,
    project_root: &Path,
) -> Result<locket_exec::EnvMap, CliError> {
    resolve_policy_external_env_with_compose_config_command(
        policy,
        parent_env,
        project_root,
        &ComposeConfigCommand::docker(),
        None,
    )
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) struct ComposeConfigCommand<'a> {
    program: &'a Path,
    args: &'a [&'a str],
}

#[allow(clippy::elidable_lifetime_names)]
impl<'a> ComposeConfigCommand<'a> {
    #[cfg(test)]
    pub(crate) const fn new(program: &'a Path, args: &'a [&'a str]) -> Self {
        Self { program, args }
    }

    fn docker() -> Self {
        Self { program: Path::new("docker"), args: &["compose", "config", "--format", "json"] }
    }
}

/// Inputs needed to resolve the `ide` external env source against the
/// running agent. `None` is passed by the `env` and `env inspect`
/// commands, which intentionally do not bring an agent socket into the
/// picture; they keep returning the typed `IdeEnvSessionUnavailable`
/// error so the caller is reminded to run the policy through `locket
/// run`.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct IdeEnvSourceContext<'a> {
    context: &'a RuntimeContext,
    resolved: &'a ResolvedProject,
    profile: &'a ProfileRecord,
    policy: &'a CommandPolicy,
    agent_access: &'a AgentPolicyAccess,
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn resolve_policy_external_env_with_compose_config_command(
    policy: &CommandPolicy,
    parent_env: &locket_exec::EnvMap,
    project_root: &Path,
    compose_config_command: &ComposeConfigCommand<'_>,
    ide: Option<&IdeEnvSourceContext<'_>>,
) -> Result<locket_exec::EnvMap, CliError> {
    let mut external_env = locket_exec::EnvMap::new();
    for source in &policy.external_env_sources {
        match source {
            ExternalEnvSource::Parent => {
                external_env.extend(locket_exec::resolve_parent_external_env(
                    parent_env,
                    policy.allowed_secrets.iter().map(SecretName::as_str),
                ));
            }
            ExternalEnvSource::File(path) => {
                external_env.extend(resolve_external_env_file(path, project_root, policy)?);
            }
            ExternalEnvSource::Compose => {
                external_env.extend(resolve_external_env_compose(
                    compose_config_command,
                    parent_env,
                    project_root,
                    policy,
                )?);
            }
            ExternalEnvSource::Ide => {
                let Some(ide) = ide else {
                    return Err(ide_env_session_unavailable_error(
                        "agent IDE env-session resolution requires `locket run`",
                    ));
                };
                external_env.extend(resolve_external_env_ide(ide, parent_env)?);
            }
        }
    }
    Ok(external_env)
}

fn resolve_external_env_ide(
    ide: &IdeEnvSourceContext<'_>,
    parent_env: &locket_exec::EnvMap,
) -> Result<locket_exec::EnvMap, CliError> {
    // Prefer the parent_env snapshot the caller already collected so
    // tests can drive the consumer with a deterministic session id even
    // when the live process environment is empty.
    let session_id = parent_env
        .get("LOCKET_IDE_ENV_SESSION")
        .map(|value| value.as_str().to_owned())
        .or_else(|| std::env::var("LOCKET_IDE_ENV_SESSION").ok())
        .ok_or_else(|| ide_env_session_unavailable_error("LOCKET_IDE_ENV_SESSION not set"))?;
    resolve_external_env_ide_with_session_id(ide, &session_id)
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn resolve_external_env_ide_with_session_id(
    ide: &IdeEnvSourceContext<'_>,
    session_id: &str,
) -> Result<locket_exec::EnvMap, CliError> {
    if session_id.is_empty() {
        return Err(ide_env_session_unavailable_error("LOCKET_IDE_ENV_SESSION not set"));
    }
    let request = locket_agent::IdeEnvSessionRequest {
        session_id: session_id.to_owned(),
        project_id: ide.resolved.config.project_id.to_string(),
    };
    let response: locket_agent::IdeEnvSessionResponse = agent_invoke(
        ide.context,
        locket_agent::AgentMethod::IdeEnvSession,
        &request,
        "look up IDE env session",
    )?;
    let allowed_names: BTreeSet<&str> =
        ide.policy.allowed_secrets.iter().map(SecretName::as_str).collect();
    let mut env = locket_exec::EnvMap::new();
    for name in response.env_names {
        if !allowed_names.contains(name.as_str()) {
            // Names not on the policy allow-list never enter the env
            // map. The agent's session map carries IDE-side intent, but
            // the policy is the final authority.
            continue;
        }
        super::ensure_vault_env_name(&name)?;
        let reference = format!("lk://{}/{}", ide.profile.name, name);
        let resolved = resolve_reference_via_agent(
            ide.context,
            ide.resolved,
            ide.profile,
            ide.policy,
            ide.agent_access,
            &reference,
        )?;
        env.insert(name, locket_exec::env_value(resolved.value));
    }
    Ok(env)
}

/// Test-only constructor for an `IdeEnvSourceContext`. Exposed so unit
/// tests can drive `resolve_external_env_ide_with_session_id` against a
/// real in-process agent without going through the full `locket run`
/// pipeline.
#[cfg(all(test, unix))]
#[allow(clippy::redundant_pub_crate)]
pub(crate) const fn ide_env_source_context_for_tests<'a>(
    context: &'a RuntimeContext,
    resolved: &'a ResolvedProject,
    profile: &'a ProfileRecord,
    policy: &'a CommandPolicy,
    agent_access: &'a AgentPolicyAccess,
) -> IdeEnvSourceContext<'a> {
    IdeEnvSourceContext { context, resolved, profile, policy, agent_access }
}

/// Test-only helper for the reference grant of an already unlocked policy run.
#[cfg(all(test, unix))]
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn prepare_agent_policy_access_for_tests(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
) -> Result<AgentPolicyAccess, CliError> {
    let store = open_store(context)?;
    let source = require_approved_policy_source(&store, resolved, &policy.name)?;
    prepare_agent_policy_access(context, &store, resolved, profile, policy, &source, &[])
}

const COMPOSE_ROUTING_ENV: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "TMPDIR",
    "DOCKER_HOST",
    "DOCKER_CONTEXT",
    "DOCKER_CONFIG",
    "DOCKER_TLS_VERIFY",
    "DOCKER_CERT_PATH",
    "COMPOSE_PROJECT_NAME",
    "COMPOSE_FILE",
    "COMPOSE_PROFILES",
    "COMPOSE_ENV_FILES",
    "COMPOSE_PATH_SEPARATOR",
    "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME",
];

fn resolve_external_env_compose(
    compose_config_command: &ComposeConfigCommand<'_>,
    parent_env: &locket_exec::EnvMap,
    project_root: &Path,
    policy: &CommandPolicy,
) -> Result<locket_exec::EnvMap, CliError> {
    let mut compose_env = parent_env
        .iter()
        .filter(|(name, _)| {
            COMPOSE_ROUTING_ENV.contains(&name.as_str())
                || policy.inherit_env.contains(name)
                || (!locket_exec::is_child_runtime_control(name)
                    && policy
                        .allowed_secrets
                        .iter()
                        .any(|allowed| allowed.as_str() == name.as_str()))
        })
        .map(|(name, value)| (name.clone(), value.clone()))
        .collect();
    locket_exec::restrict_child_search_path(&mut compose_env);
    let output = ProcessCommand::new(compose_config_command.program)
        .args(compose_config_command.args)
        .current_dir(project_root)
        .env_clear()
        .envs(compose_env.iter().map(|(name, value)| (name, value.as_str())))
        .output()
        .map_err(|error| {
            external_source_unavailable_error(format!(
                "ExternalSourceUnavailable: docker compose config could not be started: {error}"
            ))
        })?;
    let stdout = Zeroizing::new(output.stdout);
    drop(Zeroizing::new(output.stderr));
    if !output.status.success() {
        return Err(external_source_unavailable_error(format!(
            "ExternalSourceUnavailable: docker compose config failed with status {}",
            output.status
        )));
    }
    resolve_external_env_compose_json(policy, &stdout)
}

fn warn_implicit_locket_override_conflicts(
    output: &mut impl Write,
    policy: &CommandPolicy,
    parent_env: &locket_exec::EnvMap,
    external_env: &locket_exec::EnvMap,
    locket_env: &locket_exec::EnvMap,
) -> Result<(), CliError> {
    if policy.override_explicit() {
        return Ok(());
    }
    let inherit_env = policy.inherit_env.iter().map(String::as_str).collect::<Vec<_>>();
    let base_env = locket_exec::merge_environment(
        parent_env,
        locket_exec::DEFAULT_SAFE_ALLOWLIST,
        &inherit_env,
        external_env,
        &locket_exec::EnvMap::new(),
        policy.env_mode,
        policy.override_behavior,
    )
    .map_err(|error| exec_prepare_error(locket_exec::ExecError::Environment(error)))?;
    let conflicts = locket_env
        .keys()
        .filter(|name| base_env.contains_key(*name))
        .cloned()
        .collect::<BTreeSet<_>>();
    if conflicts.is_empty() {
        return Ok(());
    }
    writeln!(
        output,
        "warning: implicit override=locket will replace existing env name(s): {}",
        conflicts.into_iter().collect::<Vec<_>>().join(", ")
    )?;
    Ok(())
}

fn resolve_external_env_file(
    declared_path: &Path,
    project_root: &Path,
    policy: &CommandPolicy,
) -> Result<locket_exec::EnvMap, CliError> {
    if declared_path.is_absolute() {
        return Err(invalid_policy_error(format!(
            "external env file {} must be a project-relative path",
            declared_path.display()
        )));
    }

    let canonical_root = project_root.canonicalize().map_err(|error| {
        invalid_policy_error(format!(
            "could not canonicalize project root {}: {error}",
            project_root.display()
        ))
    })?;
    let candidate = project_root.join(declared_path);
    let canonical_candidate = candidate.canonicalize().map_err(|error| {
        invalid_policy_error(format!(
            "external env file {} could not be opened: {error}",
            declared_path.display()
        ))
    })?;
    if !canonical_candidate.starts_with(&canonical_root) {
        return Err(invalid_policy_error(format!(
            "external env file {} resolves outside the project root",
            declared_path.display()
        )));
    }

    let allowed_names =
        policy.allowed_secrets.iter().map(|name| name.as_str().to_owned()).collect::<BTreeSet<_>>();
    let mut contents = Zeroizing::new(String::new());
    crate::commands::secrets::import::open_scoped_file(&canonical_candidate)?
        .read_to_string(&mut contents)?;
    let mut env = locket_exec::EnvMap::new();
    // External sources are data, never shell programs. Only a malformed
    // assignment to a name this command can receive affects its execution.
    let document = parse_dotenv(&contents, DotenvOptions { literal: true });
    if let Some(error) = document.errors.iter().find(|error| {
        let line = contents.lines().nth(error.line.saturating_sub(1)).unwrap_or("").trim_start();
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let key = line
            .split_once('=')
            .map_or_else(|| line.split_whitespace().next().unwrap_or(""), |(key, _)| key.trim());
        allowed_names.contains(key)
    }) {
        return Err(metadata_invalid_error(format!(
            "external env file line {}: {}",
            error.line, error.message
        )));
    }
    for entry in document.entries {
        if allowed_names.contains(&entry.key) {
            env.insert(entry.key, locket_exec::env_value(entry.value));
        }
    }
    Ok(env)
}

fn resolve_external_env_compose_json(
    policy: &CommandPolicy,
    stdout: &[u8],
) -> Result<locket_exec::EnvMap, CliError> {
    let config: Value = serde_json::from_slice(stdout).map_err(|error| {
        external_source_unavailable_error(format!(
            "ExternalSourceUnavailable: docker compose config returned invalid JSON: {error}"
        ))
    })?;
    let allowed_names =
        policy.allowed_secrets.iter().map(|name| name.as_str().to_owned()).collect::<BTreeSet<_>>();
    let mut env = locket_exec::EnvMap::new();
    if let Some(environment) = config.get("environment") {
        extend_env_from_compose_environment(&mut env, &allowed_names, environment);
    }
    if let Some(services) = config.get("services").and_then(Value::as_object) {
        for service in services.values() {
            if let Some(environment) = service.get("environment") {
                extend_env_from_compose_environment(&mut env, &allowed_names, environment);
            }
        }
    }
    Ok(env)
}

fn extend_env_from_compose_environment(
    env: &mut locket_exec::EnvMap,
    allowed_names: &BTreeSet<String>,
    environment: &Value,
) {
    match environment {
        Value::Object(entries) => {
            for (name, value) in entries {
                if allowed_names.contains(name)
                    && let Some(value) = compose_env_value_as_string(value)
                {
                    env.insert(name.clone(), locket_exec::env_value(value));
                }
            }
        }
        Value::Array(entries) => {
            for entry in entries {
                let Some(entry) = entry.as_str() else {
                    continue;
                };
                let Some((name, value)) = entry.split_once('=') else {
                    continue;
                };
                if allowed_names.contains(name) {
                    env.insert(name.to_owned(), locket_exec::env_value(value.to_owned()));
                }
            }
        }
        _ => {}
    }
}

fn compose_env_value_as_string(value: &serde_json::Value) -> Option<String> {
    match value {
        Value::String(value) => Some(value.clone()),
        Value::Number(value) => Some(value.to_string()),
        Value::Bool(value) => Some(value.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => None,
    }
}

fn policy_locket_env(
    context: &RuntimeContext,
    store: &Store,
    profile: &ProfileRecord,
    selections: &[PolicySecretSelection],
    via_agent: bool,
) -> Result<locket_exec::EnvMap, CliError> {
    let mut locket_env = locket_exec::EnvMap::new();
    // The caller checked every Global Vault unlock. Through the agent, its
    // hold on the consuming vault proves access to it.
    if via_agent {
        return Ok(locket_env);
    }
    if !shared_projects(selections).is_empty() {
        require_consumer_vault_access(
            context,
            store,
            profile,
            "the policy's project vault",
            "executing with shared secrets",
            false,
        )?;
    }
    for selection in selections {
        if let Some(secret) = &selection.selected {
            let value = decrypt_secret_version(
                context,
                store,
                &secret.project_id,
                &secret.profile_id,
                secret,
                secret.current_version,
            )?;
            locket_env.insert(selection.name.clone(), value);
        }
    }
    Ok(locket_env)
}

pub(super) fn policy_locket_env_via_agent(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
    selections: &[PolicySecretSelection],
    agent_access: &AgentPolicyAccess,
) -> Result<locket_exec::EnvMap, CliError> {
    let mut locket_env = locket_exec::EnvMap::new();
    for selection in selections {
        // `@shared` values resolve through the agent as well: a link from
        // this profile, or one of the policy's `shared_secrets`.
        if selection.selected.is_some() {
            let reference = format!("lk://{}/{}", profile.name, selection.name);
            let response = resolve_reference_via_agent(
                context,
                resolved,
                profile,
                policy,
                agent_access,
                &reference,
            )?;
            locket_env.insert(selection.name.clone(), locket_exec::env_value(response.value));
        }
    }
    Ok(locket_env)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn prepare_agent_policy_access(
    context: &RuntimeContext,
    store: &Store,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
    source: &ApprovedPolicySource,
    selections: &[PolicySecretSelection],
) -> Result<AgentPolicyAccess, CliError> {
    source.require_current(store, resolved, &policy.name)?;
    let binding = agent_grant_binding()?.with_execution(&policy.name, context.cwd.canonicalize()?);
    let resolve_grant_id = if needs_reference_grant(policy, selections) {
        Some(
            request_agent_grant(
                context,
                resolved,
                profile,
                policy,
                locket_agent::GrantAction::ResolveReference,
                &binding,
            )?
            .grant_id,
        )
    } else {
        None
    };
    Ok(AgentPolicyAccess { resolve_grant_id, binding })
}

/// Whether an agent-backed run resolves values or references under a
/// `ResolveReference` grant.
fn needs_reference_grant(policy: &CommandPolicy, selections: &[PolicySecretSelection]) -> bool {
    policy_command_has_lk_references(policy)
        || selections.iter().any(|s| s.selected.is_some())
        || policy_has_ide_source(policy)
}

/// The `ResolveReference` grant a verification run of `policy_name` from
/// `context.cwd` will request, when it will take values from an agent that
/// already holds the vault unlocked. Batched commands request it up front.
///
/// An archiving import plans this before it writes, so it may add the
/// policy's first secret: every declared local secret counts, held or not,
/// so the run never needs a second approval. A run that ends up needing no
/// grant leaves its pooled one unused, and the batch revokes it.
pub(in crate::commands) fn verification_grant_request(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    policy_name: &str,
) -> Result<Option<locket_agent::RequestGrantPayload>, CliError> {
    let store = crate::commands::discovery::require_metadata_store(context)?;
    ensure_trusted_project_root(&store, resolved)?;
    let source = require_approved_policy_source(&store, resolved, policy_name)?;
    let effective = effective_command_policy_with_extra_args(
        &source.document,
        resolved,
        policy_name,
        &[],
        &context.cwd,
    )?;
    let policy = &effective.policy;
    let profile = effective_policy_profile(&store, resolved, &effective)?;
    let selections = policy_secret_selections(&store, resolved, &profile, policy)?;
    let may_need_grant = policy_command_has_lk_references(policy)
        || !selections.is_empty()
        || policy_has_ide_source(policy);
    if !may_need_grant
        || crate::commands::agent::probe_agent_vault(context, &profile.project_id)
            != crate::commands::agent::AgentVaultState::Unlocked
    {
        return Ok(None);
    }
    let binding = agent_grant_binding()?.with_execution(&policy.name, context.cwd.canonicalize()?);
    Ok(Some(agent_grant_request(
        resolved,
        &profile,
        policy,
        locket_agent::GrantAction::ResolveReference,
        &binding,
    )))
}

fn agent_grant_request(
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
    action: locket_agent::GrantAction,
    binding: &locket_agent::GrantBinding,
) -> locket_agent::RequestGrantPayload {
    locket_agent::RequestGrantPayload {
        project_id: resolved.config.project_id.to_string(),
        profile_id: profile.id.clone(),
        policy_name: None,
        action,
        confirm_dangerous: profile.dangerous,
        ttl_seconds: policy.ttl.as_secs(),
        binding: binding.clone(),
    }
}

fn request_agent_grant(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
    action: locket_agent::GrantAction,
    binding: &locket_agent::GrantBinding,
) -> Result<AgentGrantResponse, CliError> {
    let payload = agent_grant_request(resolved, profile, policy, action, binding);
    if let Some(grant_id) = crate::commands::grant_batch::take_preissued(context, &payload) {
        return Ok(AgentGrantResponse { grant_id });
    }
    agent_invoke(context, locket_agent::AgentMethod::RequestGrant, &payload, "request agent grant")
}

fn resolve_reference_via_agent(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
    agent_access: &AgentPolicyAccess,
    reference: &str,
) -> Result<locket_agent::ResolveResponse, CliError> {
    let Some(grant_id) = agent_access.resolve_grant_id.as_deref() else {
        return Err(typed_cli_error(
            LocketError::GrantRequired,
            "GrantRequired: ResolveReference grant was not issued",
        ));
    };
    let request = locket_agent::ResolveRequest {
        reference: reference.to_owned(),
        project_id: Some(resolved.config.project_id.to_string()),
        profile_id: Some(profile.id.clone()),
        policy_name: Some(policy.name.clone()),
        store_path: Some(context.store_path.display().to_string()),
        grant_id: Some(grant_id.to_owned()),
        binding: Some(agent_access.binding.clone()),
    };
    agent_invoke(
        context,
        locket_agent::AgentMethod::ResolveReference,
        &request,
        "resolve lk reference",
    )
}

fn policy_argv_with_resolved_references(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
    agent_access: &AgentPolicyAccess,
    reference_secret_names: &mut Vec<String>,
) -> Result<Vec<String>, CliError> {
    match &policy.command {
        CommandSpec::Argv(arguments) => arguments
            .iter()
            .map(|argument| {
                resolve_policy_argument_reference(
                    context,
                    resolved,
                    profile,
                    policy,
                    agent_access,
                    argument,
                    reference_secret_names,
                )
            })
            .collect(),
        CommandSpec::Shell(script) if script.contains("lk://") => Err(invalid_policy_error(
            "embedded lk:// references in shell policies are not supported yet",
        )),
        CommandSpec::Shell(script) => Ok(shell_argv(script)),
    }
}

fn resolve_policy_argument_reference(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &ProfileRecord,
    policy: &CommandPolicy,
    agent_access: &AgentPolicyAccess,
    argument: &str,
    reference_secret_names: &mut Vec<String>,
) -> Result<String, CliError> {
    if !argument.contains("lk://") {
        return Ok(argument.to_owned());
    }
    let parsed = LkReferenceUri::parse(argument)
        .map_err(|_| crate::runtime::error::invalid_reference_error("invalid lk:// reference"))?;
    reference_secret_names.push(parsed.key().as_str().to_owned());
    let response =
        resolve_reference_via_agent(context, resolved, profile, policy, agent_access, argument)?;
    Ok(response.value)
}

fn policy_has_ide_source(policy: &CommandPolicy) -> bool {
    policy.external_env_sources.iter().any(|source| matches!(source, ExternalEnvSource::Ide))
}

fn policy_command_has_lk_references(policy: &CommandPolicy) -> bool {
    match &policy.command {
        CommandSpec::Argv(arguments) => arguments.iter().any(|argument| argument.contains("lk://")),
        CommandSpec::Shell(script) => script.contains("lk://"),
    }
}

fn argv_reference_access(
    command: &CommandSpec,
    allow_insecure_argv: bool,
) -> Result<bool, CliError> {
    if let CommandSpec::Argv(arguments) = command
        && arguments.first().is_some_and(|program| program.contains("lk://"))
    {
        return Err(invalid_policy_error("a secret reference cannot select the executable"));
    }
    let contains_reference = match command {
        CommandSpec::Argv(arguments) => arguments.iter().any(|arg| arg.contains("lk://")),
        CommandSpec::Shell(script) => script.contains("lk://"),
    };
    if !contains_reference {
        return Ok(false);
    }
    if !allow_insecure_argv {
        return Err(invalid_policy_error(
            "secret values in process argv are visible via ps or /proc. Use environment injection or stdin, or pass --allow-insecure-argv to permit substitution",
        ));
    }
    if matches!(command, CommandSpec::Shell(_)) {
        return Err(invalid_policy_error(
            "embedded lk:// references in shell policies are unsupported",
        ));
    }
    Ok(true)
}

fn agent_grant_binding() -> Result<locket_agent::GrantBinding, CliError> {
    let binding = locket_platform::current_process_binding()?;
    Ok(locket_agent::GrantBinding::new(binding.pid, binding.process_start_time))
}

#[allow(clippy::redundant_pub_crate)]
pub(crate) fn agent_invoke<T, R>(
    context: &RuntimeContext,
    method: locket_agent::AgentMethod,
    payload: &T,
    operation: &'static str,
) -> Result<R, CliError>
where
    T: Serialize,
    R: DeserializeOwned,
{
    let payload = serde_json::to_value(payload)?;
    let response = agent_invoke_value(context, method, payload, operation)?;
    serde_json::from_value(response).map_err(CliError::from)
}

#[cfg(any(unix, windows))]
fn agent_invoke_value(
    context: &RuntimeContext,
    method: locket_agent::AgentMethod,
    payload: serde_json::Value,
    operation: &'static str,
) -> Result<serde_json::Value, CliError> {
    agent_invoke_endpoint_value(&crate::agent_socket_path(context), method, payload, operation)
}

#[cfg(any(unix, windows))]
fn agent_invoke_endpoint_value(
    socket_path: &Path,
    method: locket_agent::AgentMethod,
    payload: serde_json::Value,
    operation: &'static str,
) -> Result<serde_json::Value, CliError> {
    use crate::runtime::keychain_report::{record_agent_unlock_reply, record_agent_unlock_unknown};
    use locket_agent::{AgentMethod, RequestEnvelope, ResponseEnvelope};

    if method == AgentMethod::Unlock
        && payload.get("reason_detail").is_none()
        && !crate::runtime::prompts::prompts_disabled()
    {
        let _ =
            writeln!(io::stderr(), "locket: waiting for vault unlock (Touch ID or password)...");
    }
    let timeout = agent_rpc_deadline(method);
    let request = RequestEnvelope::new(format!("run-{operation}"), method, payload);
    // The agent reads the Keychain for unlock requests and reports the reads
    // in their success payload; any other outcome leaves them unknown.
    let unlock = matches!(method, AgentMethod::Unlock | AgentMethod::UnlockBatch);
    let response =
        crate::commands::agent::exchange_agent_request(socket_path, request, Some(timeout))
            .map_err(|error| {
                if unlock {
                    record_agent_unlock_unknown();
                }
                agent_exchange_error(method, operation, &error)
            })?;
    match response {
        ResponseEnvelope::Success(success) => {
            if unlock {
                record_agent_unlock_reply(&success.payload);
            }
            Ok(success.payload)
        }
        ResponseEnvelope::Error(error) => {
            if unlock {
                record_agent_unlock_unknown();
            }
            Err(crate::commands::agent::agent_error_envelope_to_cli(&error))
        }
    }
}

/// How long the CLI waits for an agent's answer to `method`.
///
/// A call that can wait on a Touch ID or password prompt outlasts the
/// verifier's 120-second deadline, so the agent can still report a typed
/// error; every other call keeps the short deadline.
#[allow(clippy::missing_const_for_fn, reason = "tests scale the short deadline at run time")]
pub fn agent_rpc_deadline(method: locket_agent::AgentMethod) -> std::time::Duration {
    use locket_agent::AgentMethod;
    match method {
        AgentMethod::Unlock
        | AgentMethod::UnlockBatch
        | AgentMethod::RequestGrant
        | AgentMethod::RequestGrantBatch
        | AgentMethod::PrepareExec
        | AgentMethod::CreateJoinInvite
        | AgentMethod::ApproveJoin => USER_VERIFICATION_RPC_DEADLINE,
        // Sent between the spawn and the wait; a slow agent must not stall
        // supervision of the running child.
        AgentMethod::ObserveRunChild => OBSERVE_RUN_CHILD_RPC_DEADLINE,
        _ => default_rpc_deadline(),
    }
}

/// Deadline for reporting a spawned child; the run goes on unobserved after it.
pub const OBSERVE_RUN_CHILD_RPC_DEADLINE: std::time::Duration = std::time::Duration::from_secs(2);

/// Verifier deadline (120 s) plus margin for the agent's reply.
pub const USER_VERIFICATION_RPC_DEADLINE: std::time::Duration = std::time::Duration::from_secs(150);

#[cfg(not(test))]
const fn default_rpc_deadline() -> std::time::Duration {
    std::time::Duration::from_secs(15)
}

#[cfg(test)]
thread_local! {
    /// Scales the short deadline down so tests can prove a slow verification
    /// outlasts it without waiting 15 seconds.
    pub(crate) static DEFAULT_RPC_DEADLINE: std::cell::Cell<std::time::Duration> =
        const { std::cell::Cell::new(std::time::Duration::from_secs(15)) };
}

#[cfg(test)]
fn default_rpc_deadline() -> std::time::Duration {
    DEFAULT_RPC_DEADLINE.with(std::cell::Cell::get)
}

#[cfg(any(unix, windows))]
fn agent_exchange_error(
    method: locket_agent::AgentMethod,
    operation: &'static str,
    error: &io::Error,
) -> CliError {
    if matches!(method, locket_agent::AgentMethod::Unlock | locket_agent::AgentMethod::UnlockBatch)
        && matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
    {
        return typed_cli_error(
            LocketError::UnlockRequired,
            "vault unlock timed out waiting for Touch ID or password verification; run `locket unlock` from a desktop terminal or unlock in Locket Desktop",
        );
    }
    if matches!(
        method,
        locket_agent::AgentMethod::RequestGrant
            | locket_agent::AgentMethod::RequestGrantBatch
            | locket_agent::AgentMethod::CreateJoinInvite
            | locket_agent::AgentMethod::ApproveJoin
    ) && matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)
    {
        return user_verification_failed_error(
            "approval timed out waiting for Touch ID or password verification; nothing was changed",
        );
    }
    agent_unavailable(operation, error)
}

#[cfg(not(any(unix, windows)))]
fn agent_invoke_value(
    _context: &RuntimeContext,
    _method: locket_agent::AgentMethod,
    _payload: serde_json::Value,
    operation: &'static str,
) -> Result<serde_json::Value, CliError> {
    Err(typed_cli_error(
        LocketError::AgentUnavailable,
        format!("AgentUnavailable: {operation} requires the local agent"),
    ))
}

fn agent_unavailable(operation: &'static str, error: &io::Error) -> CliError {
    typed_cli_error(
        LocketError::AgentUnavailable,
        format!("AgentUnavailable: could not {operation}: {error}"),
    )
}

#[cfg(all(test, unix))]
mod framing_tests {
    #![allow(clippy::panic, clippy::unwrap_used)]

    use crate::commands::agent::framing_tests::{
        CANARY, fragmented_success, invalid_frame, with_open_peer,
    };
    use serde_json::json;

    fn rejects_frame(kind: &str) {
        let result = with_open_peer(vec![invalid_frame(kind)], |context| {
            super::agent_invoke_value(context, locket_agent::AgentMethod::Status, json!({}), "test")
        });
        let Err(error) = result else {
            panic!("permanent frame error expected");
        };
        assert!(matches!(
            error,
            crate::CliError::Typed { kind: locket_core::LocketError::AgentUnavailable, .. }
        ));
        assert!(!error.to_string().contains(CANARY));
    }

    #[test]
    fn exec_reader_rejects_oversized_frame_while_peer_stays_open() {
        rejects_frame("oversized");
    }

    #[test]
    fn exec_reader_rejects_malformed_frame_while_peer_stays_open() {
        rejects_frame("malformed");
    }

    #[test]
    fn exec_reader_rejects_version_frame_while_peer_stays_open() {
        rejects_frame("version");
    }

    #[test]
    fn exec_reader_accepts_fragmented_frame_while_peer_stays_open() {
        let result = with_open_peer(fragmented_success(), |context| {
            super::agent_invoke_value(context, locket_agent::AgentMethod::Status, json!({}), "test")
        });
        assert_eq!(result.unwrap(), json!({"ok": true}));
    }

    #[test]
    fn a_write_the_agent_refuses_as_another_version_gets_the_restart_hint() {
        use locket_agent::{
            AGENT_VERSION_MISMATCH, DEFAULT_MAX_MESSAGE_SIZE, ErrorEnvelope, encode_frame,
        };

        let refusal = ErrorEnvelope::new("test", AGENT_VERSION_MISMATCH, "restart", false);
        let frame = encode_frame(&refusal, DEFAULT_MAX_MESSAGE_SIZE).unwrap();
        let result = with_open_peer(vec![frame], |context| {
            super::agent_invoke_value(
                context,
                locket_agent::AgentMethod::ImportDotenv,
                json!({}),
                "import dotenv through unlocked agent",
            )
        });
        let Err(error) = result else { panic!("version refusal expected") };
        assert_eq!(error.locket_kind(), Some(locket_core::LocketError::AgentUnavailable));
        assert!(error.to_string().contains("locket agent restart"), "{error}");
    }

    #[test]
    fn unlock_transport_timeouts_are_typed_separately_from_other_agent_errors() {
        use std::io::{Error, ErrorKind};

        use locket_agent::AgentMethod;
        use locket_core::LocketError;

        for kind in [ErrorKind::TimedOut, ErrorKind::WouldBlock] {
            let error = Error::from(kind);
            let unlock = super::agent_exchange_error(AgentMethod::Unlock, "unlock vault", &error);
            assert!(matches!(
                unlock,
                crate::CliError::Typed { kind: LocketError::UnlockRequired, message }
                if message.contains("timed out waiting for Touch ID or password verification")
                    && message.contains("`locket unlock`")
            ));
            let status = super::agent_exchange_error(AgentMethod::Status, "read status", &error);
            assert_eq!(status.exit_code(), LocketError::AgentUnavailable.exit_code());
        }
        let refused = super::agent_exchange_error(
            AgentMethod::Unlock,
            "unlock vault",
            &Error::from(ErrorKind::ConnectionRefused),
        );
        assert_eq!(refused.exit_code(), LocketError::AgentUnavailable.exit_code());
    }
}

#[cfg(all(test, windows))]
mod windows_agent_tests {
    use std::io;
    use std::path::PathBuf;
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use locket_agent::{
        AgentMethod, AgentPipeConfig, DEFAULT_MAX_MESSAGE_SIZE, ErrorEnvelope, ResponseEnvelope,
        SuccessEnvelope, bind_named_pipe_listener, encode_frame,
    };
    use serde_json::json;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn invoke_with_response(
        response: &ResponseEnvelope,
    ) -> Result<Result<serde_json::Value, crate::CliError>, Box<dyn std::error::Error>> {
        let endpoint = PathBuf::from(format!(
            r"\\.\pipe\locket-cli-run-test-{}-{}",
            std::process::id(),
            SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos(),
        ));
        let config = AgentPipeConfig::current_user(endpoint.clone())?;
        let frame = encode_frame(response, DEFAULT_MAX_MESSAGE_SIZE)?;
        let (ready_tx, ready_rx) = std::sync::mpsc::channel();
        let server = std::thread::spawn(move || -> io::Result<()> {
            let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
            runtime.block_on(async move {
                let mut stream = bind_named_pipe_listener(&config)?;
                ready_tx.send(()).map_err(io::Error::other)?;
                tokio::time::timeout(Duration::from_secs(5), async move {
                    stream.connect().await?;
                    let size = stream.read_u32_le().await?;
                    let mut request = vec![0; usize::try_from(size).map_err(io::Error::other)?];
                    stream.read_exact(&mut request).await?;
                    let request: locket_agent::RequestEnvelope =
                        serde_json::from_slice(&request).map_err(io::Error::other)?;
                    assert_eq!(request.kind, AgentMethod::Status.as_str());
                    stream.write_all(&frame).await?;
                    stream.flush().await?;
                    // Keep the server alive until the client consumed its reply.
                    let _closed = stream.read(&mut [0; 1]).await;
                    Ok::<_, io::Error>(())
                })
                .await
                .map_err(io::Error::other)?
            })
        });
        ready_rx.recv_timeout(Duration::from_secs(5))?;
        let result = super::agent_invoke_endpoint_value(
            &endpoint,
            AgentMethod::Status,
            json!({}),
            "windows test",
        );
        server.join().map_err(|_| io::Error::other("named-pipe fixture panicked"))??;
        Ok(result)
    }

    #[test]
    fn windows_agent_rpc_preserves_success_and_typed_denial()
    -> Result<(), Box<dyn std::error::Error>> {
        let success = ResponseEnvelope::Success(SuccessEnvelope::new(
            "run-windows test",
            json!({"lock_state": "locked"}),
        ));
        assert_eq!(invoke_with_response(&success)??, json!({"lock_state": "locked"}));
        let denied = ResponseEnvelope::Error(ErrorEnvelope::new(
            "run-windows test",
            "UserVerificationFailed",
            "verification required",
            false,
        ));
        assert!(matches!(
            invoke_with_response(&denied)?,
            Err(crate::CliError::Typed {
                kind: locket_core::LocketError::UserVerificationFailed,
                ..
            })
        ));
        Ok(())
    }
}

fn policy_argv(policy: &CommandPolicy) -> Vec<String> {
    match &policy.command {
        CommandSpec::Argv(arguments) => arguments.clone(),
        CommandSpec::Shell(script) => shell_argv(script),
    }
}

#[cfg(unix)]
fn shell_argv(script: &str) -> Vec<String> {
    vec!["/bin/sh".to_owned(), "-c".to_owned(), script.to_owned()]
}

#[cfg(windows)]
fn shell_argv(script: &str) -> Vec<String> {
    vec!["cmd.exe".to_owned(), "/C".to_owned(), script.to_owned()]
}

pub(super) fn execute_exec_child(
    context: &RuntimeContext,
    request: &RuntimeExecutionRequest<'_>,
    redactor: Option<StreamingRedactorConfig>,
) -> Result<ExitStatus, CliError> {
    if !request.secret_names.is_empty() {
        let protection = redactor.map(|redactor| RunProtection { redactor, broker: None });
        return execute_runtime_child(
            context,
            request,
            None,
            protection,
            (io::stdout(), io::stderr()),
            ChildSupervision::default(),
        )?
        .into_status();
    }
    let mut command = request.prepared.command();
    if let Some(current_dir) = request.current_dir {
        command.current_dir(current_dir);
    }
    let Some(redactor) = redactor else { return Ok(command.status()?) };
    let mut child = command.stdout(Stdio::piped()).stderr(Stdio::piped()).spawn()?;
    let redaction = redact_child_output(&mut child, io::stdout(), io::stderr(), redactor);
    if redaction.is_err() {
        let _ignored = child.kill();
    }
    let status = child.wait();
    redaction?;
    Ok(status?)
}

#[allow(clippy::too_many_lines)]
fn execute_runtime_child(
    context: &RuntimeContext,
    request: &RuntimeExecutionRequest<'_>,
    run_policy_grant: Option<RunPolicyGrant>,
    protection: Option<RunProtection>,
    child_output: (impl Write + Send, impl Write + Send),
    supervision: ChildSupervision<'_>,
) -> Result<RuntimeExecutionOutcome, CliError> {
    let started_at = now_unix_nanos()?;
    let session_id = SessionId::generate()
        .map_err(|_| corrupt_db_error("runtime session id generation failed"))?
        .into_string();
    let secret_names =
        runtime_session_retention(context)?.secret_names_for_storage(request.secret_names);
    let mut command = request.prepared.command();
    if let Some(current_dir) = request.current_dir {
        command.current_dir(current_dir);
    }
    if protection.is_some() {
        command.stdout(Stdio::piped()).stderr(Stdio::piped());
    }
    if let Some(file) = supervision.stdout_file {
        match file.try_clone() {
            Ok(file) => {
                command.stdout(Stdio::from(file)).stderr(Stdio::null()).stdin(Stdio::null());
            }
            Err(error) => {
                revoke_run_policy_grant(context, run_policy_grant.as_ref());
                return Err(error.into());
            }
        }
    }
    let own_group = supervision.own_process_group();
    #[cfg(unix)]
    if own_group {
        use std::os::unix::process::CommandExt as _;
        command.process_group(0);
        // A background process group that reads the terminal would stop on
        // SIGTTIN and look alive until the deadline.
        if io::stdin().is_terminal() {
            command.stdin(Stdio::null());
        }
    }
    if let Err(error) = recheck_execution_vaults(context, request) {
        revoke_run_policy_grant(context, run_policy_grant.as_ref());
        return Err(error);
    }
    // Ctrl-C before the child exists cancels the run instead of being swallowed.
    // The check reads the handler-time flag, so it sees a signal the listener
    // has not dispatched yet. One that lands after this check and before the
    // spawn is delivered to the child by `attach`.
    if supervision.signals.is_some_and(ChildSignalWatch::interrupted) {
        revoke_run_policy_grant(context, run_policy_grant.as_ref());
        return Err(CliError::ChildExit(130));
    }
    #[cfg(test)]
    super::child_signals::test_seams::pause_before_spawn();
    let mut child = match spawn_runtime_child(&mut command, request) {
        Ok(child) => child,
        Err(error) => {
            revoke_run_policy_grant(context, run_policy_grant.as_ref());
            return Err(error);
        }
    };
    let spawned_at = Instant::now();
    let target = SignalTarget { pid: child.id(), group: cfg!(unix) && own_group };
    if let Some(signals) = supervision.signals {
        signals.attach(target);
    }
    if let Some(on_spawn) = supervision.on_spawn {
        on_spawn(child.id());
    }
    let limit = supervision.limit.map(|limit| (limit, spawned_at + limit.duration()));
    drop(command);
    let process_id = child.id();
    let session = RuntimeSessionRecord {
        id: session_id,
        project_id: request.profile.project_id.clone(),
        profile_id: request.profile.id.clone(),
        policy_name: request.policy_name.map(ToOwned::to_owned),
        process_id,
        process_start_time: started_at,
        started_at,
        ended_at: None,
        exit_status: None,
        secret_names,
        spawn_audit_sequence: None,
        completion_audit_sequence: None,
    };

    // The child exists, so its run must still leave a RUN_POLICY row: stop
    // and reap it, then report the failure through the outcome.
    if let Err(error) = request.store.insert_runtime_session(&session) {
        revoke_run_policy_grant(context, run_policy_grant.as_ref());
        kill_runtime_child(&mut child, target);
        let status = child.wait();
        // Scored like any reaped child: an early Ctrl-C still reads as an
        // interrupt, even though Locket's SIGKILL ended the child.
        let (ended_by, ended_at) =
            classify_reaped_child(supervision, limit, false, &status, (spawned_at, Instant::now()));
        if let Some(signals) = supervision.signals {
            signals.finish();
        }
        return Ok(RuntimeExecutionOutcome {
            status,
            deferred_error: Some(error.into()),
            failure_reason: Some("runtime_session_insert_failed"),
            run_policy_grant: run_policy_grant.map(|grant| grant.metadata),
            ended_by,
            uptime: ended_at.saturating_duration_since(spawned_at),
        });
    }

    let (redactor, broker) = protection
        .map_or((None, None), |protection| (Some(protection.redactor), protection.broker));
    let waited = wait_for_runtime_child(&mut child, child_output, redactor, limit, target);
    let (ended_by, ended_at) = classify_reaped_child(
        supervision,
        limit,
        waited.limit_reached,
        &waited.status,
        (spawned_at, waited.exited_at),
    );
    if let Some(signals) = supervision.signals {
        signals.finish();
    }
    let blocked = broker.map_or(0, |broker| {
        broker
            .shutdown()
            .into_iter()
            .filter(|event| matches!(event, EgressEvent::Blocked { .. }))
            .count()
    });
    revoke_run_policy_grant(context, run_policy_grant.as_ref());
    let exit_code = waited.status.as_ref().ok().and_then(ExitStatus::code);
    let completion = now_unix_nanos().and_then(|ended_at| {
        Ok(request.store.mark_runtime_session_completed(&session.id, ended_at, exit_code, None)?)
    });
    // A child stopped at a deadline can leave a reader with a broken pipe.
    let redaction = if matches!(ended_by, EndedBy::Timeout | EndedBy::Deadline) {
        Ok(())
    } else {
        waited.redaction
    };
    if blocked > 0 {
        let _ignored =
            writeln!(io::stderr(), "warning: Locket blocked {blocked} egress request(s)");
    }
    let (deferred_error, failure_reason) = match (completion, redaction) {
        (Err(error), _) => (Some(error), Some("runtime_session_completion_failed")),
        (Ok(_), Err(error)) => (Some(error.into()), Some("output_redaction_failed")),
        (Ok(_), Ok(())) => (None, None),
    };
    Ok(RuntimeExecutionOutcome {
        status: waited.status,
        deferred_error,
        failure_reason,
        run_policy_grant: run_policy_grant.map(|grant| grant.metadata),
        ended_by,
        uptime: ended_at.saturating_duration_since(spawned_at),
    })
}

/// Classifies how a reaped child ended and the instant its uptime stops.
/// Call it before [`ChildSignalWatch::finish`].
///
/// Only an interrupt that arrived before the child was reaped, and before any
/// deadline fired, decides the outcome. Shutdown time after Ctrl-C does not
/// count toward the uptime rule.
///
/// The handler-time flag covers an interrupt the listener has not dispatched
/// yet. The listener times each signal as it wakes, but until it dispatches
/// the interrupt that time is not available here, so the interrupt could
/// have arrived at any point of the run: it is timed at the child's exit, but never later
/// than just under the uptime threshold (and so before any `--verify-for`
/// deadline). Such a run is never verified by its uptime, so a slow shutdown
/// after an early Ctrl-C cannot pass.
fn classify_reaped_child(
    supervision: ChildSupervision<'_>,
    limit: Option<(ChildLimit, Instant)>,
    limit_reached: bool,
    status: &io::Result<ExitStatus>,
    (spawned_at, exited_at): (Instant, Instant),
) -> (EndedBy, Instant) {
    let interrupt_posted = supervision.signals.is_some_and(ChildSignalWatch::interrupted);
    let unrecorded_at = ChildLimit::ready_after(supervision.limit).map_or(exited_at, |ready| {
        exited_at.min(spawned_at + ready.saturating_sub(UNRECORDED_INTERRUPT_MARGIN))
    });
    let interrupted_at = supervision
        .signals
        .and_then(ChildSignalWatch::interrupted_at)
        .filter(|at| *at <= exited_at)
        .or_else(|| interrupt_posted.then_some(unrecorded_at))
        .filter(|at| limit.is_none_or(|(_, deadline)| *at < deadline));
    let interrupt_exit = status.as_ref().is_ok_and(|status| is_interrupt_exit(*status));
    let ended_by = classify_child_end(
        supervision.limit,
        limit_reached,
        interrupted_at.is_some(),
        interrupt_exit,
    );
    let ended_at = match ended_by {
        EndedBy::Interrupt => interrupted_at.unwrap_or(exited_at),
        _ => exited_at,
    };
    (ended_by, ended_at)
}

struct ChildWait {
    status: io::Result<ExitStatus>,
    redaction: io::Result<()>,
    /// Locket's deadline fired while the child was still running.
    limit_reached: bool,
    /// When the child was first seen to have exited.
    exited_at: Instant,
}

fn wait_for_runtime_child(
    child: &mut Child,
    (child_stdout, child_stderr): (impl Write + Send, impl Write + Send),
    redactor: Option<StreamingRedactorConfig>,
    limit: Option<(ChildLimit, Instant)>,
    target: SignalTarget,
) -> ChildWait {
    if let Some(limit) = limit {
        return if let Some(redactor) = redactor {
            wait_with_timed_redaction(child, (child_stdout, child_stderr), redactor, limit, target)
        } else {
            let (status, limit_reached, exited_at) =
                wait_for_timed_child(child, limit, target, || true);
            ChildWait { status, redaction: Ok(()), limit_reached, exited_at }
        };
    }
    let redaction = redactor.map_or(Ok(()), |redactor| {
        redact_child_output(child, child_stdout, child_stderr, redactor).map(|_| ())
    });
    if redaction.is_err() {
        let _ignored = child.kill();
    }
    let status = child.wait();
    ChildWait { status, redaction, limit_reached: false, exited_at: Instant::now() }
}

fn wait_with_timed_redaction(
    child: &mut Child,
    (child_stdout, child_stderr): (impl Write + Send, impl Write + Send),
    redactor: StreamingRedactorConfig,
    limit: (ChildLimit, Instant),
    target: SignalTarget,
) -> ChildWait {
    thread::scope(|scope| {
        let mut stdout_worker = None;
        let mut stderr_worker = None;
        let start_readers = (|| {
            let stdout =
                child.stdout.take().ok_or_else(|| io::Error::other("missing stdout pipe"))?;
            let stderr =
                child.stderr.take().ok_or_else(|| io::Error::other("missing stderr pipe"))?;
            let stdout_config = redactor.clone();
            stdout_worker = Some(thread::Builder::new().spawn_scoped(scope, move || {
                redact_verification_stream(stdout, child_stdout, stdout_config)
            })?);
            stderr_worker = Some(thread::Builder::new().spawn_scoped(scope, move || {
                redact_verification_stream(stderr, child_stderr, redactor)
            })?);
            Ok(())
        })();
        let (status, limit_reached, exited_at) = if start_readers.is_ok() {
            wait_for_timed_child(child, limit, target, || {
                stdout_worker.as_ref().is_some_and(thread::ScopedJoinHandle::is_finished)
                    && stderr_worker.as_ref().is_some_and(thread::ScopedJoinHandle::is_finished)
            })
        } else {
            kill_runtime_child(child, target);
            (child.wait(), false, Instant::now())
        };
        let mut redaction = start_readers;
        for worker in [stdout_worker, stderr_worker].into_iter().flatten() {
            let result = worker.join().map_err(|_| io::Error::other("redaction worker failed"));
            redaction = redaction.and_then(|()| result.flatten());
        }
        ChildWait { status, redaction, limit_reached, exited_at }
    })
}

fn redact_verification_stream(
    mut pipe: impl Read,
    output: impl Write,
    config: StreamingRedactorConfig,
) -> io::Result<()> {
    let mut redactor = StreamingRedactor::new(output, config);
    let mut buffer = Zeroizing::new([0; 8192]);
    loop {
        match pipe.read(&mut *buffer) {
            Ok(0) => return redactor.flush_final(),
            Ok(count) => redactor.write_all(&buffer[..count])?,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
}

/// Waits for a bounded child. Returns its status, whether the deadline fired
/// while it was still running, and when it was first seen to have exited.
///
/// For [`ChildLimit::Timeout`] the deadline counts whenever output is still
/// open, as before. For [`ChildLimit::VerifyFor`] a child that exited before
/// the deadline is scored by its own exit even when a descendant still holds
/// an output pipe.
fn wait_for_timed_child(
    child: &mut Child,
    (limit, deadline): (ChildLimit, Instant),
    target: SignalTarget,
    output_finished: impl Fn() -> bool,
) -> (io::Result<ExitStatus>, bool, Instant) {
    let mut exited_at = None;
    let mut kill_at = None;
    loop {
        if exited_at.is_none() && child_has_exited(child) {
            exited_at = Some(Instant::now());
        }
        let limit_reached = |now: Instant| match limit {
            ChildLimit::Timeout(_) => now >= deadline,
            ChildLimit::VerifyFor(_) => exited_at.is_none_or(|exited| exited >= deadline),
        };
        // Keep the process group ID reserved while descendants can hold either pipe open.
        if output_finished() {
            match child.try_wait() {
                Ok(Some(status)) => {
                    let now = Instant::now();
                    let reached = kill_at.is_some() && limit_reached(now);
                    return (Ok(status), reached, exited_at.unwrap_or(now));
                }
                Ok(None) => {}
                Err(error) => {
                    kill_runtime_child(child, target);
                    let _ignored = child.wait();
                    return (Err(error), false, Instant::now());
                }
            }
        }
        let now = Instant::now();
        match (limit, kill_at) {
            (ChildLimit::Timeout(_), _) if now >= deadline => {
                kill_runtime_child(child, target);
                let status = child.wait();
                let now = Instant::now();
                return (status, true, exited_at.unwrap_or(now));
            }
            (ChildLimit::VerifyFor(_), None) if now >= deadline => {
                if !interrupt_runtime_child(target) {
                    kill_runtime_child(child, target);
                }
                kill_at = Some(now + VERIFY_FOR_KILL_GRACE);
            }
            (ChildLimit::VerifyFor(_), Some(kill_at)) if now >= kill_at => {
                kill_runtime_child(child, target);
                let status = child.wait();
                let now = Instant::now();
                return (status, limit_reached(now), exited_at.unwrap_or(now));
            }
            _ => {}
        }
        let next = kill_at.unwrap_or(deadline);
        thread::sleep(next.saturating_duration_since(now).min(Duration::from_millis(10)));
    }
}

/// Reports whether the child has exited without reaping it, so its process
/// group ID stays reserved.
#[cfg_attr(not(unix), allow(clippy::missing_const_for_fn))]
fn child_has_exited(child: &Child) -> bool {
    #[cfg(unix)]
    {
        use rustix::process::{Pid, WaitId, WaitIdOptions, waitid};
        matches!(
            waitid(
                WaitId::Pid(Pid::from_child(child)),
                WaitIdOptions::EXITED | WaitIdOptions::NOHANG | WaitIdOptions::NOWAIT,
            ),
            Ok(Some(_))
        )
    }
    #[cfg(not(unix))]
    {
        let _ = child;
        false
    }
}

/// Sends the `--verify-for` interrupt. Returns false where there is no
/// interrupt to send (Windows), and the caller terminates the child instead.
fn interrupt_runtime_child(target: SignalTarget) -> bool {
    cfg!(unix) && send_signal(target, ChildSignal::Interrupt)
}

fn kill_runtime_child(child: &mut Child, target: SignalTarget) {
    if target.group && send_signal(target, ChildSignal::Kill) {
        return;
    }
    let _ignored = child.kill();
}

fn recheck_execution_vaults(
    context: &RuntimeContext,
    request: &RuntimeExecutionRequest<'_>,
) -> Result<(), CliError> {
    for project in &request.shared_projects {
        require_shared_vault_unlocked(context, project)?;
    }
    if request.shared_projects.iter().any(|project| *project != request.profile.project_id) {
        require_vault_unlocked(
            context,
            &request.profile.project_id,
            "the consuming project vault",
            "executing with shared secrets",
        )?;
    }
    Ok(())
}

fn spawn_runtime_child(
    command: &mut ProcessCommand,
    request: &RuntimeExecutionRequest<'_>,
) -> Result<std::process::Child, CliError> {
    if let (Some(grant), Some(name)) = (request.run_policy_grant, request.policy_name) {
        grant.source.require_current(request.store, grant.resolved, name)?;
    }
    Ok(command.spawn()?)
}

#[derive(serde::Deserialize)]
struct RunPolicyGrantResponse {
    grant_id: String,
    project_id: String,
    profile_id: String,
    action: locket_agent::GrantAction,
    expires_at_unix_nanos: String,
    ttl_seconds: u64,
    binding: locket_agent::GrantBinding,
}

fn request_run_policy_grant(
    context: &RuntimeContext,
    store: &Store,
    profile: &ProfileRecord,
    policy_name: &str,
    grant: RunPolicyGrantRequest<'_>,
) -> Result<RunPolicyGrant, CliError> {
    let ttl_seconds = grant.ttl_seconds;
    grant.source.require_current(store, grant.resolved, policy_name)?;
    let cwd = context.cwd.canonicalize()?;
    let binding = agent_grant_binding()?.with_execution(policy_name, cwd);
    // Unit fixtures without an agent exercise local child behavior. Fixtures
    // with an explicit endpoint use the same grant exchange as production.
    #[cfg(test)]
    if context.agent_data_dir.is_none() {
        return Ok(RunPolicyGrant {
            grant_id: "lk_grant_test".to_owned(),
            metadata: RunPolicyGrantMetadata { ttl_seconds, binding },
        });
    }
    let payload = locket_agent::RequestGrantPayload {
        project_id: grant.resolved.config.project_id.to_string(),
        profile_id: profile.id.clone(),
        policy_name: Some(policy_name.to_owned()),
        action: locket_agent::GrantAction::RunPolicy,
        confirm_dangerous: profile.dangerous,
        ttl_seconds,
        binding: binding.clone(),
    };
    let response: RunPolicyGrantResponse = agent_invoke(
        context,
        locket_agent::AgentMethod::RequestGrant,
        &payload,
        "authorize policy launch",
    )?;
    let now = now_unix_nanos()?;
    if response.binding != binding
        || response.project_id != payload.project_id
        || response.profile_id != payload.profile_id
        || response.action != payload.action
        || locket_core::id::GrantId::new(&response.grant_id).is_err()
        || !response.expires_at_unix_nanos.parse::<i64>().is_ok_and(|expiry| expiry > now)
        || !(1..=3600).contains(&response.ttl_seconds)
    {
        revoke_agent_grant(context, &response.grant_id);
        return Err(typed_cli_error(
            LocketError::GrantRequired,
            "agent returned an invalid policy grant",
        ));
    }
    Ok(RunPolicyGrant {
        grant_id: response.grant_id,
        metadata: RunPolicyGrantMetadata {
            ttl_seconds: response.ttl_seconds,
            binding: response.binding,
        },
    })
}

fn revoke_run_policy_grant(context: &RuntimeContext, grant: Option<&RunPolicyGrant>) {
    if let Some(grant) = grant {
        revoke_agent_grant(context, &grant.grant_id);
    }
}

/// Revokes an agent grant by id, best effort.
pub(in crate::commands) fn revoke_agent_grant(context: &RuntimeContext, grant_id: &str) {
    #[cfg(test)]
    if context.agent_data_dir.is_none() {
        return;
    }
    let _ignored: Result<serde_json::Value, _> = agent_invoke(
        context,
        locket_agent::AgentMethod::RevokeGrant,
        &serde_json::json!({"grant_id": grant_id}),
        "revoke agent grant",
    );
}

fn runtime_session_retention(
    context: &RuntimeContext,
) -> Result<RuntimeSessionSecretNameRetention, CliError> {
    let config = read_user_config(context)?;
    let Some(value) = config_get_value(&config, "runtime.session_secret_name_retention") else {
        return Ok(RuntimeSessionSecretNameRetention::default());
    };
    let Some(value) = value.as_str() else {
        return Err(metadata_invalid_error(
            "runtime.session_secret_name_retention must be a duration or off",
        ));
    };
    RuntimeSessionSecretNameRetention::from_str(value).map_err(|_| {
        metadata_invalid_error("runtime.session_secret_name_retention must be a duration or off")
    })
}

pub fn unique_secret_names<'a>(names: impl Iterator<Item = &'a str>) -> Vec<String> {
    names.map(ToOwned::to_owned).collect::<BTreeSet<_>>().into_iter().collect()
}

/// Loads the named command policy or, on failure, writes a metadata-only
/// DENIED `RUN_POLICY` audit row before propagating the typed error. Audit
/// bookkeeping never masks the original error.
fn load_command_policy_or_audit_denial(
    context: &RuntimeContext,
    store: &mut Store,
    resolved: &ResolvedProject,
    policy_name: &str,
) -> Result<ApprovedRunPolicy, CliError> {
    load_command_policy_with_extra_args_or_audit_denial(context, store, resolved, policy_name, &[])
}

fn load_command_policy_with_extra_args_or_audit_denial(
    context: &RuntimeContext,
    store: &mut Store,
    resolved: &ResolvedProject,
    policy_name: &str,
    extra_args: &[String],
) -> Result<ApprovedRunPolicy, CliError> {
    let load = || {
        let source = require_approved_policy_source(store, resolved, policy_name)?;
        let effective = effective_command_policy_with_extra_args(
            &source.document,
            resolved,
            policy_name,
            extra_args,
            &context.cwd,
        )?;
        Ok(ApprovedRunPolicy { source, effective })
    };
    match load() {
        Ok(policy) => Ok(policy),
        Err(error) => {
            let reason = match error {
                CliError::Typed { kind: LocketError::PolicyNotFound, .. } => "policy_not_found",
                CliError::Typed { kind: LocketError::AccessDenied, .. } => "policy_unapproved",
                _ => "policy_rejected",
            };
            // The refusal is metadata-only: record it only when the audit
            // key loads without a dialog (a cached key, or the wrapped entry
            // under a silently readable root), never from a legacy item or
            // the passphrase. A loaded key is cached for the writer below.
            if matches!(
                crate::runtime::key_access::load_master_key_without_dialog(
                    context,
                    resolved.config.project_id.as_str()
                ),
                crate::runtime::key_access::DialogFreeKey::Key(_)
            ) {
                let profile = default_profile(store, &resolved.config).ok();
                let _ignored = write_runtime_policy_denial_audit_if_available(
                    context,
                    store,
                    resolved,
                    profile.as_ref(),
                    None,
                    policy_name,
                    reason,
                );
            }
            Err(error)
        }
    }
}

/// Maps a `prepare_policy_execution` failure to the metadata-only
/// `failure_reason` recorded in the DENIED `RUN_POLICY` audit row. Names are
/// stable identifiers and never include human-readable messages or values.
fn denial_failure_reason(error: &CliError) -> &'static str {
    match error {
        CliError::Typed { kind, message } => match kind {
            LocketError::InvalidPolicy => {
                // External env file path validation also raises InvalidPolicy
                // per runtime.md:117. Disambiguate via the canonical message
                // prefix used by `resolve_external_env_file` so the audit
                // failure_reason stays distinct from generic missing-secret
                // denials.
                if message.starts_with("external env file ")
                    || message.starts_with("could not canonicalize project root ")
                {
                    "external_source_metadata_invalid"
                } else {
                    "missing_required_secret"
                }
            }
            LocketError::ExternalSourceUnavailable => "external_source_unavailable",
            LocketError::MetadataInvalid
                if message == crate::commands::secrets::expiry::SECRET_EXPIRED_MESSAGE =>
            {
                "secret_expired"
            }
            LocketError::MetadataInvalid => "external_source_metadata_invalid",
            LocketError::InvalidReference => "invalid_lk_reference",
            LocketError::AgentUnavailable => "agent_unavailable",
            LocketError::GrantRequired => "grant_required",
            LocketError::AccessDenied => "access_denied",
            _ => "policy_rejected",
        },
        _ => "policy_rejected",
    }
}

/// Applies authorized public fallbacks, then checks only the final selected values.
pub fn finalize_configuration_environment(
    document: &PolicyDocument,
    policy: &CommandPolicy,
    env: &mut locket_exec::EnvMap,
) -> Result<(), CliError> {
    document.apply_variable_defaults(policy, env);
    locket_exec::restrict_child_search_path(env);
    let missing = policy
        .required_secrets
        .iter()
        .filter(|name| !env.contains_key(name.as_str()))
        .map(|name| {
            let guidance = document.variables.get(name.as_str());
            let mut item = format!("{name}; run `locket set {name}`");
            if let Some(description) = guidance.and_then(|contract| contract.description.as_deref())
            {
                item.push_str("; ");
                item.push_str(description);
            }
            if let Some(hint) = guidance.and_then(|contract| contract.setup_hint.as_deref()) {
                item.push_str("; ");
                item.push_str(hint);
            }
            item
        })
        .collect::<Vec<_>>();
    if !missing.is_empty() {
        return Err(invalid_policy_error(format!(
            "required secret(s) missing: {}",
            missing.join(", ")
        )));
    }
    document
        .validate_variable_values(policy, env)
        .map_err(|error| invalid_policy_error(error.to_string()))
}

const MAX_BROWSER_EXPOSURE_NAMES: usize = 8;

pub(super) fn write_browser_exposure_warnings(
    names: &[String],
    output: &mut impl Write,
) -> Result<(), CliError> {
    match names {
        [] => Ok(()),
        [single] => {
            if let Some(warning) = locket_core::variable_exposure_warning(
                single,
                locket_core::VariableClassification::Secret,
            ) {
                writeln!(output, "warning: {warning}")?;
            }
            Ok(())
        }
        many => {
            let mut sorted: Vec<&str> = many.iter().map(String::as_str).collect();
            sorted.sort_unstable();
            sorted.dedup();
            let shown = if sorted.len() > MAX_BROWSER_EXPOSURE_NAMES {
                format!(
                    "{} (+{} more)",
                    sorted[..MAX_BROWSER_EXPOSURE_NAMES].join(", "),
                    sorted.len() - MAX_BROWSER_EXPOSURE_NAMES,
                )
            } else {
                sorted.join(", ")
            };
            writeln!(
                output,
                "warning: {} secret-classified browser-prefix variables ({shown}): these prefixes may expose values in browser bundles; mark genuinely public keys with classification = \"public\" under [variables.<NAME>] in locket.toml or rename secrets",
                sorted.len()
            )?;
            Ok(())
        }
    }
}

pub fn write_configuration_warnings(
    document: &PolicyDocument,
    policy: &CommandPolicy,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let mut browser_names = Vec::new();
    for row in document.variable_readiness(policy, &std::collections::BTreeMap::new(), false) {
        if row.warning.is_some() {
            browser_names.push(row.name);
        }
    }
    write_browser_exposure_warnings(&browser_names, output)
}

#[cfg(test)]
#[path = "run_formal_tests.rs"]
mod formal_tests;

#[cfg(test)]
mod approval_tests {
    use clap::Parser;
    use std::collections::VecDeque;
    use std::sync::{Arc, Mutex};

    #[test]
    fn reference_opt_in_applies_to_arguments_only() -> Result<(), crate::CliError> {
        use locket_core::CommandSpec;

        let program = CommandSpec::Argv(vec!["lk://dev/TOOL".into(), "argument".into()]);
        assert!(super::argv_reference_access(&program, true).is_err());
        let argument = CommandSpec::Argv(vec!["tool".into(), "lk://dev/TOKEN".into()]);
        assert!(super::argv_reference_access(&argument, true)?);
        Ok(())
    }

    struct Confirmations(Mutex<VecDeque<String>>);
    impl crate::ConfirmationReader for Confirmations {
        fn read_confirmation(&self, _prompt: &str) -> Result<String, crate::CliError> {
            self.0
                .lock()
                .map_err(|_| crate::confirmation_failed_error("fixture lock"))?
                .pop_front()
                .ok_or_else(|| crate::confirmation_failed_error("unexpected prompt"))
        }
    }

    #[test]
    fn compose_config_only_imports_allowed_scalar_or_assignment_values()
    -> Result<(), Box<dyn std::error::Error>> {
        let doc = locket_core::PolicyDocument::from_toml_str(
            "schema_version=1\n[commands.dev]\nargv=[\"true\"]\noptional_secrets=[\"PORT\",\"DEBUG\",\"ABSENT\",\"HOST\"]",
        )?;
        let policy = &doc.commands["dev"];
        let environment = super::resolve_external_env_compose_json(
            policy,
            br#"{
                "environment": {"PORT": 3000, "DEBUG": true, "ABSENT": {"ignored": true}, "PRIVATE": "excluded"},
                "services": {
                    "app": {"environment": ["HOST=local=fixture", "ABSENT", 5, "PRIVATE=excluded"]},
                    "worker": {"environment": null}
                }
            }"#,
        )?;
        assert_eq!(environment.get("PORT").map(|value| value.as_str()), Some("3000"));
        assert_eq!(environment.get("DEBUG").map(|value| value.as_str()), Some("true"));
        assert_eq!(environment.get("HOST").map(|value| value.as_str()), Some("local=fixture"));
        assert_eq!(environment.len(), 3);
        let Err(error) = super::resolve_external_env_compose_json(policy, b"{") else {
            return Err("malformed Compose output was accepted".into());
        };
        assert!(error.to_string().contains("docker compose config returned invalid JSON"));
        Ok(())
    }

    #[test]
    fn external_file_preserves_literal_data_and_ignores_unrelated_invalid_names()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        std::fs::write(
            directory.path().join("local.env"),
            "OTHER=pa$$\nlower=x\nAPI_KEY=token$literal\n",
        )?;
        let doc = locket_core::PolicyDocument::from_toml_str(
            "schema_version=1\n[commands.dev]\nargv=[\"true\"]\nrequired_secrets=[\"API_KEY\"]",
        )?;
        let env = super::resolve_external_env_file(
            std::path::Path::new("local.env"),
            directory.path(),
            &doc.commands["dev"],
        )?;
        assert_eq!(env.len(), 1);
        assert!(env.contains_key("API_KEY"));
        Ok(())
    }

    #[test]
    fn approval_does_not_move_subtree_variables_into_global_command()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let mut context = crate::tests::test_context(&directory);
        crate::run_with_context(
            crate::Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
            &context,
            &mut Vec::new(),
        )?;
        let path = directory.path().join("locket.toml");
        let text = std::fs::read_to_string(&path)?;
        std::fs::write(
            &path,
            format!("{text}\n[paths.\"packages/api\"]\nrequired_secrets=[\"PACKAGE_ONLY\"]\n"),
        )?;
        std::fs::create_dir_all(directory.path().join("packages/api"))?;
        // Keep the caller's spelling noncanonical. Windows also adds a verbatim
        // prefix when resolving the project root, so raw path comparisons must
        // not accidentally widen this subtree-only authorization.
        context.cwd = directory.path().join("packages/../packages/api");
        context.confirmation_reader =
            Arc::new(Confirmations(Mutex::new(VecDeque::from(["approve dev".into()]))));
        let resolved = crate::require_project(&context)?;
        let (approved, _) = super::resolve_run_policy(
            &context,
            &mut Vec::new(),
            &mut crate::open_store(&context)?,
            &resolved,
            &crate::RunArgs {
                policy: None,
                runner_args: Vec::new(),
                argv: vec!["true".into()],
                ..crate::RunArgs::default()
            },
        )?;
        let effective = approved.effective;
        assert!(
            effective.policy.required_secrets.iter().any(|name| name.as_str() == "PACKAGE_ONLY")
        );
        let saved = crate::read_policy_document(&path)?;
        assert_eq!(saved.commands["dev"].required_secrets, [] as [locket_core::SecretName; 0]);
        Ok(())
    }

    #[test]
    fn secret_acl_rejects_working_directory_outside_project()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let outside = tempfile::tempdir()?;
        let document = locket_core::PolicyDocument::from_toml_str(
            "schema_version=1\n[commands.dev]\nargv=['true']\nrequired_secrets=['ROOT_ONLY']\n\
             [secrets.ROOT_ONLY]\nallow_paths=['.']\n",
        )?;
        let error = crate::enforce_secret_access_policies(
            &document,
            &document.commands["dev"],
            directory.path(),
            outside.path(),
        )
        .err()
        .ok_or("outside-project paths must not inherit root authorization")?;
        assert!(error.to_string().contains("outside project root"));
        Ok(())
    }

    #[test]
    fn previously_safe_command_requires_confirmation_after_environment_becomes_dangerous()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let mut context = crate::tests::test_context(&directory);
        crate::run_with_context(
            crate::Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
            &context,
            &mut Vec::new(),
        )?;
        crate::run_with_context(
            crate::Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "/usr/bin/true"])?,
            &context,
            &mut Vec::new(),
        )?;
        let resolved = crate::require_project(&context)?;
        crate::open_store(&context)?.connection().execute(
            "UPDATE profiles SET dangerous=1 WHERE project_id=?1",
            [resolved.config.project_id.as_str()],
        )?;
        context.confirmation_reader =
            Arc::new(Confirmations(Mutex::new(VecDeque::from(["wrong".into()]))));
        let result = super::run_command(
            &context,
            &mut Vec::new(),
            &crate::RunArgs { policy: Some("dev".into()), ..crate::RunArgs::default() },
        );
        assert!(matches!(result,Err(error) if error.exit_code()==68));
        Ok(())
    }

    #[test]
    fn approved_dangerous_command_retains_confirmation_on_later_runs()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let mut context = crate::tests::test_context(&directory);
        crate::run_with_context(
            crate::Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
            &context,
            &mut Vec::new(),
        )?;
        let resolved = crate::require_project(&context)?;
        let store = crate::open_store(&context)?;
        store.connection().execute(
            "UPDATE profiles SET dangerous=1 WHERE project_id=?1",
            [resolved.config.project_id.as_str()],
        )?;
        context.confirmation_reader = Arc::new(Confirmations(Mutex::new(VecDeque::from([
            "approve dev".to_owned(),
            "dev".to_owned(),
        ]))));
        let (approved, _) = super::resolve_run_policy(
            &context,
            &mut Vec::new(),
            &mut crate::open_store(&context)?,
            &resolved,
            &crate::RunArgs {
                policy: None,
                runner_args: Vec::new(),
                argv: vec!["/usr/bin/true".to_owned()],
                ..crate::RunArgs::default()
            },
        )?;
        let effective = approved.effective;
        assert!(effective.policy.confirm);
        Ok(())
    }
    #[test]
    fn runner_reuses_saved_dev_authorization_and_security_gates()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let context = crate::tests::test_context(&directory);
        crate::run_with_context(
            crate::Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
            &context,
            &mut Vec::new(),
        )?;
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"scripts":{"dev":"touch must-not-run"}}"#,
        )?;
        let path = directory.path().join("locket.toml");
        let mut text = std::fs::read_to_string(&path)?;
        text.push_str("\n[commands.dev]\nargv=[\"npm\",\"run\",\"dev\"]\nrequired_secrets=[\"API_KEY\"]\nconfirm=true\nrequire_user_verification=true\nenv_mode=\"strict\"\n");
        std::fs::write(path, text)?;
        crate::tests::approve_test_policy(&context, "dev")?;
        let resolved = crate::require_project(&context)?;
        let (approved, freshly_created) = super::resolve_run_policy(
            &context,
            &mut Vec::new(),
            &mut crate::open_store(&context)?,
            &resolved,
            &crate::RunArgs {
                policy: Some("npm".to_owned()),
                runner_args: vec!["dev".to_owned()],
                argv: Vec::new(),
                ..crate::RunArgs::default()
            },
        )?;
        assert!(!freshly_created);
        let effective = approved.effective;
        assert_eq!(effective.policy.name, "dev");
        assert!(effective.policy.confirm);
        assert!(effective.policy.require_user_verification);
        assert_eq!(effective.policy.required_secrets[0].as_str(), "API_KEY");
        assert_eq!(effective.policy.env_mode, locket_core::EnvMode::Strict);
        assert!(!directory.path().join("must-not-run").exists());
        Ok(())
    }
}

#[cfg(test)]
mod configuration_runtime_tests {
    use super::*;
    use clap::Parser;

    #[test]
    fn configuration_contract_runtime_defaults_are_fallbacks_and_names_only()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let context = crate::tests::test_context(&directory);
        crate::run_with_context(
            crate::Cli::try_parse_from([
                "locket",
                "init",
                "--name",
                "fixture",
                "--profile",
                "dev",
            ])?,
            &context,
            &mut Vec::new(),
        )?;
        let path = context.cwd.join("locket.toml");
        let mut text = fs::read_to_string(&path)?;
        text.push_str(
            r"
[commands.check]
argv=['echo']
required_secrets=['PORT','API_URL']
optional_secrets=['NEXT_PUBLIC_TOKEN']
external_env_sources=[{file='.fixture-env'}]
[variables.PORT]
classification='public'
type='integer'
default='3001'
[variables.API_URL]
classification='public'
type='url'
default='http://localhost:3001/default-canary'
[variables.UNAUTHORIZED]
classification='public'
default='must-not-inject'
",
        );
        fs::write(&path, text)?;
        fs::write(
            context.cwd.join(".fixture-env"),
            "API_URL=http://localhost:4000/external-canary\n",
        )?;
        let resolved = require_project(&context)?;
        crate::tests::approve_test_policy(&context, "check")?;
        let mut store = open_store(&context)?;
        let policy = load_command_policy_or_audit_denial(&context, &mut store, &resolved, "check")?;
        let profile = default_profile(&store, &resolved.config)?;
        let mut output = Vec::new();
        let prepared = prepare_policy_execution(
            &context,
            &mut output,
            &store,
            &resolved,
            &profile,
            &policy,
            PrepareOptions::default(),
            None,
        )?;
        assert_eq!(prepared.prepared.env.get("PORT").map(|value| value.as_str()), Some("3001"));
        assert_eq!(
            prepared.prepared.env.get("API_URL").map(|value| value.as_str()),
            Some("http://localhost:4000/external-canary")
        );
        assert!(!prepared.prepared.env.contains_key("UNAUTHORIZED"));
        // Execute only this synthetic assertion helper, never the fixture's app command.
        #[cfg(unix)]
        {
            let mut command = std::process::Command::new("/bin/sh");
            command.arg("-c").arg("test \"$PORT\" = 3001 && test \"$API_URL\" = http://localhost:4000/external-canary && test -z \"$UNAUTHORIZED\"").env_clear();
            for (name, value) in &prepared.prepared.env {
                command.env(name, value.as_str());
            }
            assert!(command.status()?.success());
        }

        let text = String::from_utf8(output)?;
        assert!(text.contains("browser bundles"));
        assert!(!text.contains("external-canary"));
        Ok(())
    }

    #[test]
    fn configuration_contract_final_values_validate_after_source_precedence()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let context = crate::tests::test_context(&directory);
        crate::run_with_context(
            crate::Cli::try_parse_from([
                "locket",
                "init",
                "--name",
                "fixture",
                "--profile",
                "dev",
            ])?,
            &context,
            &mut Vec::new(),
        )?;
        crate::set_secret_value(
            &context,
            &crate::tests::test_secret_write_args("PORT"),
            "secret-canary-invalid-integer",
            "manual",
            1_000,
        )?;
        let path = context.cwd.join("locket.toml");
        let mut text = fs::read_to_string(&path)?;
        text.push_str("\n[commands.keep_external]\nargv=['not-a-real-project-command']\nrequired_secrets=['PORT']\nexternal_env_sources=[{file='.synthetic-env'}]\noverride='preserve'\n[commands.use_vault]\nargv=['not-a-real-project-command']\nrequired_secrets=['PORT']\nexternal_env_sources=[{file='.synthetic-env'}]\noverride='locket'\n[variables.PORT]\ntype='integer'\n");
        fs::write(path, text)?;
        fs::write(context.cwd.join(".synthetic-env"), "PORT=4000\n")?;
        let resolved = require_project(&context)?;
        crate::tests::approve_test_policy(&context, "keep_external")?;
        crate::tests::approve_test_policy(&context, "use_vault")?;
        let mut store = open_store(&context)?;
        let profile = default_profile(&store, &resolved.config)?;
        let keep =
            load_command_policy_or_audit_denial(&context, &mut store, &resolved, "keep_external")?;
        let prepared = prepare_policy_execution(
            &context,
            &mut Vec::new(),
            &store,
            &resolved,
            &profile,
            &keep,
            PrepareOptions::default(),
            None,
        )?;
        assert_eq!(prepared.prepared.env["PORT"].as_str(), "4000");
        let policy =
            load_command_policy_or_audit_denial(&context, &mut store, &resolved, "use_vault")?;
        let result = prepare_policy_execution(
            &context,
            &mut Vec::new(),
            &store,
            &resolved,
            &profile,
            &policy,
            PrepareOptions::default(),
            None,
        );
        let Err(error) = result else {
            return Err("invalid selected value must fail before spawn".into());
        };
        assert!(error.to_string().contains("PORT"));
        assert!(error.to_string().contains("integer"));
        assert!(!error.to_string().contains("secret-canary"));
        Ok(())
    }
}

#[cfg(test)]
mod run_scoring_tests {
    use super::{ChildLimit, DEFAULT_READY_AFTER, EndedBy, classify_child_end, run_verified};
    use std::time::Duration;

    const VERIFY_FOR: Duration = Duration::from_secs(20);
    const ONE_MS: Duration = Duration::from_millis(1);
    const ENDINGS: [EndedBy; 4] =
        [EndedBy::Exit, EndedBy::Interrupt, EndedBy::Deadline, EndedBy::Timeout];
    /// `--verify-for` absent, `--verify-for 20s`, and import's `--verify-timeout`.
    const LIMITS: [Option<ChildLimit>; 3] =
        [None, Some(ChildLimit::VerifyFor(VERIFY_FOR)), Some(ChildLimit::Timeout(VERIFY_FOR))];

    /// Uptimes around the threshold, labelled with whether they reach it.
    fn uptimes(threshold: Duration) -> [(Duration, bool); 5] {
        [
            (Duration::ZERO, false),
            (threshold.saturating_sub(ONE_MS), false),
            (threshold, true),
            (threshold + ONE_MS, true),
            (threshold * 4, true),
        ]
    }

    #[test]
    fn ready_after_is_the_default_threshold_or_the_verify_for_duration() {
        assert_eq!(ChildLimit::ready_after(None), Some(DEFAULT_READY_AFTER));
        assert_eq!(DEFAULT_READY_AFTER, Duration::from_secs(15));
        assert_eq!(
            ChildLimit::ready_after(Some(ChildLimit::VerifyFor(VERIFY_FOR))),
            Some(VERIFY_FOR)
        );
        assert_eq!(
            ChildLimit::ready_after(Some(ChildLimit::VerifyFor(Duration::from_secs(1)))),
            Some(Duration::from_secs(1))
        );
        assert_eq!(ChildLimit::ready_after(Some(ChildLimit::Timeout(VERIFY_FOR))), None);
    }

    #[test]
    fn run_verified_table_is_exhaustive_around_the_uptime_threshold() {
        for limit in LIMITS {
            let ready_after = ChildLimit::ready_after(limit);
            let threshold = ready_after.unwrap_or(DEFAULT_READY_AFTER);
            for ended_by in ENDINGS {
                for exit_success in [true, false] {
                    for (uptime, reached) in uptimes(threshold) {
                        let expected = match ended_by {
                            // Scored by exit status alone, at any uptime.
                            EndedBy::Exit => exit_success,
                            // Scored by uptime alone, whatever the exit status;
                            // finite verification has no uptime threshold.
                            EndedBy::Interrupt | EndedBy::Deadline => {
                                ready_after.is_some() && reached
                            }
                            EndedBy::Timeout => false,
                        };
                        assert_eq!(
                            run_verified(ended_by, exit_success, uptime, ready_after),
                            expected,
                            "{limit:?} {ended_by:?} success={exit_success} uptime={uptime:?}"
                        );
                    }
                }
            }
        }
    }

    #[test]
    fn classify_child_end_table_is_exhaustive() {
        for limit in LIMITS {
            for limit_reached in [false, true] {
                for interrupted in [false, true] {
                    for interrupt_exit in [false, true] {
                        // Locket's own interrupt wins; a fired deadline wins
                        // over an interrupt-looking child status.
                        let deadline_fired = limit_reached && limit.is_some();
                        let expected = if interrupted || (interrupt_exit && !deadline_fired) {
                            EndedBy::Interrupt
                        } else if deadline_fired && matches!(limit, Some(ChildLimit::Timeout(_))) {
                            EndedBy::Timeout
                        } else if deadline_fired {
                            EndedBy::Deadline
                        } else {
                            EndedBy::Exit
                        };
                        assert_eq!(
                            classify_child_end(limit, limit_reached, interrupted, interrupt_exit),
                            expected,
                            "{limit:?} reached={limit_reached} interrupted={interrupted} \
                             interrupt_exit={interrupt_exit}"
                        );
                    }
                }
            }
        }
    }

    #[cfg(unix)]
    #[test]
    fn interrupt_exits_are_130_143_sigint_and_sigterm_only() {
        use super::is_interrupt_exit;
        use std::os::unix::process::ExitStatusExt as _;
        use std::process::ExitStatus;

        for code in [0, 1, 2, 3, 15, 126, 127, 128, 129, 131, 137, 142, 144, 255] {
            assert!(!is_interrupt_exit(ExitStatus::from_raw(code << 8)), "exit {code}");
        }
        for code in [130, 143] {
            assert!(is_interrupt_exit(ExitStatus::from_raw(code << 8)), "exit {code}");
        }
        for signal in [1, 3, 6, 9, 13, 14] {
            assert!(!is_interrupt_exit(ExitStatus::from_raw(signal)), "signal {signal}");
        }
        for signal in [2, 15] {
            assert!(is_interrupt_exit(ExitStatus::from_raw(signal)), "signal {signal}");
        }
    }

    /// Scores a whole run the way `execute_runtime_child` and
    /// `run_policy_status` do: child status, Locket's own interrupt, and
    /// deadline, through `classify_child_end` and `run_verified`.
    #[cfg(unix)]
    #[test]
    fn whole_run_score_matches_the_uptime_rule_for_every_child_status() {
        use super::is_interrupt_exit;
        use std::os::unix::process::ExitStatusExt as _;
        use std::process::ExitStatus;

        // (label, raw wait status, exited 0, looks like an interrupt)
        let statuses = [
            ("exit 0", 0, true, false),
            ("exit 1", 1 << 8, false, false),
            ("exit 130", 130 << 8, false, true),
            ("exit 143", 143 << 8, false, true),
            ("exit 137", 137 << 8, false, false),
            ("SIGINT", 2, false, true),
            ("SIGTERM", 15, false, true),
            ("SIGKILL", 9, false, false),
        ];
        for limit in LIMITS {
            let ready_after = ChildLimit::ready_after(limit);
            let threshold = ready_after.unwrap_or(DEFAULT_READY_AFTER);
            // Without a limit the deadline can never fire.
            let reached_values: &[bool] = if limit.is_some() { &[false, true] } else { &[false] };
            for &(label, raw, exited_zero, interrupt_like) in &statuses {
                let status = ExitStatus::from_raw(raw);
                assert_eq!(status.success(), exited_zero, "{label}");
                assert_eq!(is_interrupt_exit(status), interrupt_like, "{label}");
                for &limit_reached in reached_values {
                    for interrupted in [false, true] {
                        let ended_by = classify_child_end(
                            limit,
                            limit_reached,
                            interrupted,
                            is_interrupt_exit(status),
                        );
                        for (uptime, reached) in uptimes(threshold) {
                            let verified =
                                run_verified(ended_by, status.success(), uptime, ready_after);
                            let context = format!(
                                "{limit:?} {label} reached={limit_reached} \
                                 interrupted={interrupted} uptime={uptime:?} -> {ended_by:?}"
                            );
                            match ended_by {
                                EndedBy::Exit => {
                                    assert!(!interrupted && !interrupt_like, "{context}");
                                    assert_eq!(verified, exited_zero, "{context}");
                                }
                                EndedBy::Interrupt | EndedBy::Deadline => {
                                    assert_eq!(
                                        verified,
                                        ready_after.is_some() && reached,
                                        "{context}"
                                    );
                                }
                                EndedBy::Timeout => {
                                    assert!(limit_reached && !interrupted, "{context}");
                                    assert!(!verified, "{context}");
                                }
                            }
                            // An early interrupt never verifies, even after a clean exit.
                            if ended_by == EndedBy::Interrupt && !reached {
                                assert!(!verified, "{context}");
                            }
                            // A finite verification never passes on uptime.
                            if matches!(limit, Some(ChildLimit::Timeout(_)))
                                && ended_by != EndedBy::Exit
                            {
                                assert!(!verified, "{context}");
                            }
                            // SIGKILL and exit 137 are never read as interrupts.
                            if !interrupt_like && !interrupted && !limit_reached {
                                assert_eq!(ended_by, EndedBy::Exit, "{context}");
                            }
                        }
                    }
                }
            }
        }
    }
}
