//! `locket fleet verify`: run one verification policy per staged, locally
//! runnable profile so its env files become ready to archive.
//!
//! Each run's redacted child output goes to its own log file (see
//! [`super::verify_output`]); the terminal shows one progress line per run
//! and the last lines of a failed run. `--show-output` streams the output as
//! well. Runs already verified for the current policy digest and profile are
//! skipped unless `--rerun` is given, so a batch stopped by Ctrl-C resumes.
//! `--env-only` runs Locket's own probe child instead of the repository's
//! command and checks that each policy delivers the files' values.

use std::collections::BTreeMap;
use std::io::Write;
use std::time::Duration;

use clap::Args;
use locket_core::{CommandSpec, PolicyDocument};
use serde::Serialize;

use super::verify_output::{VerifyLogSettings, VerifyLogs, VerifySink};
use super::{plural, project_context, resolve_row, row_root, select_rows};
use crate::commands::discovery::require_metadata_store;
use crate::commands::exec::env_probe::EnvProbeExpectation;
use crate::commands::exec::run::{
    ChildLimit, ChildStream, EndedBy, VerificationPolicyError, VerificationRun,
    run_env_probe_policy, run_verification_policy_tracked, verification_grant_request,
};
use crate::commands::grant_batch::{GrantBatch, batch_ttl_seconds, request_grant_batch};
use crate::commands::project::detect::{PolicyCommandTarget, resolve_underlying_command_line};
use crate::commands::project::status::{FleetEnvFile, FleetProjectRow, ReadyBy};
use crate::runtime::RuntimeContext;
use crate::runtime::error::CliError;
use crate::support::handoff::shell_quote;
use crate::{
    LOCKET_TOML, effective_command_policy, effective_policy_profile, read_policy_document,
};

/// Arguments for `locket fleet verify`.
#[derive(Debug, Args)]
#[allow(clippy::struct_excessive_bools)]
pub struct FleetVerifyArgs {
    /// How long a service policy (dev server) must stay up to pass (1s to 600s).
    #[arg(long, value_name = "DURATION", default_value = "20s", value_parser = crate::parse_verify_for)]
    pub verify_for: Duration,
    /// Seconds a finite check policy (test, build, typecheck) or env probe may run (1 to 600).
    #[arg(long, value_name = "SECONDS", default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=600))]
    pub verify_timeout: u64,
    /// Limit verification to these projects (name, id, or trusted root; repeatable).
    #[arg(long = "project", value_name = "PROJECT")]
    pub projects: Vec<String>,
    /// Print per-project and per-run results as JSON.
    #[arg(long)]
    pub json: bool,
    /// Check only that each policy delivers the env files' values, with
    /// Locket's own probe instead of the project's command. Files become
    /// ready by env probe; the app's start is not verified.
    #[arg(long)]
    pub env_only: bool,
    /// Run again even when a run is already verified for the current policy
    /// digest and profile.
    #[arg(long)]
    pub rerun: bool,
    /// Stream redacted child output to the terminal as well as the run's log.
    #[arg(long)]
    pub show_output: bool,
}

impl FleetVerifyArgs {
    const fn plan_options(&self) -> VerifyPlanOptions {
        VerifyPlanOptions { env_only: self.env_only, rerun: self.rerun }
    }
}

/// What `fleet verify` plans to run.
#[derive(Clone, Copy, Debug, Default)]
pub struct VerifyPlanOptions {
    /// Plan env probes instead of real runs.
    pub env_only: bool,
    /// Plan runs already verified for the current digest as well.
    pub rerun: bool,
}

/// One planned verification run.
#[derive(Clone, Debug, Serialize)]
pub struct VerifyRunPlan {
    pub project: String,
    pub project_id: String,
    pub root: String,
    pub profile: String,
    pub policy: String,
    /// `check` (finite, bounded by `--verify-timeout`), `service`
    /// (`--verify-for`), or `env_probe` (`--env-only`).
    pub kind: &'static str,
    pub files: Vec<String>,
    /// Whether the policy starts Docker Compose or containers.
    pub starts_containers: bool,
    /// The policy's `ready_when` probe, such as `tcp 3000`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub ready_when: Option<String>,
}

/// An env file `fleet verify` will not run anything for.
#[derive(Clone, Debug, Serialize)]
pub struct VerifySkip {
    pub project: String,
    pub file: String,
    pub profile: String,
    pub reason: String,
}

/// Metadata-only plan for `fleet verify`.
#[derive(Clone, Debug, Serialize)]
pub struct VerifyPlan {
    pub metadata_only: bool,
    pub runs: Vec<VerifyRunPlan>,
    pub skipped: Vec<VerifySkip>,
    /// Runs skipped because their profile is already verified (or, with
    /// `--env-only`, env probed) for the current policy digest.
    pub already_verified: Vec<VerifyRunPlan>,
    /// Selected projects by `status --fleet` state.
    pub states: BTreeMap<&'static str, usize>,
    /// Commands to run next, from the states.
    pub next: Vec<String>,
}

/// `status --fleet` states in the order `fleet verify` lists them, with
/// their text labels.
const STATE_LABELS: &[(&str, &str)] = &[
    ("pending_approval", "pending approval"),
    ("needs_policy", "need a policy"),
    ("broken_profiles", "with missing profiles"),
    ("ready_to_archive", "ready to archive"),
    ("archived", "archived"),
    ("missing_root", "missing their root"),
];

/// What to run when nothing can be verified, given the selected projects'
/// states. Archiving is suggested only when some project is or may become
/// ready.
fn next_commands(rows: &[FleetProjectRow], states: &BTreeMap<&'static str, usize>) -> Vec<String> {
    let count = |state: &str| states.get(state).copied().unwrap_or(0);
    let mut next = Vec::new();
    if count("staged") > 0 {
        next.push("locket status --fleet".to_owned());
        next.push("locket archive --fleet".to_owned());
        return next;
    }
    if let Some(refresh) = crate::commands::project::status::refresh_command(rows) {
        next.push(refresh);
    }
    if count("needs_policy") > 0 || count("pending_approval") > 0 {
        next.push("locket policy setup --fleet".to_owned());
    }
    if count("ready_to_archive") > 0 {
        next.push("locket archive --fleet".to_owned());
    }
    if next.is_empty() || count("broken_profiles") > 0 || count("missing_root") > 0 {
        next.push("locket status --fleet".to_owned());
    }
    next
}

/// Names-only result of an env probe run.
#[derive(Clone, Debug, Serialize)]
pub struct EnvProbeResult {
    pub checked: Vec<String>,
    pub missing: Vec<String>,
    pub mismatched: Vec<String>,
}

/// Result of one verification run.
#[derive(Clone, Debug, Serialize)]
pub struct VerifyRunResult {
    #[serde(flatten)]
    pub run: VerifyRunPlan,
    /// `passed`, `failed`, `timed_out`, `interrupted`, or `error`.
    pub status: &'static str,
    pub ended_by: Option<&'static str>,
    pub exit_code: Option<i32>,
    pub error: Option<String>,
    /// The run's audit row counts toward readiness. A `passed` uptime run the
    /// agent did not observe is recorded but not counted.
    pub counted: bool,
    /// `passed` or `failed` when the policy's `ready_when` probe was polled.
    pub ready_when: Option<&'static str>,
    /// The run's redacted output log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log: Option<String>,
    /// The last redacted output lines of a run that did not pass.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub tail: Vec<String>,
    /// Names-only result of an env probe.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_probe: Option<EnvProbeResult>,
    /// The policy's child process was started. A run that errored before the
    /// spawn (locked vault, missing project) started no containers.
    #[serde(skip)]
    pub spawned: bool,
}

impl VerifyRunResult {
    /// The summary's result label.
    fn label(&self) -> String {
        match self.status {
            "passed" if self.ended_by == Some("deadline") && self.ready_when.is_none() => {
                "passed (deadline, no readiness probe)".to_owned()
            }
            "failed" if self.ready_when == Some("failed") => {
                "failed (ready_when probe never succeeded)".to_owned()
            }
            status => status.to_owned(),
        }
    }
}

/// One row of the per-project summary.
#[derive(Clone, Debug, Serialize)]
pub struct VerifySummaryRow {
    pub project: String,
    pub profile: String,
    pub policy: String,
    pub kind: &'static str,
    pub result: String,
    pub ended_by: Option<&'static str>,
    pub counted: Option<bool>,
}

/// Outcome of a `fleet verify` batch.
#[derive(Clone, Debug, Serialize)]
pub struct VerifyOutcome {
    pub results: Vec<VerifyRunResult>,
    pub skipped: Vec<VerifySkip>,
    /// Runs skipped as already verified for the current policy digest.
    pub already_verified: Vec<VerifyRunPlan>,
    /// A Ctrl-C stopped the batch; the remaining runs did not start.
    pub aborted: bool,
    pub not_started: Vec<VerifyRunPlan>,
    /// Container stacks started by service runs, left running.
    pub docker_stacks: Vec<VerifyRunPlan>,
    /// Selected projects by `status --fleet` state before the runs.
    pub states: BTreeMap<&'static str, usize>,
    /// One row per run, skipped run, and run not started.
    pub summary: Vec<VerifySummaryRow>,
    /// This batch's log directory, when a run wrote output.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub log_dir: Option<String>,
    /// Commands to run next.
    pub next: Vec<String>,
}

impl VerifyOutcome {
    /// `0` when every run passed, `130` after a Ctrl-C, `1` otherwise.
    pub fn exit_code(&self) -> u8 {
        if self.aborted {
            130
        } else {
            u8::from(self.results.iter().any(|result| result.status != "passed"))
        }
    }
}

/// Builds the run list without running anything.
pub fn plan_fleet_verify(
    context: &RuntimeContext,
    selectors: &[String],
    options: VerifyPlanOptions,
) -> Result<VerifyPlan, CliError> {
    let rows = select_rows(context, selectors)?;
    let mut states = BTreeMap::new();
    for row in &rows {
        *states.entry(row.state).or_insert(0) += 1;
    }
    let next = next_commands(&rows, &states);
    let mut plan = VerifyPlan {
        metadata_only: true,
        runs: Vec::new(),
        skipped: Vec::new(),
        already_verified: Vec::new(),
        states,
        next,
    };
    for row in rows {
        // A project ready to archive may still hold files a real run would
        // upgrade from an env probe, or runs `--rerun` repeats.
        if !matches!(row.state, "staged" | "ready_to_archive") {
            continue;
        }
        let Some(root) = row_root(&row) else { continue };
        let mut candidates: BTreeMap<String, Vec<&FleetEnvFile>> = BTreeMap::new();
        let mut verified: BTreeMap<String, Vec<&FleetEnvFile>> = BTreeMap::new();
        for file in &row.env_files_on_disk {
            let already = match file.ready_by {
                // Deployed-environment files are never run.
                Some(ReadyBy::NamesMatch) => continue,
                Some(ReadyBy::VerifiedRun) => true,
                Some(ReadyBy::EnvProbe) => options.env_only,
                None => false,
            };
            if already && !options.rerun {
                verified.entry(file.target_profile.clone()).or_default().push(file);
                continue;
            }
            if let Some(reason) = skip_reason(file) {
                plan.skipped.push(VerifySkip {
                    project: row.name.clone(),
                    file: file.rel_path.clone(),
                    profile: file.target_profile.clone(),
                    reason,
                });
            } else {
                candidates.entry(file.target_profile.clone()).or_default().push(file);
            }
        }
        if candidates.is_empty() && verified.is_empty() {
            continue;
        }
        let resolved = resolve_row(context, &row)?;
        let document = read_policy_document(&resolved.root.join(LOCKET_TOML))?;
        let store = require_metadata_store(context)?;
        let choose = |profile: &str| {
            choose_policy(&document, |name| {
                effective_command_policy(&document, &resolved, name, &resolved.root)
                    .and_then(|effective| effective_policy_profile(&store, &resolved, &effective))
                    .is_ok_and(|selected| selected.name.eq_ignore_ascii_case(profile))
            })
        };
        let run_plan = |profile: String, policy: String, kind, files: Vec<&FleetEnvFile>| {
            let starts_containers =
                kind != "env_probe" && starts_containers(&document, &root, &policy);
            let ready_when = document
                .commands
                .get(&policy)
                .and_then(|command| command.ready_when.as_ref())
                .map(locket_core::ReadyWhen::describe);
            VerifyRunPlan {
                project: row.name.clone(),
                project_id: row.project_id.clone(),
                root: root.display().to_string(),
                profile,
                policy,
                kind,
                files: files.iter().map(|file| file.rel_path.clone()).collect(),
                starts_containers,
                ready_when,
            }
        };
        for (profile, files) in verified {
            let (policy, kind) = choose(&profile).unwrap_or_else(|| ("-".to_owned(), "check"));
            let kind = if options.env_only { "env_probe" } else { kind };
            plan.already_verified.push(run_plan(profile, policy, kind, files));
        }
        for (profile, files) in candidates {
            if let Some((policy, kind)) = choose(&profile) {
                let kind = if options.env_only { "env_probe" } else { kind };
                plan.runs.push(run_plan(profile, policy, kind, files));
            } else {
                for file in files {
                    plan.skipped.push(VerifySkip {
                        project: row.name.clone(),
                        file: file.rel_path.clone(),
                        profile: profile.clone(),
                        reason: format!(
                            "no approved policy runs under profile '{profile}' from the project root"
                        ),
                    });
                }
            }
        }
    }
    Ok(plan)
}

/// Why `fleet verify` runs nothing for a file it would otherwise verify.
fn skip_reason(file: &FleetEnvFile) -> Option<String> {
    if file.empty {
        Some("empty (0 keys): nothing to import".to_owned())
    } else if !file.conflict_keys.is_empty() {
        Some(format!(
            "conflicts with another '{}' file on {}",
            file.target_profile,
            file.conflict_keys.join(", ")
        ))
    } else if file.is_non_dotenv {
        Some("not a dotenv file".to_owned())
    } else if file.target_profile_missing {
        Some(format!("profile '{}' does not exist", file.target_profile))
    } else if let Some(missing) = file.missing_keys_in_profile.filter(|count| *count > 0) {
        Some(format!("{} not imported into the profile yet", plural(missing, "key", "keys")))
    } else if file.missing_keys_in_profile.is_none() {
        Some("could not read the file".to_owned())
    } else if !file.runnable_locally {
        Some(format!("profile '{}' is not run locally", file.target_profile))
    } else {
        None
    }
}

/// Prefers the best finite check, then a dev server, then any other policy,
/// among those `locket run` would run under the wanted profile.
fn choose_policy(
    document: &PolicyDocument,
    runs_under_profile: impl Fn(&str) -> bool,
) -> Option<(String, &'static str)> {
    let eligible: Vec<&String> =
        document.commands.keys().filter(|name| runs_under_profile(name)).collect();
    if let Some(check) = eligible
        .iter()
        .filter_map(|name| super::check_rank(name).map(|rank| (rank, *name)))
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, name)| name.clone())
    {
        return Some((check, "check"));
    }
    eligible
        .iter()
        .find(|name| super::is_service_name(name))
        .or_else(|| eligible.first())
        .map(|name| ((*name).clone(), "service"))
}

fn starts_containers(document: &PolicyDocument, root: &std::path::Path, policy: &str) -> bool {
    let Some(command) = document.commands.get(policy) else { return false };
    let (argv, shell) = match &command.command {
        CommandSpec::Argv(argv) => (argv.clone(), None),
        CommandSpec::Shell(shell) => (Vec::new(), Some(shell.clone())),
    };
    let direct = shell.clone().unwrap_or_else(|| argv.join(" "));
    let target = PolicyCommandTarget { name: policy.to_owned(), argv, shell };
    let underlying = resolve_underlying_command_line(root, &target).unwrap_or_default();
    [direct, underlying].iter().any(|line| {
        let line = line.to_ascii_lowercase();
        ((line.contains("docker compose") || line.contains("docker-compose"))
            && line.contains(" up"))
            || line.contains("docker run")
    })
}

/// Why a `passed` run does not count toward readiness.
const NOT_COUNTED: &str =
    "not counted: the agent did not observe the run; re-run with the vault unlocked in the agent";

/// `locket fleet verify`.
pub fn fleet_verify_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &FleetVerifyArgs,
) -> Result<u8, CliError> {
    let outcome = fleet_verify(context, output, args)?;
    if args.json {
        serde_json::to_writer_pretty(&mut *output, &outcome)?;
        writeln!(output)?;
    }
    Ok(outcome.exit_code())
}

/// Runs the plan sequentially, with each run's redacted child output in its
/// own log, one progress line per run, a summary table, and next steps. A
/// failed run does not stop the batch; a Ctrl-C before a run could pass
/// stops it after that run's audit row is written.
pub fn fleet_verify(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &FleetVerifyArgs,
) -> Result<VerifyOutcome, CliError> {
    let plan = plan_fleet_verify(context, &args.projects, args.plan_options())?;
    let text = !args.json;
    let nothing_staged = plan.states.get("staged").is_none_or(|staged| *staged == 0)
        && plan.runs.is_empty()
        && plan.already_verified.is_empty();
    if text {
        for skip in &plan.skipped {
            writeln!(
                output,
                "skipped: {}/{} [{}]: {}",
                skip.project, skip.file, skip.profile, skip.reason
            )?;
        }
        if nothing_staged {
            write_nothing_staged(output, &plan)?;
        } else if plan.already_verified.is_empty() {
            writeln!(output, "fleet_verify: {}", plural(plan.runs.len(), "run", "runs"))?;
        } else {
            writeln!(
                output,
                "fleet_verify: {}, {} already verified for the current policy (--rerun runs them again)",
                plural(plan.runs.len(), "run", "runs"),
                plan.already_verified.len()
            )?;
        }
    }
    let mut outcome = VerifyOutcome {
        results: Vec::new(),
        skipped: plan.skipped.clone(),
        already_verified: plan.already_verified.clone(),
        aborted: false,
        not_started: Vec::new(),
        docker_stacks: Vec::new(),
        states: plan.states.clone(),
        summary: Vec::new(),
        log_dir: None,
        next: plan.next.clone(),
    };
    if nothing_staged {
        return Ok(outcome);
    }
    if !plan.runs.is_empty() {
        // A bad `[verify] log_dir` fails before anything is approved or run.
        let logs = if plan.runs.iter().any(|run| run.kind != "env_probe") {
            let settings = VerifyLogSettings::load(context)?;
            Some(VerifyLogs::create(&settings, time::OffsetDateTime::now_utc())?)
        } else {
            None
        };
        // The agent observes every run, so it must hold each run's vault;
        // at a terminal this offers one batch unlock first.
        require_agent_vaults(context, output, &plan.runs, text)?;
        // One approval covers every run's agent grants.
        let grants = request_verify_grants(context, &plan.runs, args)?;
        if let Some(logs) = &logs {
            outcome.log_dir = Some(logs.dir.display().to_string());
            if text {
                writeln!(output, "logs: {}", logs.dir.display())?;
            }
        }
        let mut runs = plan.runs.into_iter();
        for run in runs.by_ref() {
            let result = run_and_report(context, output, args, &run, logs.as_ref())?;
            if let Some(grants) = &grants {
                grants.revoke_used();
            }
            let interrupted = result.status == "interrupted";
            if run.starts_containers && result.spawned {
                outcome.docker_stacks.push(run.clone());
            }
            outcome.results.push(result);
            if interrupted {
                outcome.aborted = true;
                break;
            }
        }
        outcome.not_started = runs.collect();
    }
    outcome.summary = summary_rows(&outcome);
    outcome.next = next_after(context, args, &outcome)?;
    if text {
        write_totals(output, &outcome)?;
        write_summary(output, &outcome.summary)?;
        for command in &outcome.next {
            writeln!(output, "next: {command}")?;
        }
        if outcome.next.iter().any(|command| command.contains("--without-verify")) {
            writeln!(
                output,
                "note: --without-verify archives files with no readiness evidence; each file's values must still match the vault"
            )?;
        }
    }
    Ok(outcome)
}

/// Every run takes its values from the agent so the agent observes it.
/// Checks, or at a terminal offers to unlock, the runs' vaults before any run
/// starts or grant is asked for.
fn require_agent_vaults(
    context: &RuntimeContext,
    output: &mut impl Write,
    runs: &[VerifyRunPlan],
    text: bool,
) -> Result<(), CliError> {
    let mut project_ids: Vec<String> = runs.iter().map(|run| run.project_id.clone()).collect();
    project_ids.sort();
    project_ids.dedup();
    crate::commands::vault::lock::ensure_verification_vaults_unlocked(
        context,
        output,
        &crate::commands::vault::lock::VerificationVaults {
            project_ids,
            action: "fleet verify",
            offer_name: "verify",
            unlock_command: "locket unlock --all".to_owned(),
            offer: text && super::interactive(context),
        },
    )
}

/// Runs one plan entry with its log and progress line.
fn run_and_report(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &FleetVerifyArgs,
    run: &VerifyRunPlan,
    logs: Option<&VerifyLogs>,
) -> Result<VerifyRunResult, CliError> {
    let text = !args.json;
    if text {
        write!(
            output,
            "verify: {} [{}] {} ({}) ...",
            run.project, run.profile, run.policy, run.kind
        )?;
        if args.show_output {
            writeln!(output)?;
        }
        output.flush()?;
    }
    let mut log_error = false;
    let (log_path, log_file) = match logs.filter(|_| run.kind != "env_probe") {
        Some(logs) => match logs.open_run(&run.project, &run.policy) {
            Ok((path, file)) => (Some(path), Some(file)),
            Err(error) => {
                log_error = true;
                if text {
                    writeln!(output)?;
                    writeln!(output, "  warning: could not create the run's log: {error}")?;
                }
                (None, None)
            }
        },
        None => (None, None),
    };
    let terminal: Option<Box<dyn Write + Send>> =
        args.show_output.then(|| Box::new(std::io::stderr()) as Box<dyn Write + Send>);
    let sink = VerifySink::new(log_file, terminal);
    let noted = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let mut result = verify_one(context, run, args, &sink, &ChildStream::Noted(noted.clone()));
    // A streamed run that stopped mid-line (a `\r` progress bar) ends its
    // line, so the result starts on a fresh one.
    sink.finish_line();
    result.log = log_path.map(|path| path.display().to_string());
    if result.status != "passed" && run.kind != "env_probe" {
        result.tail = sink.tail();
    }
    if text {
        // Locket's own messages during the run (a prompt, a warning) went to
        // stderr after the progress line, so the result starts a fresh line.
        let fresh_line =
            args.show_output || noted.load(std::sync::atomic::Ordering::SeqCst) || log_error;
        if fresh_line && !args.show_output {
            writeln!(output)?;
        }
        write_result_line(output, &result, (fresh_line, args.show_output), sink.log_failed())?;
    }
    Ok(result)
}

/// Finishes a run's progress line with its result. A run that did not pass
/// shows its last redacted lines (unless they were streamed) and its log.
fn write_result_line(
    output: &mut impl Write,
    result: &VerifyRunResult,
    (on_fresh_line, streamed): (bool, bool),
    log_failed: bool,
) -> Result<(), CliError> {
    let detail = result
        .error
        .clone()
        .or_else(|| result.ended_by.map(|ended_by| format!("ended_by={ended_by}")))
        .unwrap_or_default();
    let status = if result.status == "passed" && !result.counted {
        format!("passed ({NOT_COUNTED})")
    } else {
        result.label()
    };
    let prefix = if on_fresh_line { "  " } else { " " };
    writeln!(output, "{prefix}-> {status} {detail}")?;
    if !streamed && !result.tail.is_empty() {
        writeln!(output, "  last {} lines:", result.tail.len())?;
        for line in &result.tail {
            writeln!(output, "    | {line}")?;
        }
    }
    if result.status != "passed"
        && let Some(log) = &result.log
    {
        writeln!(output, "  log: {log}")?;
    }
    if log_failed {
        writeln!(output, "  warning: the run's log could not be written in full")?;
    }
    Ok(())
}

fn write_totals(output: &mut impl Write, outcome: &VerifyOutcome) -> Result<(), CliError> {
    let passed = outcome.results.iter().filter(|result| result.status == "passed").count();
    writeln!(output, "passed: {passed}/{}", outcome.results.len())?;
    let counted = outcome.results.iter().filter(|result| result.counted).count();
    if counted != passed {
        writeln!(output, "counted: {counted}/{} ({NOT_COUNTED})", outcome.results.len())?;
    }
    if outcome.aborted {
        writeln!(
            output,
            "aborted: interrupted; {} not started",
            plural(outcome.not_started.len(), "run", "runs")
        )?;
    }
    for stack in &outcome.docker_stacks {
        writeln!(
            output,
            "left running: {} policy {} starts containers; stop them with `docker compose down` in {}",
            stack.project, stack.policy, stack.root
        )?;
    }
    Ok(())
}

/// One row per run, then the runs skipped as already verified and the runs
/// a Ctrl-C kept from starting.
fn summary_rows(outcome: &VerifyOutcome) -> Vec<VerifySummaryRow> {
    let row = |run: &VerifyRunPlan, result: String, ended_by, counted| VerifySummaryRow {
        project: run.project.clone(),
        profile: run.profile.clone(),
        policy: run.policy.clone(),
        kind: run.kind,
        result,
        ended_by,
        counted,
    };
    let mut rows: Vec<VerifySummaryRow> = outcome
        .results
        .iter()
        .map(|result| row(&result.run, result.label(), result.ended_by, Some(result.counted)))
        .collect();
    rows.extend(
        outcome
            .already_verified
            .iter()
            .map(|run| row(run, "skipped (verified for current digest)".to_owned(), None, None)),
    );
    rows.extend(
        outcome.not_started.iter().map(|run| row(run, "not started".to_owned(), None, None)),
    );
    rows
}

/// Prints the summary as an aligned table.
fn write_summary(output: &mut impl Write, rows: &[VerifySummaryRow]) -> Result<(), CliError> {
    if rows.is_empty() {
        return Ok(());
    }
    let cells: Vec<[String; 6]> = rows
        .iter()
        .map(|row| {
            [
                row.project.clone(),
                row.profile.clone(),
                row.kind.to_owned(),
                row.result.clone(),
                row.ended_by.unwrap_or("-").to_owned(),
                row.counted.map_or("-", |counted| if counted { "yes" } else { "no" }).to_owned(),
            ]
        })
        .collect();
    let header = ["project", "profile", "kind", "result", "ended_by", "counted"].map(str::to_owned);
    let mut widths = header.clone().map(|cell| cell.chars().count());
    for row in &cells {
        for (width, cell) in widths.iter_mut().zip(row) {
            *width = (*width).max(cell.chars().count());
        }
    }
    writeln!(output, "summary:")?;
    for row in std::iter::once(&header).chain(&cells) {
        let line = row
            .iter()
            .zip(widths)
            .map(|(cell, width)| format!("{cell:<width$}"))
            .collect::<Vec<_>>()
            .join("  ");
        writeln!(output, "  {}", line.trim_end())?;
    }
    Ok(())
}

/// What to run after the batch: re-run or probe the projects that failed,
/// or archive them without verification, and archive the projects that are
/// now ready.
fn next_after(
    context: &RuntimeContext,
    args: &FleetVerifyArgs,
    outcome: &VerifyOutcome,
) -> Result<Vec<String>, CliError> {
    let rows = select_rows(context, &args.projects)?;
    let mut next = Vec::new();
    if outcome.aborted {
        let mut resume = String::from("locket fleet verify");
        if args.env_only {
            resume.push_str(" --env-only");
        }
        for project in &args.projects {
            resume.push_str(" --project ");
            resume.push_str(&shell_quote(project));
        }
        next.push(resume);
    }
    let failed: BTreeMap<&str, &VerifyRunResult> = outcome
        .results
        .iter()
        .filter(|result| result.status != "passed" && result.status != "interrupted")
        .map(|result| (result.run.project.as_str(), result))
        .collect();
    for (project, result) in &failed {
        let quoted = shell_quote(project);
        let env_only = if args.env_only { " --env-only" } else { "" };
        next.push(format!("locket fleet verify{env_only} --project {quoted}"));
        let probed = rows.iter().filter(|row| row.name == *project).any(|row| {
            row.env_files_on_disk.iter().any(|file| {
                file.target_profile.eq_ignore_ascii_case(&result.run.profile)
                    && file.ready_by == Some(ReadyBy::EnvProbe)
            })
        });
        if !args.env_only && !probed {
            next.push(format!("locket fleet verify --env-only --project {quoted}"));
        }
        next.push(format!("locket archive --fleet --without-verify {quoted}"));
    }
    let ready: Vec<&FleetProjectRow> =
        rows.iter().filter(|row| row.state == "ready_to_archive").collect();
    if !ready.is_empty() && ready.len() == rows.len() && failed.is_empty() {
        next.push("locket archive --fleet".to_owned());
    } else {
        for row in ready {
            next.push(format!("locket archive --fleet --project {}", shell_quote(&row.name)));
        }
    }
    if next.is_empty() {
        next.push("locket status --fleet".to_owned());
    }
    Ok(next)
}

/// Says why nothing can run, and what to run instead; never archiving alone.
fn write_nothing_staged(output: &mut impl Write, plan: &VerifyPlan) -> Result<(), CliError> {
    let others: Vec<String> = STATE_LABELS
        .iter()
        .filter_map(|(state, label)| plan.states.get(state).map(|count| format!("{count} {label}")))
        .collect();
    if others.is_empty() {
        writeln!(output, "fleet_verify: 0 staged: no registered projects")?;
    } else {
        writeln!(output, "fleet_verify: 0 staged: {}", others.join(", "))?;
    }
    for command in &plan.next {
        writeln!(output, "next: {command}")?;
    }
    Ok(())
}

/// Requests the reference grant of every run that will take values from the
/// agent, in one batch. A run whose grant cannot be planned requests its own.
fn request_verify_grants(
    context: &RuntimeContext,
    runs: &[VerifyRunPlan],
    args: &FleetVerifyArgs,
) -> Result<Option<GrantBatch>, CliError> {
    let requests = runs
        .iter()
        .filter_map(|run| {
            let row_context = project_context(context, std::path::Path::new(&run.root));
            let resolved = crate::require_project(&row_context).ok()?;
            verification_grant_request(&row_context, &resolved, &run.policy).ok().flatten()
        })
        .collect();
    let per_run = args.verify_timeout.max(args.verify_for.as_secs()).saturating_add(60);
    request_grant_batch(context, requests, batch_ttl_seconds(60, per_run, runs.len()))
}

/// The files' values for an env probe, read the way `import` reads them.
fn env_probe_expectation(run: &VerifyRunPlan) -> Result<EnvProbeExpectation, CliError> {
    let root = std::path::Path::new(&run.root);
    let files = run
        .files
        .iter()
        .map(|file| {
            crate::commands::secrets::import::read_env_file_values(&root.join(file))
                .map(|values| (file.clone(), values))
        })
        .collect::<Result<_, _>>()?;
    Ok(EnvProbeExpectation { files })
}

fn verify_one(
    context: &RuntimeContext,
    run: &VerifyRunPlan,
    args: &FleetVerifyArgs,
    sink: &VerifySink,
    notes: &ChildStream,
) -> VerifyRunResult {
    let spawned = std::cell::Cell::new(false);
    let mut result = VerifyRunResult {
        run: run.clone(),
        status: "error",
        ended_by: None,
        exit_code: None,
        error: None,
        counted: false,
        ready_when: None,
        log: None,
        tail: Vec::new(),
        env_probe: None,
        spawned: false,
    };
    let row_context = project_context(context, std::path::Path::new(&run.root));
    let verification = crate::require_project(&row_context).and_then(|resolved| {
        Ok(if run.kind == "env_probe" {
            let expectation = env_probe_expectation(run)?;
            run_env_probe_policy(
                &row_context,
                &resolved,
                &run.policy,
                Duration::from_secs(args.verify_timeout),
                &expectation,
                &spawned,
                notes,
            )
        } else {
            let limit = if run.kind == "check" {
                ChildLimit::Timeout(Duration::from_secs(args.verify_timeout))
            } else {
                ChildLimit::VerifyFor(args.verify_for)
            };
            let stream = ChildStream::Shared(sink.stream());
            run_verification_policy_tracked(
                &row_context,
                &resolved,
                &run.policy,
                limit,
                &spawned,
                (&stream, notes),
            )
        })
    });
    result.spawned = spawned.get();
    match verification {
        Err(error) => result.error = Some(error.to_string()),
        Ok(Ok(verification)) => record_verification(&mut result, &verification),
        Ok(Err(VerificationPolicyError::TimedOut(error))) => {
            result.status = "timed_out";
            result.ended_by = Some("timeout");
            result.error = Some(error.to_string());
        }
        Ok(Err(VerificationPolicyError::Interrupted(error))) => {
            result.status = "interrupted";
            result.ended_by = Some("interrupt");
            result.error = Some(error.to_string());
        }
        Ok(Err(VerificationPolicyError::Failed(error))) => {
            result.error = Some(error.to_string());
        }
    }
    result
}

fn record_verification(result: &mut VerifyRunResult, verification: &VerificationRun) {
    result.ended_by = Some(verification.ended_by.as_str());
    result.exit_code = verification.status.code();
    result.ready_when = verification.ready_when.map(|outcome| match outcome {
        locket_agent::RunReadyWhenOutcome::Passed => "passed",
        locket_agent::RunReadyWhenOutcome::Failed => "failed",
    });
    result.status = if verification.verified {
        result.counted = verification.counted;
        "passed"
    } else if verification.ended_by == EndedBy::Interrupt {
        "interrupted"
    } else {
        "failed"
    };
    if let Some(probe) = &verification.env_probe {
        if !verification.verified {
            result.error = Some(env_probe_failure(probe, &result.run));
        }
        result.env_probe = Some(EnvProbeResult {
            checked: probe.checked.clone(),
            missing: probe.missing.clone(),
            mismatched: probe.mismatched.clone(),
        });
    }
}

/// Names-only reason an env probe failed.
fn env_probe_failure(probe: &locket_agent::RunEnvProbeAudit, run: &VerifyRunPlan) -> String {
    if probe.checked.is_empty() {
        return format!(
            "policy '{}' delivers none of the names in {}; allow them with `locket policy allow {} NAME`",
            run.policy,
            run.files.join(", "),
            run.policy
        );
    }
    let mut parts = Vec::new();
    if !probe.mismatched.is_empty() {
        parts.push(format!("value differs from the file: {}", probe.mismatched.join(", ")));
    }
    if !probe.missing.is_empty() {
        parts.push(format!("did not arrive: {}", probe.missing.join(", ")));
    }
    if parts.is_empty() {
        parts.push("the probe did not report its environment".to_owned());
    }
    parts.join("; ")
}
