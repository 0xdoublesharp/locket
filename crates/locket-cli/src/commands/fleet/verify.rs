//! `locket fleet verify`: run one verification policy per staged, locally
//! runnable profile so its env files become ready to archive.

use std::collections::BTreeMap;
use std::io::Write;
use std::time::Duration;

use clap::Args;
use locket_core::{CommandSpec, PolicyDocument};
use serde::Serialize;

use super::{plural, project_context, resolve_row, row_root, select_rows};
use crate::commands::discovery::require_metadata_store;
use crate::commands::exec::run::{
    ChildLimit, EndedBy, VerificationPolicyError, run_verification_policy_tracked,
    verification_grant_request,
};
use crate::commands::grant_batch::{GrantBatch, batch_ttl_seconds, request_grant_batch};
use crate::commands::project::detect::{PolicyCommandTarget, resolve_underlying_command_line};
use crate::commands::project::status::{FleetEnvFile, FleetProjectRow};
use crate::runtime::RuntimeContext;
use crate::runtime::error::CliError;
use crate::{
    LOCKET_TOML, effective_command_policy, effective_policy_profile, read_policy_document,
};

/// Arguments for `locket fleet verify`.
#[derive(Debug, Args)]
pub struct FleetVerifyArgs {
    /// How long a service policy (dev server) must stay up to pass (1s to 600s).
    #[arg(long, value_name = "DURATION", default_value = "20s", value_parser = crate::parse_verify_for)]
    pub verify_for: Duration,
    /// Seconds a finite check policy (test, build, typecheck) may run (1 to 600).
    #[arg(long, value_name = "SECONDS", default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=600))]
    pub verify_timeout: u64,
    /// Limit verification to these projects (name, id, or trusted root; repeatable).
    #[arg(long = "project", value_name = "PROJECT")]
    pub projects: Vec<String>,
    /// Print per-project and per-run results as JSON.
    #[arg(long)]
    pub json: bool,
}

/// One planned verification run.
#[derive(Clone, Debug, Serialize)]
pub struct VerifyRunPlan {
    pub project: String,
    pub project_id: String,
    pub root: String,
    pub profile: String,
    pub policy: String,
    /// `check` (finite, bounded by `--verify-timeout`) or `service` (`--verify-for`).
    pub kind: &'static str,
    pub files: Vec<String>,
    /// Whether the policy starts Docker Compose or containers.
    pub starts_containers: bool,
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
    /// Selected projects by `status --fleet` state; only `staged` ones run.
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

/// What to run after `fleet verify`, given the selected projects' states.
/// Archiving is suggested only when some project is or may become ready.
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
    /// The policy's child process was started. A run that errored before the
    /// spawn (locked vault, missing project) started no containers.
    #[serde(skip)]
    pub spawned: bool,
}

/// Outcome of a `fleet verify` batch.
#[derive(Clone, Debug, Serialize)]
pub struct VerifyOutcome {
    pub results: Vec<VerifyRunResult>,
    pub skipped: Vec<VerifySkip>,
    /// A Ctrl-C stopped the batch; the remaining runs did not start.
    pub aborted: bool,
    pub not_started: Vec<VerifyRunPlan>,
    /// Container stacks started by service runs, left running.
    pub docker_stacks: Vec<VerifyRunPlan>,
    /// Selected projects by `status --fleet` state before the runs.
    pub states: BTreeMap<&'static str, usize>,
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
) -> Result<VerifyPlan, CliError> {
    let rows = select_rows(context, selectors)?;
    let mut states = BTreeMap::new();
    for row in &rows {
        *states.entry(row.state).or_insert(0) += 1;
    }
    let next = next_commands(&rows, &states);
    let mut plan =
        VerifyPlan { metadata_only: true, runs: Vec::new(), skipped: Vec::new(), states, next };
    for row in rows {
        if row.state != "staged" {
            continue;
        }
        let Some(root) = row_root(&row) else { continue };
        let mut candidates: BTreeMap<String, Vec<&FleetEnvFile>> = BTreeMap::new();
        for file in row.env_files_on_disk.iter().filter(|file| file.ready_by.is_none()) {
            let reason = if file.empty {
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
                Some(format!(
                    "{} not imported into the profile yet",
                    plural(missing, "key", "keys")
                ))
            } else if file.missing_keys_in_profile.is_none() {
                Some("could not read the file".to_owned())
            } else if !file.runnable_locally {
                Some(format!("profile '{}' is not run locally", file.target_profile))
            } else {
                None
            };
            if let Some(reason) = reason {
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
        if candidates.is_empty() {
            continue;
        }
        let resolved = resolve_row(context, &row)?;
        let document = read_policy_document(&resolved.root.join(LOCKET_TOML))?;
        let store = require_metadata_store(context)?;
        for (profile, files) in candidates {
            let chosen = choose_policy(&document, |name| {
                effective_command_policy(&document, &resolved, name, &resolved.root)
                    .and_then(|effective| effective_policy_profile(&store, &resolved, &effective))
                    .is_ok_and(|selected| selected.name.eq_ignore_ascii_case(&profile))
            });
            let files: Vec<String> = files.iter().map(|file| file.rel_path.clone()).collect();
            if let Some((policy, kind)) = chosen {
                let starts_containers = starts_containers(&document, &root, &policy);
                plan.runs.push(VerifyRunPlan {
                    project: row.name.clone(),
                    project_id: row.project_id.clone(),
                    root: root.display().to_string(),
                    profile,
                    policy,
                    kind,
                    files,
                    starts_containers,
                });
            } else {
                for file in files {
                    plan.skipped.push(VerifySkip {
                        project: row.name.clone(),
                        file,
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

/// Runs the plan sequentially with redacted child output (on stderr) and a
/// one-line result per run. A failed run does not stop the batch; a Ctrl-C
/// before a run could pass stops it after that run's audit row is written.
pub fn fleet_verify(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &FleetVerifyArgs,
) -> Result<VerifyOutcome, CliError> {
    let plan = plan_fleet_verify(context, &args.projects)?;
    let text = !args.json;
    if text {
        for skip in &plan.skipped {
            writeln!(
                output,
                "skipped: {}/{} [{}]: {}",
                skip.project, skip.file, skip.profile, skip.reason
            )?;
        }
        if plan.states.get("staged").is_none_or(|staged| *staged == 0) {
            write_nothing_staged(output, &plan)?;
        } else {
            writeln!(output, "fleet_verify: {}", plural(plan.runs.len(), "run", "runs"))?;
        }
    }
    let mut outcome = VerifyOutcome {
        results: Vec::new(),
        skipped: plan.skipped.clone(),
        aborted: false,
        not_started: Vec::new(),
        docker_stacks: Vec::new(),
        states: plan.states.clone(),
        next: plan.next.clone(),
    };
    if plan.states.get("staged").is_none_or(|staged| *staged == 0) {
        return Ok(outcome);
    }
    require_agent_vaults(context, output, &plan.runs, text)?;
    // One approval covers every run's agent grants.
    let grants = request_verify_grants(context, &plan.runs, args)?;
    let mut runs = plan.runs.into_iter();
    for run in runs.by_ref() {
        if text {
            writeln!(
                output,
                "verify: {} [{}] {} ({}) ...",
                run.project, run.profile, run.policy, run.kind
            )?;
            output.flush()?;
        }
        let result = verify_one(context, &run, args);
        if let Some(grants) = &grants {
            grants.revoke_used();
        }
        let interrupted = result.status == "interrupted";
        if text {
            let detail = result
                .error
                .clone()
                .or_else(|| result.ended_by.map(|ended_by| format!("ended_by={ended_by}")))
                .unwrap_or_default();
            let status = if result.status == "passed" && !result.counted {
                format!("passed ({NOT_COUNTED})")
            } else {
                result.status.to_owned()
            };
            writeln!(output, "  -> {status} {detail}")?;
        }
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
    if text {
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
        writeln!(output, "next: locket status --fleet, then locket archive --fleet")?;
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

fn verify_one(
    context: &RuntimeContext,
    run: &VerifyRunPlan,
    args: &FleetVerifyArgs,
) -> VerifyRunResult {
    let limit = if run.kind == "check" {
        ChildLimit::Timeout(Duration::from_secs(args.verify_timeout))
    } else {
        ChildLimit::VerifyFor(args.verify_for)
    };
    let spawned = std::cell::Cell::new(false);
    let counted = std::cell::Cell::new(false);
    let result = |status, ended_by, exit_code, error| VerifyRunResult {
        run: run.clone(),
        status,
        ended_by,
        exit_code,
        error,
        counted: counted.get(),
        spawned: spawned.get(),
    };
    let row_context = project_context(context, std::path::Path::new(&run.root));
    let resolved = match crate::require_project(&row_context) {
        Ok(resolved) => resolved,
        Err(error) => return result("error", None, None, Some(error.to_string())),
    };
    match run_verification_policy_tracked(&row_context, &resolved, &run.policy, limit, &spawned) {
        Ok(verification) => {
            let ended_by = Some(verification.ended_by.as_str());
            let exit_code = verification.status.code();
            if verification.verified {
                counted.set(verification.counted);
                result("passed", ended_by, exit_code, None)
            } else if verification.ended_by == EndedBy::Interrupt {
                result("interrupted", ended_by, exit_code, None)
            } else {
                result("failed", ended_by, exit_code, None)
            }
        }
        Err(VerificationPolicyError::TimedOut(error)) => {
            result("timed_out", Some("timeout"), None, Some(error.to_string()))
        }
        Err(VerificationPolicyError::Interrupted(error)) => {
            result("interrupted", Some("interrupt"), None, Some(error.to_string()))
        }
        Err(VerificationPolicyError::Failed(error)) => {
            result("error", None, None, Some(error.to_string()))
        }
    }
}
