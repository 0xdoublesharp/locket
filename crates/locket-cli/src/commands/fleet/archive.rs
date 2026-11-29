//! `locket archive --fleet`: archive every ready env file, after one
//! confirmation, through the same import path as `locket import --archive
//! --archive-if-matching`.

use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Args;
use serde::Serialize;

use super::{
    confirm_phrase, interactive, plural, project_context, row_root, select_project_ids, select_rows,
};
use crate::commands::grant_batch::{GrantBatch, batch_ttl_seconds, request_grant_batch};
use crate::commands::project::status::{FleetEnvFile, ReadyBy, fleet_env_file};
use crate::commands::secrets::import::{
    AdvisorySummary, ConsumerWarning, archive_consumer_warnings,
    archive_if_matching_grant_requests, archive_name_fragment, archive_stamp, claim_run_directory,
    create_private_directory, import_and_archive_if_matching, summarize_advisories,
};
use crate::runtime::RuntimeContext;
use crate::runtime::error::{CliError, confirmation_failed_error, tty_required_error};

/// Arguments for `locket archive`.
#[derive(Debug, Args)]
pub struct ArchiveArgs {
    /// Archive every env file that `status --fleet` marks ready, after one confirmation.
    #[arg(long, required = true)]
    pub fleet: bool,
    /// Directory that receives one 0700 subdirectory per project, holding one
    /// timestamp directory per run.
    #[arg(long, value_name = "DIR", default_value = "~/.locket-archive")]
    pub archive_root: PathBuf,
    /// Also archive every live env file of this project without a verified run
    /// (recorded as `archive_without_verify`; values must still match). Repeatable.
    #[arg(long = "without-verify", value_name = "PROJECT")]
    pub without_verify: Vec<String>,
    /// Limit archiving to these projects (name, id, or trusted root; repeatable).
    #[arg(long = "project", value_name = "PROJECT")]
    pub projects: Vec<String>,
    /// Print the metadata-only archive list as JSON and move nothing.
    #[arg(long)]
    pub json: bool,
}

/// One file to archive.
#[derive(Clone, Debug, Serialize)]
pub struct ArchiveTarget {
    pub project: String,
    pub project_id: String,
    pub root: String,
    pub file: String,
    pub profile: String,
    pub ready_by: Option<&'static str>,
    pub archive_without_verify: bool,
    /// Key names not in the profile yet, imported before the archive.
    pub new_keys: usize,
    pub destination: String,
    /// Advisory consumer notes (loaders that tolerate a missing file,
    /// dependency-only notes): shown in the review, never a reason to stay.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisory_warnings: Vec<String>,
    /// The advisory notes folded into one entry per kind, with a count and
    /// one example; the review prints these.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisory_summary: Vec<AdvisorySummary>,
}

/// A live env file that will stay in place.
#[derive(Clone, Debug, Serialize)]
pub struct ArchiveSkip {
    pub project: String,
    pub file: String,
    pub reason: String,
}

/// Metadata-only plan for `archive --fleet`.
#[derive(Clone, Debug, Serialize)]
pub struct ArchivePlan {
    pub metadata_only: bool,
    pub archive_root: String,
    pub targets: Vec<ArchiveTarget>,
    pub skipped: Vec<ArchiveSkip>,
}

/// Result for one file.
#[derive(Clone, Debug, Serialize)]
pub struct ArchiveResult {
    #[serde(flatten)]
    pub target: ArchiveTarget,
    /// `archived`, `skipped` (values differ or archive blocked), or `failed`.
    pub status: &'static str,
    pub archived_to: Option<String>,
    pub reason: Option<String>,
    pub mismatched_names: Vec<String>,
    /// Keys imported into the profile before the archive (new names).
    pub imported: usize,
}

/// How `archive --fleet` ended.
#[derive(Clone, Debug, Serialize)]
pub struct ArchiveOutcome {
    pub results: Vec<ArchiveResult>,
    pub skipped: Vec<ArchiveSkip>,
}

impl ArchiveOutcome {
    /// `1` when any file failed outright; skipped mismatches are not failures.
    pub fn exit_code(&self) -> u8 {
        u8::from(self.results.iter().any(|result| result.status == "failed"))
    }
}

/// Expands a leading `~` against the user's home directory.
pub fn expand_archive_root(path: &Path) -> PathBuf {
    let Ok(rest) = path.strip_prefix("~") else { return path.to_path_buf() };
    directories::BaseDirs::new()
        .map_or_else(|| path.to_path_buf(), |dirs| dirs.home_dir().join(rest))
}

/// Builds the archive list without moving or reading any value.
pub fn plan_fleet_archive(
    context: &RuntimeContext,
    archive_root: &Path,
    without_verify: &[String],
    selectors: &[String],
) -> Result<ArchivePlan, CliError> {
    let archive_root = crate::absolutize(&context.cwd, &expand_archive_root(archive_root));
    let without_verify = select_project_ids(context, without_verify)?;
    let rows = select_rows(context, selectors)?;
    let mut fragments: BTreeMap<String, usize> = BTreeMap::new();
    for row in &rows {
        *fragments.entry(archive_name_fragment(&row.name)).or_default() += 1;
    }
    let mut plan = ArchivePlan {
        metadata_only: true,
        archive_root: archive_root.display().to_string(),
        targets: Vec::new(),
        skipped: Vec::new(),
    };
    for row in &rows {
        let Some(root) = row_root(row) else { continue };
        let skip_unverified = without_verify.contains(&row.project_id);
        let fragment = archive_name_fragment(&row.name);
        let directory = if fragments.get(&fragment).copied().unwrap_or(0) > 1 {
            format!("{fragment}-{}", archive_name_fragment(&row.project_id))
        } else {
            fragment
        };
        let destination = archive_root.join(directory).display().to_string();
        for file in &row.env_files_on_disk {
            let skip = |reason: String| ArchiveSkip {
                project: row.name.clone(),
                file: file.rel_path.clone(),
                reason,
            };
            match file_check(&root, file, skip_unverified) {
                Err(reason) => plan.skipped.push(skip(reason)),
                Ok(advisory) => plan.targets.push(ArchiveTarget {
                    project: row.name.clone(),
                    project_id: row.project_id.clone(),
                    root: root.display().to_string(),
                    file: file.rel_path.clone(),
                    profile: file.target_profile.clone(),
                    ready_by: file.ready_by.map(ReadyBy::as_str),
                    archive_without_verify: skip_unverified
                        && !matches!(file.ready_by, Some(ReadyBy::VerifiedRun | ReadyBy::EnvProbe)),
                    new_keys: file.missing_keys_in_profile.unwrap_or(0),
                    destination: destination.clone(),
                    advisory_summary: summarize_advisories(&advisory),
                    advisory_warnings: advisory.into_iter().map(|w| w.message).collect(),
                }),
            }
        }
    }
    Ok(plan)
}

/// Why `file` stays (`Err`), or the advisory consumer notes it may be
/// archived with. `include_unverified` admits a file without readiness
/// evidence (`--without-verify`). The plan and the re-check right before each
/// move both decide with this.
fn file_check(
    root: &Path,
    file: &FleetEnvFile,
    include_unverified: bool,
) -> Result<Vec<ConsumerWarning>, String> {
    if file.empty {
        Err("empty (0 keys): nothing to import".to_owned())
    } else if !file.conflict_keys.is_empty() {
        Err(format!(
            "conflicts with another '{}' file on {}; compare values with `locket parity --against`",
            file.target_profile,
            file.conflict_keys.join(", ")
        ))
    } else if file.ready_by.is_none() && !include_unverified {
        Err("not ready; run `locket fleet verify`".to_owned())
    } else if file.is_non_dotenv {
        Err("not a dotenv file".to_owned())
    } else if file.target_profile_missing {
        Err(format!("profile '{}' does not exist; create it first", file.target_profile))
    } else if file.missing_keys_in_profile.is_none() {
        Err("its key names could not be read".to_owned())
    } else {
        consumer_check(root, &file.rel_path)
    }
}

/// Re-checks `target` against the store and the file system as they are now,
/// right before its move: the plan was made before the confirmation and the
/// import, and readiness or a consumer may have changed since. A file planned
/// on a verified run must still have one.
fn apply_skip_reason(store: &locket_store::Store, target: &ArchiveTarget) -> Option<String> {
    let reason = match fleet_env_file(store, &target.project_id, &target.file) {
        Err(error) => format!("its readiness could not be re-checked ({error})"),
        Ok(None) => "it is no longer a live env file of the project".to_owned(),
        Ok(Some(file)) if file.target_profile != target.profile => {
            format!("its target profile is now '{}'", file.target_profile)
        }
        Ok(Some(file)) => {
            file_check(Path::new(&target.root), &file, target.archive_without_verify).err()?
        }
    };
    Some(format!("{reason} (re-checked before the move)"))
}

/// Why a file stays because a Makefile, Compose file, script, or loader
/// needs it or may bring it back (`Err`), or the advisory notes when nothing
/// unignored blocks.
fn consumer_check(root: &Path, rel_path: &str) -> Result<Vec<ConsumerWarning>, String> {
    let (blocking, advisory): (Vec<_>, Vec<_>) =
        archive_consumer_warnings(root, &root.join(rel_path))
            .into_iter()
            .partition(ConsumerWarning::is_blocking);
    if blocking.is_empty() {
        return Ok(advisory);
    }
    Err(format!(
        "archive warnings: {}; fix them, or list each reviewed file under `[import] ignore_warnings` in locket.toml",
        blocking.into_iter().map(|warning| warning.message).collect::<Vec<_>>().join("; ")
    ))
}

/// `locket archive --fleet`.
pub fn archive_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &ArchiveArgs,
) -> Result<u8, CliError> {
    Ok(archive_fleet(context, output, args)?.map_or(0, |outcome| outcome.exit_code()))
}

/// Lists every file and destination, asks once, then archives each file
/// whose values match the vault. Returns `None` when nothing was attempted.
pub fn archive_fleet(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &ArchiveArgs,
) -> Result<Option<ArchiveOutcome>, CliError> {
    let plan =
        plan_fleet_archive(context, &args.archive_root, &args.without_verify, &args.projects)?;
    if args.json {
        serde_json::to_writer_pretty(&mut *output, &plan)?;
        writeln!(output)?;
        return Ok(None);
    }
    for skip in &plan.skipped {
        writeln!(output, "stays: {}/{} ({})", skip.project, skip.file, skip.reason)?;
    }
    writeln!(output, "archive_fleet: {}", plural(plan.targets.len(), "file", "files"))?;
    for target in &plan.targets {
        let basis = if target.archive_without_verify {
            "without_verify".to_owned()
        } else if target.ready_by == Some(ReadyBy::EnvProbe.as_str()) {
            ReadyBy::EnvProbe.label().to_owned()
        } else {
            format!("ready_by {}", target.ready_by.unwrap_or("-"))
        };
        let basis = if target.new_keys > 0 {
            format!("{basis}; imports {} first", plural(target.new_keys, "new key", "new keys"))
        } else {
            basis
        };
        writeln!(
            output,
            "  {}/{} [{}] -> {}/ ({basis}; archived only if values match)",
            target.project, target.file, target.profile, target.destination
        )?;
        for summary in &target.advisory_summary {
            writeln!(output, "    advisory: {}", summary.message)?;
        }
    }
    if plan.targets.is_empty() {
        return Ok(None);
    }
    // Every file goes through the agent; refuse an agent of another version
    // before the user types the confirmation, not file by file after it.
    crate::commands::agent::require_no_outdated_agent(context, "run archive --fleet")?;
    if !interactive(context) {
        writeln!(output, "archiving needs an interactive terminal; nothing was moved")?;
        return Err(tty_required_error("archive --fleet requires interactive confirmation"));
    }
    let expected = if plan.targets.len() == 1 {
        "archive 1 file".to_owned()
    } else {
        format!("archive {} files", plan.targets.len())
    };
    writeln!(output, "type '{expected}' to archive the files listed above")?;
    output.flush()?;
    if !confirm_phrase(context, output, "archive --fleet", &expected)? {
        writeln!(output, "nothing was moved")?;
        return Err(confirmation_failed_error(
            "confirmation did not match expected archive phrase",
        ));
    }

    // One approval covers every file's agent grants.
    let grants = match request_archive_grants(context, &plan.targets) {
        Ok(grants) => grants,
        Err(error) => {
            writeln!(output, "nothing was moved")?;
            return Err(error);
        }
    };
    let results = archive_targets(context, output, &plan.targets, grants.as_ref())?;
    let count = |status| results.iter().filter(|result| result.status == status).count();
    writeln!(
        output,
        "archived: {}, skipped: {}, failed: {}",
        count("archived"),
        count("skipped"),
        count("failed")
    )?;
    Ok(Some(ArchiveOutcome { results, skipped: plan.skipped }))
}

/// Archives each target in turn, printing one line per file. Every file of
/// a project in this run shares one timestamp directory, claimed when its
/// first file is archived.
fn archive_targets(
    context: &RuntimeContext,
    output: &mut impl Write,
    targets: &[ArchiveTarget],
    grants: Option<&GrantBatch>,
) -> Result<Vec<ArchiveResult>, CliError> {
    let stamp = match archive_stamp() {
        Ok(stamp) => stamp,
        Err(error) => {
            writeln!(output, "nothing was moved")?;
            return Err(error);
        }
    };
    let mut runs = BTreeMap::new();
    let results = locket_platform::with_cached_root_kek(|| {
        targets
            .iter()
            .map(|target| {
                let result = archive_one(context, target, &stamp, &mut runs);
                if let Some(grants) = grants {
                    grants.revoke_used();
                }
                let line = match (&result.archived_to, &result.reason) {
                    (Some(path), _) if result.imported > 0 => {
                        format!(
                            "archived -> {path} (imported {} new first)",
                            plural(result.imported, "key", "keys")
                        )
                    }
                    (Some(path), _) => format!("archived -> {path}"),
                    (None, Some(reason)) => format!("{}: {reason}", result.status),
                    (None, None) => result.status.to_owned(),
                };
                writeln!(output, "{}/{}: {line}", target.project, target.file)?;
                Ok(result)
            })
            .collect::<Result<Vec<_>, CliError>>()
    });
    // A timestamp directory that received nothing is not kept.
    for run in runs.values().flatten() {
        let _ignored = std::fs::remove_dir(run);
    }
    results
}

/// Requests every grant the archive imports will take, in one batch. A file
/// whose grants cannot be planned requests its own, as it would alone.
fn request_archive_grants(
    context: &RuntimeContext,
    targets: &[ArchiveTarget],
) -> Result<Option<GrantBatch>, CliError> {
    let requests = targets
        .iter()
        .filter_map(|target| {
            let root = Path::new(&target.root);
            archive_if_matching_grant_requests(
                &project_context(context, root),
                &root.join(&target.file),
                &target.profile,
                Path::new(&target.destination),
                target.archive_without_verify,
            )
            .ok()
        })
        .flatten()
        .collect();
    request_grant_batch(context, requests, batch_ttl_seconds(120, 30, targets.len()))
}

/// Archives one file into its project's timestamp directory for this run.
/// `runs` holds each destination's claimed directory (`None` when it could
/// not be created), so later files of the project reuse it.
fn archive_one(
    context: &RuntimeContext,
    target: &ArchiveTarget,
    stamp: &str,
    runs: &mut BTreeMap<String, Option<PathBuf>>,
) -> ArchiveResult {
    let result = |status, archived_to, reason, mismatched_names| ArchiveResult {
        target: target.clone(),
        status,
        archived_to,
        reason,
        mismatched_names,
        imported: 0,
    };
    // The import refuses symbolic links anywhere in the destination path, so
    // pass a path whose prefix is resolved (temporary and home directories may
    // sit behind one) and whose archive root, project and timestamp
    // directories are not links.
    let destination = match project_run_directory(runs, &target.destination, stamp) {
        Ok(path) => path,
        Err(error) => {
            return result(
                "failed",
                None,
                Some(format!("could not create {}: {error}", target.destination)),
                Vec::new(),
            );
        }
    };
    let root = Path::new(&target.root);
    let row_context = project_context(context, root);
    match import_and_archive_if_matching(
        &row_context,
        &root.join(&target.file),
        &target.profile,
        &destination,
        target.archive_without_verify,
        &|store| apply_skip_reason(store, target),
    ) {
        Ok(outcome) if outcome.delete_env == "archived" => ArchiveResult {
            imported: outcome.imported,
            ..result("archived", outcome.archived_to, None, Vec::new())
        },
        Ok(outcome) if !outcome.mismatched_names.is_empty() => result(
            "skipped",
            None,
            Some(format!(
                "values differ for {}; file left in place",
                outcome.mismatched_names.join(", ")
            )),
            outcome.mismatched_names,
        ),
        // The import ran but the archive step errored, such as a failed
        // ENV_ARCHIVE row: a failure, not a deliberate skip.
        Ok(outcome) if outcome.archive_error.is_some() => {
            let reason = outcome.archive_error.unwrap_or_default();
            result("failed", None, Some(format!("{reason}; file left in place")), Vec::new())
        }
        Ok(outcome) => {
            let reason = outcome.archive_blocked_reason.unwrap_or_else(|| {
                format!("archive did not run (delete_env={})", outcome.delete_env)
            });
            result("skipped", None, Some(format!("{reason}; file left in place")), Vec::new())
        }
        Err(error) => result("failed", None, Some(error.to_string()), Vec::new()),
    }
}

/// The timestamp directory of `destination` for this run, claimed by its
/// first file and reused by the rest.
fn project_run_directory(
    runs: &mut BTreeMap<String, Option<PathBuf>>,
    destination: &str,
    stamp: &str,
) -> Result<PathBuf, String> {
    if let Some(claimed) = runs.get(destination) {
        return claimed.clone().ok_or_else(|| "an earlier file failed".to_owned());
    }
    let claimed =
        prepare_archive_directory(Path::new(destination), stamp).map_err(|error| error.to_string());
    runs.insert(destination.to_owned(), claimed.clone().ok());
    claimed
}

/// Creates `<archive root>/<project>` as 0700 directories, claims a new
/// timestamp directory `<stamp>` (or `<stamp>-2`, …) in it, and returns that
/// directory's path with the archive root's parent resolved. Symbolic links
/// in that parent, such as `/var` -> `/private/var`, are followed; an archive
/// root, project or timestamp directory that is itself a symbolic link is
/// refused.
fn prepare_archive_directory(destination: &Path, stamp: &str) -> std::io::Result<PathBuf> {
    let invalid = || std::io::Error::new(std::io::ErrorKind::InvalidInput, "invalid archive path");
    let project = destination.file_name().ok_or_else(invalid)?;
    let archive_root = destination.parent().ok_or_else(invalid)?;
    let root_name = archive_root.file_name().ok_or_else(invalid)?;
    let prefix = archive_root.parent().ok_or_else(invalid)?;
    create_prefix(prefix)?;
    let archive_root = std::fs::canonicalize(prefix)?.join(root_name);
    create_private_directory(&archive_root, false)?;
    let destination = archive_root.join(project);
    create_private_directory(&destination, true)?;
    claim_run_directory(&destination, stamp)
}

#[cfg(unix)]
fn create_prefix(path: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new().recursive(true).mode(0o700).create(path)
}

#[cfg(not(unix))]
fn create_prefix(path: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(path)
}
