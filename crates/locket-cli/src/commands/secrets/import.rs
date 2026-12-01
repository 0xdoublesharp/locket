//! Dotenv import and discovery for the CLI and MCP.

#[path = "consumers.rs"]
mod consumers;
#[path = "env_files.rs"]
mod env_files;

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::fs;
use std::io::{self, Read, Seek, Write};
use std::path::{Component, Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use locket_core::{LocketError, ProfileName, SecretName};
use locket_crypto::{KeyBytes, KeyPurpose, local_dedup_tag_v1};
use locket_store::{
    AuditContext, AuditWrite, ProfileRecord, SecretRecord, SecretTransferAudit, Store,
};
use serde::Serialize;
use serde_json::Value;
use zeroize::Zeroizing;

use self::consumers::detect_archive_consumers;
pub use self::consumers::{AdvisorySummary, ConsumerWarning, summarize_advisories};
use self::env_files::{
    Diagnostic, ParsedEnvFile, open_env_file, read_env_file, write_env_keys, write_env_scan,
    write_warnings,
};
#[allow(clippy::redundant_pub_crate, reason = "Crate-level API shared with MCP")]
pub(crate) use self::env_files::{
    InputDirectory, input_parent, inspect_open_env_file, open_scoped_file, scan_open_workspace,
};
use self::env_files::{inspect_env_file_keys, scan_workspace_env_files};
use super::links::{
    CliDuplicateMatch, create_link_record_with_audit, find_duplicate_matches_for_value,
    shared_vault_target, try_load_shared_fingerprint_key_non_interactive,
};
use super::set::{
    NewSecret, Rotation, SecretWriteKeys, WriteTarget, confirm_write, create_value, rotate_value,
    select_target,
};
use crate::commands::agent::{AgentVaultState, probe_current_agent_vault};
use crate::commands::discovery::{
    error_json, require_metadata_store, trusted_project_configs, write_json_result,
};
use crate::commands::exec::run::{
    ChildLimit, VerificationPolicyError, require_linked_secret_access, require_vault_unlocked,
    run_verification_policy,
};
use crate::commands::policy::require_approved_policy_source;
use crate::runtime::RuntimeContext;
use crate::runtime::error::{
    CliError, child_exit_error, confirmation_failed_error, invalid_profile_name_error,
    invalid_secret_name_error, metadata_invalid_error, profile_not_found_error,
    secret_not_found_error, typed_cli_error,
};
use crate::runtime::keychain_report::with_keychain_counts;
use crate::runtime::prompts::ConfirmationReader;
use crate::support::project_files::{ensure_gitignore, refresh_example_for_project_if_enabled};
use crate::support::secret_helpers::{decrypt_secret_version, resolve_active_secret_in_profile};
use crate::{
    EnvFileCommand, ImportArgs, ImportSelectionArgs, NANOS_PER_SECOND, ResolvedProject,
    SecretMetadataFlags, SecretSourceArg, absolutize, active_profile_secret_names,
    effective_command_policy, effective_policy_profile, ensure_trusted_project_root,
    load_project_key, now_unix_nanos, open_store, project_not_found_error, require_project,
    resolve_project, secret_audit_metadata, secret_deleted_error, source_arg_to_str,
};

/// Key selection and write policy for a dotenv import.
#[allow(
    clippy::redundant_pub_crate,
    clippy::struct_excessive_bools,
    reason = "Crate-level API shared with MCP"
)]
pub(crate) struct EnvImportOptions {
    pub only: Vec<String>,
    pub exclude: Vec<String>,
    pub overwrite: bool,
    pub literal: bool,
    pub dry_run: bool,
    pub archive: Option<ArchivePolicy>,
    pub link_shared: bool,
    pub promote_duplicates: bool,
    pub confirmed_profiles: Vec<String>,
    pub source: SecretSourceArg,
}

#[derive(Clone, Copy)]
pub enum ArchivePolicy {
    CompleteImport,
    VerifySkipped,
}

pub fn env_file_command(
    cwd: &Path,
    output: &mut impl Write,
    command: EnvFileCommand,
) -> Result<u8, CliError> {
    match command {
        EnvFileCommand::Keys { file, literal, json } => {
            let path = absolutize(cwd, &file);
            if json {
                return write_json_result(output, inspect_env_file_keys(&path, literal));
            }
            write_env_keys(output, &path, literal)?;
        }
        EnvFileCommand::Scan { path, depth, literal, remaining, json } => {
            let root = absolutize(cwd, path.as_deref().unwrap_or_else(|| Path::new(".")));
            if json {
                return write_json_result(
                    output,
                    scan_workspace_env_files(&root, depth, literal, remaining),
                );
            }
            write_env_scan(output, &root, depth, literal, remaining)?;
        }
    }
    Ok(0)
}

/// Import into an already resolved target or compare keys without writing.
///
/// Reads the supplied handle and leaves the source and project files untouched.
#[allow(clippy::redundant_pub_crate, reason = "Crate-level API shared with MCP")]
pub(crate) fn import_env_to_target(
    context: &RuntimeContext,
    store: &mut Store,
    target: &WriteTarget,
    env_file: fs::File,
    options: &EnvImportOptions,
) -> Result<Value, CliError> {
    let report = run_import(context, store, target, env_file, options, None, |_, _| Ok(()))?;
    Ok(serde_json::to_value(report)?)
}

pub fn import_selected_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &ImportArgs,
    selection: &ImportSelectionArgs,
) -> Result<u8, CliError> {
    let (result, keychain) = with_keychain_counts(|| {
        if selection.verify_policy.is_some() && !(1..=600).contains(&selection.verify_timeout) {
            Err(metadata_invalid_error("--verify-timeout must be between 1 and 600 seconds"))
        } else {
            import_cli(context, output, args, selection, None, false)
        }
    });
    let (report, archive_error) = match result {
        Ok(result) => result,
        Err(error) if selection.json => {
            let mut value = error_json(&error);
            value["keychain"] = keychain.to_json();
            write_json_result(output, Ok(value))?;
            return Ok(error.exit_code());
        }
        Err(error) => return Err(error),
    };
    let exit_code = archive_error.as_ref().map_or(0, CliError::exit_code);
    if selection.json {
        let mut value = serde_json::to_value(report)?;
        if let Some(error) = archive_error {
            value["error"] = error_json(&error)["error"].take();
        }
        value["keychain"] = keychain.to_json();
        write_json_result(output, Ok(value))?;
    } else {
        let path = absolutize(&context.cwd, Path::new(&args.file));
        write_import_report(context, output, selection, &path, &report)?;
    }
    Ok(exit_code)
}

/// Metadata-only result of one fleet archive import.
pub struct ArchiveImportOutcome {
    /// `archived`, `kept`, or another `delete_env` state.
    pub delete_env: &'static str,
    pub archived_to: Option<String>,
    pub archive_blocked_reason: Option<String>,
    pub mismatched_names: Vec<String>,
    /// Keys that were not in the profile yet and were imported first.
    pub imported: usize,
    pub archive_error: Option<String>,
}

/// A check run immediately before an archive moves the source (before its
/// `PENDING` row). `Some(reason)` keeps the file in place as a blocked archive.
pub type PreMoveGate<'a> = &'a dyn Fn(&Store) -> Option<String>;

/// Runs `locket import <file> --profile <profile> --archive <dir>
/// --archive-if-matching [--archive-without-verify]` through the same code
/// path as the command, from `context.cwd`, without prompting. `pre_move`
/// re-checks the caller's own conditions right before the move.
/// `archive_dir` is the caller's timestamp directory, already created (see
/// [`claim_run_directory`]): the copy goes to `<archive_dir>/<path relative
/// to the project root>`, so every file of one run shares it.
pub fn import_and_archive_if_matching(
    context: &RuntimeContext,
    file: &Path,
    profile: &str,
    archive_dir: &Path,
    archive_without_verify: bool,
    pre_move: PreMoveGate<'_>,
) -> Result<ArchiveImportOutcome, CliError> {
    let (args, selection) =
        archive_if_matching_args(file, profile, archive_dir, archive_without_verify);
    let (report, archive_error) =
        import_cli(context, &mut io::sink(), &args, &selection, Some(pre_move), true)?;
    Ok(ArchiveImportOutcome {
        delete_env: report.delete_env,
        archived_to: report.archived_to,
        archive_blocked_reason: report.archive_blocked_reason,
        mismatched_names: report.mismatched_names.into_iter().collect(),
        imported: report.imported,
        archive_error: archive_error.map(|error| error.to_string()),
    })
}

fn archive_if_matching_args(
    file: &Path,
    profile: &str,
    archive_dir: &Path,
    archive_without_verify: bool,
) -> (ImportArgs, ImportSelectionArgs) {
    let args = ImportArgs {
        file: file.display().to_string(),
        profile: Some(profile.to_owned()),
        source: None,
        literal: false,
        overwrite: false,
    };
    let selection = ImportSelectionArgs {
        archive: Some(archive_dir.to_path_buf()),
        archive_if_matching: true,
        archive_without_verify,
        verify_timeout: 60,
        json: true,
        ..ImportSelectionArgs::default()
    };
    (args, selection)
}

/// The agent grants [`import_and_archive_if_matching`] will request for
/// `file`, built by the same code as the import itself, so a fleet can have
/// them approved together. Empty when the import will not go through the agent.
///
/// # Errors
///
/// Fails when the import target cannot be resolved; the import itself would
/// then fail the same way.
pub fn archive_if_matching_grant_requests(
    context: &RuntimeContext,
    file: &Path,
    profile: &str,
    archive_dir: &Path,
    archive_without_verify: bool,
) -> Result<Vec<locket_agent::RequestGrantPayload>, CliError> {
    let (args, selection) =
        archive_if_matching_args(file, profile, archive_dir, archive_without_verify);
    let resolved = require_import_project(context, &selection)?;
    let store = require_metadata_store(context)?;
    let target = resolve_import_target(context, &store, resolved.as_ref(), &args, &selection)?;
    // A file the import would refuse, or send down the local path, needs no grant.
    let path = absolutize(&context.cwd, Path::new(&args.file));
    check_env_file_profile_alignment(&store, &target, &path, args.profile.as_deref())?;
    if env_file_has_syntax_errors(&open_env_file(&path)?, args.literal)? {
        return Ok(Vec::new());
    }
    let root = resolve_import_root(context, &store, &target, resolved, &selection)?;
    let options = build_import_options(&args, &selection, selection.confirm_dangerous.clone());
    let agent_vault = probe_current_agent_vault(context, &target.project.id, IMPORT_ACTION)?;
    let planned =
        PlannedImport { store: &store, target: &target, root: root.as_deref(), agent_vault };
    archive_grant_requests(context, &planned, &options, &selection)
}

/// Asks once for the grants of an archiving agent import of `file`. A file
/// with syntax errors takes the local path, so it asks for nothing.
fn request_archive_grants(
    context: &RuntimeContext,
    planned: &PlannedImport<'_>,
    file: &fs::File,
    options: &EnvImportOptions,
    selection: &ImportSelectionArgs,
) -> Result<Option<crate::commands::grant_batch::GrantBatch>, CliError> {
    let requests = archive_grant_requests(context, planned, options, selection)?;
    if requests.is_empty() || env_file_has_syntax_errors(file, options.literal)? {
        return Ok(None);
    }
    let verify_seconds = selection
        .verify_policy
        .as_ref()
        .map_or(0, |_| verification_limit(selection).duration().as_secs());
    crate::commands::grant_batch::request_grant_batch(
        context,
        requests,
        crate::commands::grant_batch::batch_ttl_seconds(120, verify_seconds, 1),
    )
}

/// A resolved import target and what the agent holds for it.
struct PlannedImport<'a> {
    store: &'a Store,
    target: &'a WriteTarget,
    root: Option<&'a Path>,
    agent_vault: AgentVaultState,
}

/// Every grant an archiving agent import of `target` requests: the import,
/// the `ENV_ARCHIVE` rows (one grant covers the PENDING and terminal rows), and the
/// verification run's reference grant when `--verify-policy` is set.
fn archive_grant_requests(
    context: &RuntimeContext,
    planned: &PlannedImport<'_>,
    options: &EnvImportOptions,
    selection: &ImportSelectionArgs,
) -> Result<Vec<locket_agent::RequestGrantPayload>, CliError> {
    let PlannedImport { store, target, root, agent_vault } = *planned;
    if options.dry_run
        || options.archive.is_none()
        || options.link_shared
        || options.promote_duplicates
        || agent_vault != AgentVaultState::Unlocked
        || agent_project_root(&target.project.id, root).is_none()
    {
        return Ok(Vec::new());
    }
    let dangerous_confirmed = !target.profile.dangerous
        || !options.overwrite
        || profile_is_confirmed(&options.confirmed_profiles, &target.profile);
    let mut requests = vec![
        import_grant_request(target, dangerous_confirmed)?,
        import_grant_request(target, true)?,
    ];
    if let Some(name) = selection.verify_policy.as_deref() {
        let verification =
            ArchiveVerification { context, store, name, limit: verification_limit(selection) };
        if let Ok((project, cwd)) = verification.resolve(root, &target.project.id) {
            let run_context = RuntimeContext { cwd, ..context.clone() };
            if let Ok(Some(request)) =
                crate::commands::exec::run::verification_grant_request(&run_context, &project, name)
            {
                requests.push(request);
            }
        }
    }
    Ok(requests)
}

/// Archive consumer warnings for the dotenv file at `path` in the project at
/// `root`, after `[import] ignore_warnings`. Only blocking ones keep a file
/// from being archived. Reads key names only.
pub fn archive_consumer_warnings(root: &Path, path: &Path) -> Vec<ConsumerWarning> {
    let names =
        open_env_file(path).and_then(|file| env_file_names(&file, true)).unwrap_or_default();
    consumers::filter_ignored_archive_warnings(
        Some(root),
        detect_archive_consumers(path, Some(root), &names),
    )
}

fn build_import_options(
    args: &ImportArgs,
    selection: &ImportSelectionArgs,
    confirmed_profiles: Vec<String>,
) -> EnvImportOptions {
    EnvImportOptions {
        only: selection.only.clone(),
        exclude: selection.exclude.clone(),
        overwrite: args.overwrite,
        literal: args.literal,
        dry_run: selection.dry_run,
        archive: selection.archive.as_ref().map(|_| {
            if selection.archive_if_matching {
                ArchivePolicy::VerifySkipped
            } else {
                ArchivePolicy::CompleteImport
            }
        }),
        link_shared: selection.link_shared,
        promote_duplicates: selection.promote_duplicates,
        confirmed_profiles,
        source: args.source.unwrap_or(SecretSourceArg::UserLocal),
    }
}

fn require_import_project(
    context: &RuntimeContext,
    selection: &ImportSelectionArgs,
) -> Result<Option<ResolvedProject>, CliError> {
    selection
        .project
        .is_none()
        .then(|| {
            require_project(context).map_err(|error| {
                if error.exit_code() == LocketError::ProjectNotFound.exit_code() {
                    typed_cli_error(
                        LocketError::ProjectNotFound,
                        "project not found in this directory; run `locket setup` first (or pass `--project <name>` to import into an existing project)",
                    )
                } else {
                    error
                }
            })
        })
        .transpose()
}

/// Infers a non-default environment hint from a dotenv filename such as
/// `.env.production` or `.env.staging`. Returns `None` for default/local files
/// (`.env`, `.env.local`, `.env.dev`, `.env.development`).
pub fn env_file_profile_hint(file_name: &str) -> Option<(&'static str, &'static [&'static str])> {
    let suffix = file_name.strip_prefix(".env.")?;
    let lower = suffix.to_ascii_lowercase();
    let trimmed = lower.strip_suffix(".local").unwrap_or(&lower);
    match trimmed {
        "prod" | "production" => Some(("prod", &["prod", "production"])),
        "staging" | "stage" => Some(("staging", &["staging", "stage"])),
        "test" | "testing" => Some(("test", &["test", "testing"])),
        "preview" => Some(("preview", &["preview"])),
        "qa" => Some(("qa", &["qa"])),
        "docker" => Some(("docker", &["docker"])),
        "ci" => Some(("ci", &["ci"])),
        "live" => Some(("live", &["live", "prod", "production"])),
        _ => None,
    }
}

/// Matches a custom dotenv suffix such as `.env.local-admin` or `.env.operator`
/// against existing profile names in a project (checking both exact suffix and
/// `local-<profile>`).
pub fn match_custom_env_file_profile<'a>(
    file_name: &str,
    profile_names: impl IntoIterator<Item = &'a str>,
) -> Option<String> {
    let suffix = file_name.strip_prefix(".env.")?;
    let lower = suffix.to_ascii_lowercase();
    let trimmed = lower.strip_suffix(".local").unwrap_or(&lower);
    if trimmed.is_empty() || matches!(trimmed, "local" | "dev" | "development") {
        return None;
    }
    let without_local_prefix = trimmed.strip_prefix("local-");
    let candidates: Vec<&str> = match without_local_prefix {
        Some(stripped) if !stripped.is_empty() => vec![trimmed, stripped],
        _ => vec![trimmed],
    };
    for name in profile_names {
        if candidates.iter().any(|cand| name.eq_ignore_ascii_case(cand)) {
            return Some(name.to_owned());
        }
    }
    None
}

fn check_env_file_profile_alignment(
    store: &Store,
    target: &WriteTarget,
    file_path: &Path,
    explicit_profile: Option<&str>,
) -> Result<(), CliError> {
    if explicit_profile.is_some() || target.project.id.starts_with("lk_proj_shared_") {
        return Ok(());
    }
    let Some(file_name) = file_path.file_name().and_then(OsStr::to_str) else {
        return Ok(());
    };
    let profiles = store.list_profiles(&target.project.id)?;
    if let Some((canonical, aliases)) = env_file_profile_hint(file_name) {
        if aliases.iter().any(|alias| target.profile.name.eq_ignore_ascii_case(alias)) {
            return Ok(());
        }
        let matching_profile = profiles
            .iter()
            .find(|profile| aliases.iter().any(|alias| profile.name.eq_ignore_ascii_case(alias)));
        if let Some(existing) = matching_profile {
            return Err(metadata_invalid_error(format!(
                "refusing to import {file_name} into default profile '{}' without --profile; pass `--profile {}` (or `--profile {}` explicitly to override)",
                target.profile.name, existing.name, target.profile.name
            )));
        }
        return Err(metadata_invalid_error(format!(
            "refusing to import {file_name} into default profile '{}' without --profile; create a matching profile first (`locket profile create {canonical} && locket import {file_name} --profile {canonical}`), or pass `--profile {}` explicitly to override",
            target.profile.name, target.profile.name
        )));
    }
    if let Some(matched) =
        match_custom_env_file_profile(file_name, profiles.iter().map(|p| p.name.as_str()))
        && !matched.eq_ignore_ascii_case(&target.profile.name)
    {
        return Err(metadata_invalid_error(format!(
            "refusing to import {file_name} into default profile '{}' without --profile; pass `--profile {matched}` (or `--profile {}` explicitly to override)",
            target.profile.name, target.profile.name
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_lines)]
fn import_cli(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &ImportArgs,
    selection: &ImportSelectionArgs,
    pre_move: Option<PreMoveGate<'_>>,
    in_run_directory: bool,
) -> Result<(ImportReport, Option<CliError>), CliError> {
    let resolved = require_import_project(context, selection)?;
    let mut store =
        if selection.dry_run { require_metadata_store(context)? } else { open_store(context)? };
    let target = resolve_import_target(context, &store, resolved.as_ref(), args, selection)?;
    let path = absolutize(&context.cwd, Path::new(&args.file));
    check_env_file_profile_alignment(&store, &target, &path, args.profile.as_deref())?;
    let mut confirmed_profiles = selection.confirm_dangerous.clone();
    if args.overwrite && !selection.dry_run && target.profile.dangerous {
        if let Some(confirmation) = confirmed_profiles.first() {
            if !profile_is_confirmed(&confirmed_profiles, &target.profile) {
                validate_overwrite_confirmation(&target.profile, confirmation)?;
            }
        } else if selection.json {
            confirm_write(
                &target.profile,
                false,
                "pass --confirm-dangerous with the profile name to confirm the overwrite",
            )?;
        } else {
            confirm_dangerous_import_overwrite(
                output,
                &target.profile,
                context.confirmation_reader.as_ref(),
            )?;
            confirmed_profiles.push(target.profile.name.clone());
        }
    }
    let root = resolve_import_root(context, &store, &target, resolved, selection)?;
    if let Some(name) = selection.verify_policy.as_deref() {
        // Refuse before anything is written or a grant is asked for.
        ArchiveVerification { context, store: &store, name, limit: verification_limit(selection) }
            .require_target_profile(root.as_deref(), &target)?;
        // At a terminal, offer to unlock a vault the agent does not hold
        // before writing. Otherwise the import proceeds and the verification
        // run reports the same explanation as its failure.
        let offer = !selection.json
            && !crate::runtime::prompts::prompts_disabled()
            && context.confirmation_reader.is_interactive();
        if offer && !selection.dry_run {
            let project_id = target.project.id.as_str();
            crate::commands::vault::lock::ensure_verification_vaults_unlocked(
                context,
                output,
                &crate::commands::vault::lock::VerificationVaults {
                    project_ids: vec![project_id.to_owned()],
                    action: "import --verify-policy",
                    offer_name: "the verification run",
                    unlock_command: crate::commands::exec::run::verification_unlock_command(
                        context, project_id,
                    ),
                    offer,
                },
            )?;
        }
    }
    let options = build_import_options(args, selection, confirmed_profiles);
    let file = open_env_file(&path)?;
    let archive_source = options
        .archive
        .filter(|_| !selection.dry_run)
        .map(|_| Ok::<_, io::Error>((file.try_clone()?, file.metadata()?)))
        .transpose()?;
    // One status probe routes both the grant plan and the import. An agent
    // from another version would apply its own import rules (an older one
    // lacks the link-aware skip and shadows linked names).
    let agent_vault = probe_current_agent_vault(context, &target.project.id, IMPORT_ACTION)?;
    let planned =
        PlannedImport { store: &store, target: &target, root: root.as_deref(), agent_vault };
    // An archiving agent import asks for all of its grants at once, so it
    // costs one approval; a fleet archive has already asked for them.
    let _grants = request_archive_grants(context, &planned, &file, &options, selection)?;
    let mut report = import_agent_first(
        context,
        &mut store,
        &target,
        root.as_deref(),
        &path,
        file,
        &options,
        selection,
        agent_vault,
        output,
    )?;
    if selection.dry_run {
        report.values_compared = Some(report.skipped_names.iter().all(|name| {
            report.verified_matching_names.contains(name) || report.mismatched_names.contains(name)
        }));
    } else {
        refresh_import_project_files(context, root.as_deref())?;
    }
    if selection.dry_run && options.archive.is_none() {
        report.set_consumer_warnings(consumers::filter_ignored_archive_warnings(
            root.as_deref(),
            detect_archive_consumers(&path, root.as_deref(), &report.env_names),
        ));
    }
    report.archive_without_verify = selection.archive_without_verify;
    let archive_error =
        options.archive.zip(selection.archive.as_ref()).and_then(|(policy, destination)| {
            finalize_archive_action(
                context,
                &mut store,
                &target,
                &mut report,
                policy,
                archive_source,
                &absolutize(&context.cwd, destination),
                &path,
                root.as_deref(),
                selection
                    .verify_policy
                    .as_deref()
                    .map(|name| (name, verification_limit(selection))),
                selection.archive_without_verify,
                selection.archive_despite_consumers,
                pre_move,
                in_run_directory,
            )
            .err()
        });
    report.archive_error = archive_error.as_ref().map(ToString::to_string);
    Ok((report, archive_error))
}

/// What a refused import names in the agent restart hint.
const IMPORT_ACTION: &str = "import an env file";

fn resolve_import_target(
    context: &RuntimeContext,
    store: &Store,
    resolved: Option<&ResolvedProject>,
    args: &ImportArgs,
    selection: &ImportSelectionArgs,
) -> Result<WriteTarget, CliError> {
    if let Some(resolved) = resolved {
        ensure_trusted_project_root(store, resolved)?;
        let profile = import_target_profile(store, resolved, args.profile.as_deref())?;
        let project = store
            .get_project(resolved.config.project_id.as_str())?
            .ok_or_else(project_not_found_error)?;
        return Ok(WriteTarget { project, profile });
    }
    if let Some(profile) = &args.profile {
        ProfileName::new(profile.clone())
            .map_err(|_| invalid_profile_name_error("invalid profile name"))?;
    }
    select_target(context, store, selection.project.as_deref(), args.profile.as_deref())
}

fn resolve_import_root(
    context: &RuntimeContext,
    store: &Store,
    target: &WriteTarget,
    resolved: Option<ResolvedProject>,
    selection: &ImportSelectionArgs,
) -> Result<Option<PathBuf>, CliError> {
    if target.project.id.starts_with("lk_proj_shared_") {
        Ok(None)
    } else if let Some(resolved) = resolved {
        Ok(Some(resolved.root))
    } else {
        import_project_root(context, store, target, selection.project.as_deref())
    }
}

/// Imports through the running agent when it already holds the target vault
/// unlocked, and only otherwise loads keys from the OS keychain.
///
/// Shared-vault deduplication (`--link-shared`, `--promote-duplicates`) stays
/// on the local path: it needs a second vault and its own consent grants.
/// Profiles with `@shared` links go through the agent too: it skips linked
/// names and verifies their values with the Global Vault key it holds,
/// failing closed like the local path when `@shared` is locked.
#[allow(clippy::too_many_arguments)]
fn import_agent_first(
    context: &RuntimeContext,
    store: &mut Store,
    target: &WriteTarget,
    root: Option<&Path>,
    path: &Path,
    file: fs::File,
    options: &EnvImportOptions,
    selection: &ImportSelectionArgs,
    agent_vault: AgentVaultState,
    output: &mut impl Write,
) -> Result<ImportReport, CliError> {
    let agent_eligible = !options.link_shared && !options.promote_duplicates;
    // A file with syntax errors takes the local path, which reports per-line
    // diagnostics and fails before any key is loaded.
    if agent_eligible
        && agent_vault == AgentVaultState::Unlocked
        && !env_file_has_syntax_errors(&file, options.literal)?
    {
        require_linked_verification_unlock(context, store, target, &file, options)?;
        if let Some(report) = try_import_via_unlocked_agent(
            context, store, target, root, path, options, selection, output,
        )? {
            return Ok(report);
        }
    }
    let local =
        run_import(context, store, target, file, options, Some(agent_vault), |warnings, errors| {
            if selection.json { Ok(()) } else { write_import_diagnostics(output, warnings, errors) }
        });
    match local {
        Err(error)
            if error.is_keychain_interaction_required()
                && agent_eligible
                && agent_vault != AgentVaultState::Unlocked
                && probe_current_agent_vault(context, &target.project.id, IMPORT_ACTION)?
                    == AgentVaultState::Unlocked =>
        {
            // The vault was unlocked in the agent after the first probe.
            try_import_via_unlocked_agent(
                context, store, target, root, path, options, selection, output,
            )?
            .ok_or(error)
        }
        result => result,
    }
}

/// Parses the open file in place and rewinds it, so the caller can read it again.
fn env_file_has_syntax_errors(file: &fs::File, literal: bool) -> Result<bool, CliError> {
    let mut handle = file.try_clone()?;
    handle.rewind()?;
    let parsed = read_env_file(handle.try_clone()?, literal);
    handle.rewind()?;
    Ok(!parsed?.errors.is_empty())
}

/// Checks the Global Vault unlock before an agent import that must verify a
/// linked value for `--archive-if-matching`.
///
/// The local path makes the same status check, so both routes fail closed with
/// the same message and without a keychain read. The agent enforces it again
/// under its own lock.
fn require_linked_verification_unlock(
    context: &RuntimeContext,
    store: &Store,
    target: &WriteTarget,
    file: &fs::File,
    options: &EnvImportOptions,
) -> Result<(), CliError> {
    if options.overwrite || !matches!(options.archive, Some(ArchivePolicy::VerifySkipped)) {
        return Ok(());
    }
    let links =
        store.list_active_secret_links_by_profile(&target.project.id, &target.profile.id)?;
    if links.is_empty() {
        return Ok(());
    }
    let only = import_filter(&options.only)?;
    let exclude = import_filter(&options.exclude)?;
    let names = env_file_names(file, options.literal)?;
    // Filtered imports block the archive before any value is verified.
    if names.iter().any(|name| (!only.is_empty() && !only.contains(name)) || exclude.contains(name))
    {
        return Ok(());
    }
    for link in links.iter().filter(|link| names.contains(&link.link.local_name)) {
        let name = SecretName::new(link.link.local_name.as_str())
            .map_err(|_| invalid_secret_name_error("invalid linked secret name"))?;
        let secret = resolve_active_secret_in_profile(store, &target.profile, &name)?;
        if secret.project_id != target.project.id {
            return require_vault_unlocked(
                context,
                &secret.project_id,
                "the Global Vault",
                "accessing shared secrets",
            );
        }
    }
    Ok(())
}

/// Parses the open file's names in place and rewinds it.
fn env_file_names(file: &fs::File, literal: bool) -> Result<BTreeSet<String>, CliError> {
    let mut handle = file.try_clone()?;
    handle.rewind()?;
    let parsed = read_env_file(handle.try_clone()?, literal);
    handle.rewind()?;
    Ok(parsed?.entries.into_iter().map(|(name, _)| name).collect())
}

/// Reports the agent's fail-closed linked-value refusal with the local path's text.
fn shared_link_unlock_error(error: CliError) -> CliError {
    if error.locket_kind() == Some(LocketError::UnlockRequired)
        && error.to_string().ends_with(locket_agent::SHARED_LINK_UNLOCK_REQUIRED_MESSAGE)
    {
        return typed_cli_error(
            LocketError::UnlockRequired,
            locket_agent::SHARED_LINK_UNLOCK_REQUIRED_MESSAGE,
        );
    }
    error
}

fn agent_project_root(project_id: &str, root: Option<&Path>) -> Option<PathBuf> {
    if project_id.starts_with("lk_proj_shared_") {
        Some(PathBuf::new())
    } else {
        root.map(Path::to_path_buf)
    }
}

/// The live `ImportDotenv` grant request for `target`, bound to this process.
fn import_grant_request(
    target: &WriteTarget,
    confirm_dangerous: bool,
) -> Result<locket_agent::RequestGrantPayload, CliError> {
    let proc_binding = locket_platform::current_process_binding()?;
    Ok(locket_agent::RequestGrantPayload {
        project_id: target.project.id.clone(),
        profile_id: target.profile.id.clone(),
        policy_name: None,
        action: locket_agent::GrantAction::ImportDotenv,
        confirm_dangerous,
        ttl_seconds: 60,
        binding: locket_agent::GrantBinding::new(proc_binding.pid, proc_binding.process_start_time),
    })
}

/// Takes a batch-approved `ImportDotenv` grant for `target`, or requests a
/// short live one bound to this process.
fn request_import_grant(
    context: &RuntimeContext,
    target: &WriteTarget,
    confirm_dangerous: bool,
) -> Result<Option<(String, locket_agent::GrantBinding)>, CliError> {
    let grant_payload = import_grant_request(target, confirm_dangerous)?;
    let binding = grant_payload.binding.clone();
    if let Some(grant_id) = crate::commands::grant_batch::take_preissued(context, &grant_payload) {
        return Ok(Some((grant_id, binding)));
    }
    let grant: Value = crate::commands::exec::run::agent_invoke(
        context,
        locket_agent::AgentMethod::RequestGrant,
        &grant_payload,
        "request import grant",
    )?;
    Ok(grant["grant_id"].as_str().map(|grant_id| (grant_id.to_owned(), binding)))
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn try_import_via_unlocked_agent(
    context: &RuntimeContext,
    store: &Store,
    target: &WriteTarget,
    root: Option<&Path>,
    path: &Path,
    options: &EnvImportOptions,
    selection: &ImportSelectionArgs,
    output: &mut impl Write,
) -> Result<Option<ImportReport>, CliError> {
    let project_id = &target.project.id;
    let Some(project_root) = agent_project_root(project_id, root) else {
        return Ok(None);
    };

    let only = import_filter(&options.only)?;
    let exclude = import_filter(&options.exclude)?;
    let dangerous_confirmed = !target.profile.dangerous
        || !options.overwrite
        || profile_is_confirmed(&options.confirmed_profiles, &target.profile);
    let Some((grant_id, binding)) = request_import_grant(context, target, dangerous_confirmed)?
    else {
        return Ok(None);
    };
    let confirmation = options
        .confirmed_profiles
        .iter()
        .find(|name| name.trim_end() == target.profile.name)
        .map(|name| name.trim_end().to_owned());
    let source = source_arg_to_str(options.source);
    let verify_skipped = matches!(options.archive, Some(ArchivePolicy::VerifySkipped));
    let verify_written = options.archive.is_some();
    let request = locket_agent::ImportDotenvRequest {
        scope: locket_agent::MutationScope {
            store_path: context.store_path.clone(),
            project_root,
            project_id: project_id.clone(),
            profile_id: target.profile.id.clone(),
            grant_id: Some(grant_id),
            binding: Some(binding),
            allow_explicit_profile: true,
        },
        env_path: path.to_path_buf(),
        overwrite: options.overwrite,
        literal: options.literal,
        confirmation,
        target_confirmation: None,
        target_grant_id: None,
        dry_run: options.dry_run,
        link_to_shared: std::collections::BTreeMap::new(),
        promote_to_shared: std::collections::BTreeMap::new(),
        only: only.into_iter().collect(),
        exclude: exclude.into_iter().collect(),
        source: Some(source.to_owned()),
        verify_skipped,
        verify_written,
    };
    let response: locket_agent::ImportDotenvResponse = crate::commands::exec::run::agent_invoke(
        context,
        locket_agent::AgentMethod::ImportDotenv,
        &request,
        "import dotenv through unlocked agent",
    )
    .map_err(shared_link_unlock_error)?;
    let warnings: Vec<Diagnostic> = response
        .diagnostics
        .into_iter()
        .map(|diag| Diagnostic { line: diag.line, message: std::borrow::Cow::Owned(diag.message) })
        .collect();
    if !selection.json {
        write_import_diagnostics(output, &warnings, &[])?;
    }
    let imported_names: BTreeSet<String> = response.imported_names.into_iter().collect();
    let overwritten_names: BTreeSet<String> = response.overwritten_names.into_iter().collect();
    let skipped_names: BTreeSet<String> = response.skipped_names.into_iter().collect();
    let verified_matching_names: BTreeSet<String> =
        response.verified_matching_names.into_iter().collect();
    let unserved_names: BTreeSet<String> = response.unserved_names.into_iter().collect();
    let mut mismatched_names: BTreeSet<String> = response.mismatched_names.into_iter().collect();
    mismatched_names.extend(unserved_names.iter().cloned());
    let filtered_out_names: BTreeSet<String> = response.filtered_out_names.into_iter().collect();
    let mut env_names = BTreeSet::new();
    env_names.extend(imported_names.iter().cloned());
    env_names.extend(overwritten_names.iter().cloned());
    env_names.extend(skipped_names.iter().cloned());
    let mut profile_names =
        active_profile_secret_names(store, &target.project.id, &target.profile.id)?;
    if options.dry_run {
        profile_names.extend(imported_names.iter().cloned());
    }
    let missing_in_profile = env_names.difference(&profile_names).cloned().collect();
    let extra_in_profile = profile_names.difference(&env_names).cloned().collect();
    let duplicate_matches: Vec<CliDuplicateMatch> = response
        .duplicate_matches
        .into_iter()
        .map(|matched| CliDuplicateMatch {
            local_name: matched.local_name,
            match_kind: if matched.match_kind == "shared" { "shared" } else { "project" },
            matched_project_id: matched.matched_project_id,
            matched_project_name: matched.matched_project_name,
            matched_profile_name: matched.matched_profile_name,
            matched_secret_id: matched.matched_secret_id,
            matched_secret_name: matched.matched_secret_name,
            is_shared: matched.is_shared,
        })
        .collect();
    Ok(Some(ImportReport {
        project_id: target.project.id.clone(),
        project_name: target.project.name.clone(),
        profile: target.profile.name.clone(),
        source,
        dry_run: options.dry_run,
        imported: usize::try_from(response.imported).unwrap_or(imported_names.len()),
        overwritten: usize::try_from(response.overwritten).unwrap_or(overwritten_names.len()),
        skipped: usize::try_from(response.skipped).unwrap_or(skipped_names.len()),
        linked: usize::try_from(response.linked).unwrap_or(0),
        promoted: usize::try_from(response.promoted).unwrap_or(0),
        duplicate_matches,
        filtered_out: filtered_out_names.len(),
        invalid: 0,
        env_names,
        imported_names,
        overwritten_names,
        skipped_names,
        verified_matching: verified_matching_names.len(),
        verified_matching_names,
        mismatched_names,
        unserved_names,
        linked_names: BTreeSet::new(),
        promoted_names: BTreeSet::new(),
        filtered_out_names,
        missing_in_profile,
        extra_in_profile,
        warnings,
        delete_env: "kept",
        archive_scope_note: None,
        archive_consumer_warnings: Vec::new(),
        archive_advisory_warnings: Vec::new(),
        archive_advisory_summary: Vec::new(),
        archive_blocked_reason: None,
        archive_directory: None,
        archive_error: None,
        verify_policy: None,
        verify_policy_status: None,
        verify_policy_blocked_reason: None,
        verify_policy_exit_code: None,
        archive_without_verify: false,
        archive_despite_consumers: false,
        archived_to: None,
        metadata_only: true,
        profile_name_count: profile_names.len(),
        values_compared: None,
    }))
}

fn import_project_root(
    context: &RuntimeContext,
    store: &Store,
    target: &WriteTarget,
    selector: Option<&str>,
) -> Result<Option<PathBuf>, CliError> {
    let roots = trusted_project_configs(store, &target.project.id)?;
    let selected_path = selector
        .and_then(|selector| absolutize(&context.cwd, Path::new(selector)).canonicalize().ok());
    let cwd = context.cwd.canonicalize().ok();
    let selected = roots
        .iter()
        .find(|resolved| selected_path.as_ref() == Some(&resolved.root))
        .or_else(|| {
            roots
                .iter()
                .filter(|resolved| cwd.as_ref().is_some_and(|cwd| cwd.starts_with(&resolved.root)))
                .max_by_key(|resolved| resolved.root.components().count())
        })
        .or_else(|| roots.first());
    Ok(selected.map(|resolved| resolved.root.clone()))
}

fn refresh_import_project_files(
    context: &RuntimeContext,
    root: Option<&Path>,
) -> Result<(), CliError> {
    if let Some(root) = root {
        let root_context = RuntimeContext { cwd: root.to_owned(), ..context.clone() };
        refresh_example_for_project_if_enabled(&root_context);
        ensure_gitignore(&root_context.cwd)?;
    }
    Ok(())
}

#[allow(clippy::too_many_arguments, clippy::too_many_lines)]
fn finalize_archive_action(
    context: &RuntimeContext,
    store: &mut Store,
    target: &WriteTarget,
    report: &mut ImportReport,
    policy: ArchivePolicy,
    archive_source: Option<(fs::File, fs::Metadata)>,
    destination: &Path,
    path: &Path,
    root: Option<&Path>,
    verify_policy: Option<(&str, ChildLimit)>,
    archive_without_verify: bool,
    archive_despite_consumers: bool,
    pre_move: Option<PreMoveGate<'_>>,
    in_run_directory: bool,
) -> Result<(), CliError> {
    report.set_consumer_warnings(consumers::filter_ignored_archive_warnings(
        root,
        detect_archive_consumers(path, root, &report.env_names),
    ));
    report.archive_directory = Some(destination.display().to_string());
    report.archive_blocked_reason = report.archive_blocker(policy, archive_despite_consumers);
    // Reported and recorded only when the flag is what let the archive go ahead.
    report.archive_despite_consumers = archive_despite_consumers
        && !report.archive_consumer_warnings.is_empty()
        && report.archive_blocked_reason.is_none();
    if !report.dry_run && report.archive_blocked_reason.is_some() {
        return Ok(());
    }
    let mut prepare_archive = || {
        let directory = validate_archive_directory(destination)?;
        report.archive_directory = Some(directory.display().to_string());
        input_parent(path)?;
        let relative = archive_relative_path(path, root);
        if report.dry_run || verify_policy.is_some() {
            let sample = directory.join("00000000-000000");
            let run = if in_run_directory { &directory } else { &sample };
            require_archive_run_git_ignore(run, &relative)?;
        }
        Ok::<_, CliError>((directory, relative))
    };
    let prepared = prepare_archive();
    let Some((file, original)) = archive_source else {
        if let Err(error) = prepared {
            report.block_archive(&error);
        }
        if let Some((name, limit)) = verify_policy {
            let verification = ArchiveVerification { context, store, name, limit };
            report.verify_policy = Some(name.to_owned());
            report.verify_policy_status = Some(match verification.preview(root, target) {
                Ok(()) => "would-run",
                Err(error) => {
                    report.verify_policy_blocked_reason =
                        Some(classify_verify_policy_blocked_reason(&error));
                    report.block_archive(&error);
                    "blocked"
                }
            });
        }
        if report.archive_blocked_reason.is_none() {
            report.delete_env = "would-archive";
            report.archive_scope_note = Some(
                "review framework and dotenv loaders such as dotenv/config, Vite, Next.js, and Prisma before archiving, and run your application through locket run <policy>"
                    .to_owned(),
            );
        }
        return Ok(());
    };

    let archive_failure = |error| {
        metadata_invalid_error(format!(
            "Import succeeded. Could not archive the dotenv source ({error})."
        ))
    };
    let (directory, relative) = prepared.map_err(archive_failure)?;
    let verified_policy_name = verify_policy.map(|(name, _)| name.to_owned());
    if let Some((name, limit)) = verify_policy {
        let verification = ArchiveVerification { context, store, name, limit };
        report.verify_policy = Some(name.to_owned());
        match verification.run(root, target) {
            Ok(run) if run.verified => report.verify_policy_status = Some("passed"),
            Ok(run) => {
                let status = run.status;
                report.verify_policy_status = Some("failed");
                report.verify_policy_exit_code =
                    status.code().and_then(|code| u8::try_from(code).ok());
                return Err(child_exit_error(status));
            }
            Err(VerificationPolicyError::TimedOut(error)) => {
                report.delete_env = "kept";
                report.verify_policy_status = Some("timed-out");
                return Err(error);
            }
            Err(
                VerificationPolicyError::Failed(error)
                | VerificationPolicyError::Interrupted(error),
            ) => {
                report.verify_policy_status = Some("failed");
                return Err(error);
            }
        }
    }
    // The caller's conditions, re-checked now rather than when it planned.
    if let Some(reason) = pre_move.and_then(|gate| gate(store)) {
        report.archive_blocked_reason = Some(reason);
        return Ok(());
    }
    // An archive is two ENV_ARCHIVE rows sharing one operation id. The rows'
    // writer is acquired first, then a PENDING row is appended before
    // anything moves. The source is then copied into the archive and removed,
    // and only then is the SUCCESS row appended. A copy that fails, or a
    // source that changed or cannot be removed, keeps the source, deletes the
    // copy, and ends the operation with a FAILED rollback row instead. A
    // PENDING row without a later row (Locket stopped in between) records no
    // archive, so a SUCCESS row never stands while the source remains.
    let mut audit =
        EnvArchiveAudit::prepare(context, store, target, root).map_err(archive_failure)?;
    let Ok(operation_id) = locket_core::id::ArchiveOperationId::generate() else {
        audit.release(context);
        return Err(archive_failure(metadata_invalid_error("archive id generation failed")));
    };
    let operation_id = operation_id.into_string();
    // The copy's path is fixed before anything moves, so the PENDING row can
    // say where a moved source is. Directories this archive creates for it
    // are removed again if the archive does not stand.
    let (staged, created) = match archive_destination(&directory, in_run_directory, &relative) {
        Ok(staged) => staged,
        Err(error) => {
            audit.release(context);
            return Err(archive_failure(metadata_invalid_error(format!(
                "the archive destination could not be prepared, so the file was not moved: {error}"
            ))));
        }
    };
    let staged_path = staged.display().to_string();
    let archive = EnvArchiveRecord {
        source_file: path.file_name().and_then(OsStr::to_str).unwrap_or(".env"),
        verified_policy: verified_policy_name.as_deref(),
        archive_without_verify,
        archive_despite_consumers: report.archive_despite_consumers,
        operation_id: &operation_id,
        archive_path: &staged_path,
    };
    if let Err(error) =
        audit.record(context, store, target, &archive, locket_agent::EnvArchiveOutcome::Pending)
    {
        audit.release(context);
        remove_created_directories(&created);
        return Err(archive_failure(metadata_invalid_error(format!(
            "the ENV_ARCHIVE audit row could not be written, so the file was not moved: {error}"
        ))));
    }
    #[cfg(test)]
    if archive_test_seam::stop_after_pending(path) {
        // Simulates Locket stopping right after the PENDING row.
        return Err(archive_failure(metadata_invalid_error("stopped after the PENDING row")));
    }
    let rolled_back = |audit: &mut EnvArchiveAudit, store: &mut Store, outcome, error: CliError| {
        remove_created_directories(&created);
        let rollback = audit.record(context, store, target, &archive, outcome);
        audit.release(context);
        let recorded = match rollback {
            Ok(()) => "a FAILED rollback row ends its ENV_ARCHIVE operation".to_owned(),
            Err(rollback) => format!(
                "its ENV_ARCHIVE operation stays PENDING, which records no archive, because the FAILED rollback row could not be written: {rollback}"
            ),
        };
        archive_failure(metadata_invalid_error(format!(
            "{} was not archived and is still in place ({error}); {recorded}",
            path.display()
        )))
    };
    if let Err(error) = stage_env_archive(path, file, &original, &staged) {
        return Err(rolled_back(
            &mut audit,
            store,
            locket_agent::EnvArchiveOutcome::RolledBackCopyFailed,
            error,
        ));
    }
    #[cfg(test)]
    archive_test_seam::after_row(path);
    // The PENDING append may have taken an agent round trip: re-check the
    // source so an edit made meanwhile is never deleted with only the old
    // copy kept.
    if let Err((outcome, error)) = remove_archived_source(path, &original) {
        let _ignored = fs::remove_file(&staged);
        return Err(rolled_back(&mut audit, store, outcome, error));
    }
    let recorded =
        audit.record(context, store, target, &archive, locket_agent::EnvArchiveOutcome::Archived);
    audit.release(context);
    #[cfg(test)]
    let recorded = recorded.and_then(|()| {
        if archive_test_seam::lose_terminal_reply() {
            // Simulates a reply lost after the SUCCESS row was committed.
            return Err(metadata_invalid_error("fixture lost reply"));
        }
        Ok(())
    });
    // An error may be a lost reply after the row was committed: the audit log
    // decides, as it does for a run's audit row.
    let recorded = recorded.or_else(|error| {
        match store.audit_operation_state(&target.project.id, "ENV_ARCHIVE", &operation_id) {
            Ok(locket_store::AuditOperationState::Succeeded) => Ok(()),
            _ => Err(error),
        }
    });
    if let Err(error) = recorded {
        // The operation stays PENDING, which records no archive: put the
        // source back so the file system agrees.
        let restored = restore_archived_source(&staged, path, &original);
        return Err(archive_failure(metadata_invalid_error(match restored {
            Ok(()) => {
                let _ignored = fs::remove_file(&staged);
                remove_created_directories(&created);
                format!(
                    "{} was not archived and is back in place: the ENV_ARCHIVE SUCCESS row could not be written ({error}); its operation stays PENDING, which records no archive",
                    path.display()
                )
            }
            Err(restore) => format!(
                "{} was moved to {} but the ENV_ARCHIVE SUCCESS row could not be written ({error}) and the file could not be put back ({restore}); its operation stays PENDING, which records no archive. Move {} back to {} by hand; `locket doctor` lists archives left PENDING",
                path.display(),
                staged.display(),
                staged.display(),
                path.display()
            ),
        })));
    }
    report.delete_env = "archived";
    report.archived_to = Some(staged.display().to_string());
    Ok(())
}

/// Puts an archived source back after its `SUCCESS` row failed, without
/// replacing a file created at `path` meanwhile.
///
/// The copy goes to a sibling temporary file that is synced and then
/// hard-linked into place, so `path` either appears whole or not at all. The
/// temporary name is not an env file name, and it is removed either way.
fn restore_archived_source(staged: &Path, path: &Path, original: &fs::Metadata) -> io::Result<()> {
    let (directory, _) = input_parent(path).map_err(io::Error::other)?;
    let mut builder = tempfile::Builder::new();
    builder.prefix(".locket-restore-").suffix(".tmp").rand_bytes(12);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        builder.permissions(fs::Permissions::from_mode(original.permissions().mode() & 0o777));
    }
    #[cfg(not(unix))]
    let _ = original;
    let mut restored = builder.tempfile_in(directory)?;
    io::copy(&mut fs::File::open(staged)?, restored.as_file_mut())?;
    #[cfg(test)]
    if archive_test_seam::fail_restore() {
        return Err(io::Error::other("fixture restore failure"));
    }
    restored.as_file().sync_all()?;
    fs::hard_link(restored.path(), path)?;
    drop(restored);
    #[cfg(unix)]
    fs::File::open(directory)?.sync_all()?;
    Ok(())
}

/// Removes the copied dotenv source, unless it changed since it was copied.
/// On failure, names the rollback outcome.
fn remove_archived_source(
    path: &Path,
    original: &fs::Metadata,
) -> Result<(), (locket_agent::EnvArchiveOutcome, CliError)> {
    use locket_agent::EnvArchiveOutcome::{RolledBackSourceChanged, RolledBackUnlinkFailed};
    let unchanged = fs::symlink_metadata(path)
        .and_then(|current| same_archive_source(original, &current))
        .unwrap_or(false);
    if !unchanged {
        return Err((
            RolledBackSourceChanged,
            metadata_invalid_error("dotenv source changed during import"),
        ));
    }
    fs::remove_file(path).map_err(|error| (RolledBackUnlinkFailed, CliError::from(error)))
}

/// Test hooks on the archiving thread: one between the copy into the
/// archive and the removal of the source, and one that stops the archive
/// right after its `PENDING` row, as a crash would.
#[cfg(test)]
pub mod archive_test_seam {
    use std::cell::{Cell, RefCell};
    use std::path::Path;

    type Hook = Box<dyn FnOnce(&Path)>;

    thread_local! {
        static AFTER_ROW: RefCell<Option<Hook>> = RefCell::new(None);
        static STOP_AFTER_PENDING: Cell<bool> = const { Cell::new(false) };
        static FAIL_RESTORE: Cell<bool> = const { Cell::new(false) };
        static LOSE_TERMINAL_REPLY: Cell<bool> = const { Cell::new(false) };
        static STAMP: RefCell<Option<String>> = const { RefCell::new(None) };
    }

    /// Names this thread's archive timestamp directories `stamp` instead of
    /// the current time.
    #[cfg(unix)]
    pub fn set_stamp(stamp: &str) {
        STAMP.with(|slot| *slot.borrow_mut() = Some(stamp.to_owned()));
    }

    pub(super) fn stamp() -> Option<String> {
        STAMP.with(|slot| slot.borrow().clone())
    }

    /// Turns the next committed `SUCCESS` row's reply into an error, as a
    /// reply lost after the commit would.
    #[cfg(unix)]
    pub fn set_lose_terminal_reply() {
        LOSE_TERMINAL_REPLY.with(|lose| lose.set(true));
    }

    pub(super) fn lose_terminal_reply() -> bool {
        LOSE_TERMINAL_REPLY.with(|lose| lose.replace(false))
    }

    /// Fails the next restore of an archived source after its copy.
    #[cfg(unix)]
    pub fn set_fail_restore() {
        FAIL_RESTORE.with(|fail| fail.set(true));
    }

    pub(super) fn fail_restore() -> bool {
        FAIL_RESTORE.with(|fail| fail.replace(false))
    }

    /// Runs `hook` with the source path after the next archive copy, before
    /// the source is removed.
    #[cfg(unix)]
    pub fn set_after_row(hook: impl FnOnce(&Path) + 'static) {
        AFTER_ROW.with(|slot| *slot.borrow_mut() = Some(Box::new(hook)));
    }

    /// Stops the next archive right after its `PENDING` row.
    #[cfg(unix)]
    pub fn set_stop_after_pending() {
        STOP_AFTER_PENDING.with(|stop| stop.set(true));
    }

    pub(super) fn after_row(path: &Path) {
        if let Some(hook) = AFTER_ROW.with(|slot| slot.borrow_mut().take()) {
            hook(path);
        }
    }

    pub(super) fn stop_after_pending(_path: &Path) -> bool {
        STOP_AFTER_PENDING.with(|stop| stop.replace(false))
    }
}

struct EnvArchiveRecord<'a> {
    source_file: &'a str,
    verified_policy: Option<&'a str>,
    archive_without_verify: bool,
    /// Archived knowingly despite unignored consumer warnings.
    archive_despite_consumers: bool,
    operation_id: &'a str,
    /// Where the source is copied, recorded before it moves.
    archive_path: &'a str,
}

/// Writer for the `ENV_ARCHIVE` rows of one archive, acquired before the
/// source is touched.
///
/// When the agent holds the vault unlocked, the agent builds and appends each
/// row under one import grant taken up front, so the OS keychain is never
/// read. After the `PENDING` row the agent holds that grant for exactly one
/// terminal row (`SUCCESS` or a rollback) of the same archive;
/// [`Self::release`] revokes whatever is left. Otherwise the audit key is
/// loaded locally. Failing to acquire either refuses the archive.
enum EnvArchiveAudit {
    Agent { project_root: PathBuf, grant: Option<(String, locket_agent::GrantBinding)> },
    Local(Zeroizing<KeyBytes>),
}

impl EnvArchiveAudit {
    fn prepare(
        context: &RuntimeContext,
        store: &Store,
        target: &WriteTarget,
        root: Option<&Path>,
    ) -> Result<Self, CliError> {
        if probe_current_agent_vault(context, &target.project.id, "archive an env file")?
            == AgentVaultState::Unlocked
        {
            let project_root = agent_project_root(&target.project.id, root).ok_or_else(|| {
                metadata_invalid_error("archive audit requires a trusted project root")
            })?;
            // Recording an audit row is not a dangerous write, so no profile confirmation applies.
            let grant = request_import_grant(context, target, true)?
                .ok_or_else(|| metadata_invalid_error("agent returned no import grant"))?;
            return Ok(Self::Agent { project_root, grant: Some(grant) });
        }
        Ok(Self::Local(load_project_key(context, store, &target.project.id, KeyPurpose::Audit)?))
    }

    fn record(
        &mut self,
        context: &RuntimeContext,
        store: &mut Store,
        target: &WriteTarget,
        archive: &EnvArchiveRecord<'_>,
        outcome: locket_agent::EnvArchiveOutcome,
    ) -> Result<(), CliError> {
        match self {
            Self::Agent { project_root, grant } => {
                let Some((grant_id, binding)) = grant.clone() else {
                    return Err(metadata_invalid_error("no import grant left for the archive row"));
                };
                // The terminal row spends the grant; the PENDING row leaves it held.
                if outcome != locket_agent::EnvArchiveOutcome::Pending {
                    *grant = None;
                }
                let request = locket_agent::RecordEnvArchiveRequest {
                    scope: locket_agent::MutationScope {
                        store_path: context.store_path.clone(),
                        project_root: project_root.clone(),
                        project_id: target.project.id.clone(),
                        profile_id: target.profile.id.clone(),
                        grant_id: Some(grant_id),
                        binding: Some(binding),
                        allow_explicit_profile: true,
                    },
                    source_file: archive.source_file.to_owned(),
                    verified_policy: archive.verified_policy.map(str::to_owned),
                    archive_without_verify: archive.archive_without_verify,
                    archive_despite_consumers: archive.archive_despite_consumers,
                    outcome,
                    operation_id: archive.operation_id.to_owned(),
                    archive_path: Some(archive.archive_path.to_owned()),
                };
                let _: locket_agent::RecordEnvArchiveResponse =
                    crate::commands::exec::run::agent_invoke(
                        context,
                        locket_agent::AgentMethod::RecordEnvArchive,
                        &request,
                        "record dotenv archive through unlocked agent",
                    )?;
            }
            Self::Local(audit_key) => {
                let metadata = locket_agent::EnvArchiveFields {
                    profile_id: &target.profile.id,
                    profile_name: &target.profile.name,
                    source_file: archive.source_file,
                    verified_policy: archive.verified_policy,
                    archive_without_verify: archive.archive_without_verify,
                    archive_despite_consumers: archive.archive_despite_consumers,
                    outcome,
                    operation_id: archive.operation_id,
                    archive_path: Some(archive.archive_path),
                }
                .metadata_json();
                let audit = AuditWrite {
                    project_id: &target.project.id,
                    profile_id: Some(&target.profile.id),
                    action: "ENV_ARCHIVE",
                    status: outcome.status(),
                    secret_name: None,
                    command: Some("import"),
                    metadata_json: &metadata,
                    timestamp: now_unix_nanos()?,
                };
                store.append_audit_phase(audit_key.as_ref(), &audit, archive.operation_id)?;
            }
        }
        Ok(())
    }

    /// Revokes the agent grant if the archive left it live or held.
    fn release(&mut self, context: &RuntimeContext) {
        if let Self::Agent { grant, .. } = self
            && let Some((grant_id, _)) = grant.take()
        {
            crate::commands::exec::run::revoke_agent_grant(context, &grant_id);
        }
    }
}

fn classify_verify_policy_blocked_reason(error: &CliError) -> String {
    let message = error.to_string();
    if message.contains("needs local approval") {
        return "needs approval".to_owned();
    }
    match error.exit_code() {
        code if code == LocketError::PolicyNotFound.exit_code() => "policy not found".to_owned(),
        code if code == LocketError::ProfileNotFound.exit_code() => "profile not found".to_owned(),
        code if code == LocketError::UnlockRequired.exit_code() => "vault locked".to_owned(),
        code if code == LocketError::AgentUnavailable.exit_code() => "agent unavailable".to_owned(),
        _ => message,
    }
}

struct ArchiveVerification<'a> {
    context: &'a RuntimeContext,
    store: &'a Store,
    name: &'a str,
    limit: ChildLimit,
}

impl ArchiveVerification<'_> {
    fn resolve(
        &self,
        root: Option<&Path>,
        project_id: &str,
    ) -> Result<(ResolvedProject, PathBuf), CliError> {
        let Some(root) = root else {
            return Err(metadata_invalid_error(
                "--verify-policy requires a trusted locket.toml for the import target",
            ));
        };
        let project = resolve_project(root)?
            .filter(|project| {
                project.root == root && project.config.project_id.as_str() == project_id
            })
            .ok_or_else(|| {
                metadata_invalid_error(
                    "--verify-policy could not load the import target's locket.toml",
                )
            })?;
        let cwd = if resolve_project(&self.context.cwd)
            .is_ok_and(|current| current.is_some_and(|current| current.root == project.root))
        {
            self.context.cwd.canonicalize()?
        } else {
            project.root.clone()
        };
        Ok((project, cwd))
    }

    /// The profile the approved policy runs under, from the same project and
    /// working directory as [`Self::run`].
    fn policy_profile(
        &self,
        root: Option<&Path>,
        project_id: &str,
    ) -> Result<ProfileRecord, CliError> {
        let (project, cwd) = self.resolve(root, project_id)?;
        let source = require_approved_policy_source(self.store, &project, self.name)?;
        let effective = effective_command_policy(&source.document, &project, self.name, &cwd)?;
        effective_policy_profile(self.store, &project, &effective)
    }

    /// Refuses a policy that runs under another profile than the import's
    /// target: its run says nothing about the values the archive would drop.
    fn require_target_profile(
        &self,
        root: Option<&Path>,
        target: &WriteTarget,
    ) -> Result<(), CliError> {
        match self.policy_profile(root, &target.project.id) {
            Ok(profile) if profile.id != target.profile.id => Err(metadata_invalid_error(format!(
                "--verify-policy {} runs under profile '{}', not the import's target profile '{}'; verify with a policy that runs under '{}'",
                self.name, profile.name, target.profile.name, target.profile.name
            ))),
            // Other failures are reported where the policy is previewed or run.
            _ => Ok(()),
        }
    }

    fn preview(&self, root: Option<&Path>, target: &WriteTarget) -> Result<(), CliError> {
        self.policy_profile(root, &target.project.id)?;
        self.require_target_profile(root, target)
    }

    fn run(
        self,
        root: Option<&Path>,
        target: &WriteTarget,
    ) -> Result<crate::commands::exec::run::VerificationRun, VerificationPolicyError> {
        self.require_target_profile(root, target).map_err(VerificationPolicyError::Failed)?;
        let (project, cwd) =
            self.resolve(root, &target.project.id).map_err(VerificationPolicyError::Failed)?;
        let run_context = RuntimeContext { cwd, ..self.context.clone() };
        run_verification_policy(&run_context, &project, self.name, self.limit)
    }
}

/// `--verify-for` verifies a long-running policy by uptime; otherwise the
/// policy must finish within `--verify-timeout`.
fn verification_limit(selection: &ImportSelectionArgs) -> ChildLimit {
    selection.verify_for.map_or_else(
        || ChildLimit::Timeout(Duration::from_secs(selection.verify_timeout)),
        ChildLimit::VerifyFor,
    )
}

fn write_import_diagnostics(
    output: &mut impl Write,
    warnings: &[Diagnostic],
    errors: &[Diagnostic],
) -> Result<(), CliError> {
    write_warnings(output, warnings)?;
    if !errors.is_empty() {
        writeln!(output, "imported: 0")?;
        writeln!(output, "invalid: {}", errors.len())?;
        writeln!(output, "delete_env: kept")?;
        writeln!(output, "metadata_only: yes")?;
    }
    Ok(())
}

/// The dry-run line saying whether skipped names were compared by value.
fn write_values_compared(output: &mut impl Write, compared: Option<bool>) -> Result<(), CliError> {
    match compared {
        Some(true) => writeln!(output, "values_compared: yes")?,
        Some(false) => {
            writeln!(output, "values_compared: no")?;
            writeln!(
                output,
                "note: skipped names were not compared with the vault; use `locket parity --against`"
            )?;
        }
        None => {}
    }
    Ok(())
}

fn write_import_report(
    context: &RuntimeContext,
    output: &mut impl Write,
    selection: &ImportSelectionArgs,
    path: &Path,
    report: &ImportReport,
) -> Result<(), CliError> {
    let prefix = if selection.dry_run { "would_" } else { "" };
    let (import, overwrite, skip) = if selection.dry_run {
        ("import", "overwrite", "skip")
    } else {
        ("imported", "overwritten", "skipped")
    };
    writeln!(output, "{prefix}{import}: {}", report.imported)?;
    writeln!(output, "{prefix}{overwrite}: {}", report.overwritten)?;
    writeln!(output, "{prefix}{skip}: {}", report.skipped)?;
    if selection.link_shared || report.linked > 0 {
        let label = if selection.dry_run { "would_link" } else { "linked" };
        writeln!(output, "{label}: {}", report.linked)?;
    }
    if selection.promote_duplicates || report.promoted > 0 {
        let label = if selection.dry_run { "would_promote" } else { "promoted" };
        writeln!(output, "{label}: {}", report.promoted)?;
    }
    if !report.duplicate_matches.is_empty() {
        writeln!(output, "duplicate_matches: {}", report.duplicate_matches.len())?;
        for matched in &report.duplicate_matches {
            writeln!(
                output,
                "  match {} == {} / {} / {} ({})",
                matched.local_name,
                matched.matched_project_name,
                matched.matched_profile_name,
                matched.matched_secret_name,
                matched.match_kind,
            )?;
        }
    }
    if !selection.only.is_empty() || !selection.exclude.is_empty() {
        writeln!(output, "filtered_out: {}", report.filtered_out)?;
        writeln!(output, "filtered_out_names: {}", format_name_set(&report.filtered_out_names))?;
    }
    writeln!(output, "invalid: 0")?;
    writeln!(output, "profile: {}", report.profile)?;
    writeln!(output, "source: {}", report.source)?;
    writeln!(output, "env_names: {}", report.env_names.len())?;
    writeln!(output, "profile_names: {}", report.profile_name_count)?;
    writeln!(output, "skipped_names: {}", format_name_set(&report.skipped_names))?;
    write_values_compared(output, report.values_compared)?;
    if report.verified_matching > 0 || !report.mismatched_names.is_empty() {
        writeln!(output, "verified_matching: {}", report.verified_matching)?;
    }
    if !report.mismatched_names.is_empty() {
        writeln!(output, "mismatched_names: {}", format_name_set(&report.mismatched_names))?;
    }
    writeln!(output, "missing_in_profile: {}", format_name_set(&report.missing_in_profile))?;
    writeln!(output, "extra_in_profile: {}", format_name_set(&report.extra_in_profile))?;
    if selection.archive.is_none()
        && !selection.keep
        && !selection.dry_run
        && report.completed_cleanly()
    {
        write_env_delete_prompt(output, path, context.confirmation_reader.as_ref())?;
    } else {
        writeln!(output, "delete_env: {}", report.delete_env)?;
        if let Some(note) = &report.archive_scope_note {
            writeln!(output, "archive_scope: {note}")?;
        }
        for warning in &report.archive_consumer_warnings {
            writeln!(output, "archive_warning: {warning}")?;
        }
        for summary in &report.archive_advisory_summary {
            writeln!(output, "archive_advisory: {}", summary.message)?;
        }
        if let Some(reason) = &report.archive_blocked_reason {
            writeln!(output, "archive_blocked: {reason}")?;
        }
        if let Some(directory) = &report.archive_directory {
            writeln!(output, "archive_directory: {directory}")?;
        }
        if let (Some(name), Some(status)) = (&report.verify_policy, report.verify_policy_status) {
            writeln!(output, "verify_policy: {name} ({status})")?;
        }
        if let Some(reason) = &report.verify_policy_blocked_reason {
            writeln!(output, "verify_policy_blocked_reason: {reason}")?;
        }
        if let Some(error) = &report.archive_error {
            writeln!(output, "archive_error: {error}")?;
        }
        if report.archive_without_verify {
            writeln!(output, "archive_without_verify: yes")?;
        }
        if report.archive_despite_consumers {
            writeln!(output, "archive_despite_consumers: yes")?;
        }
        if let Some(archived_to) = &report.archived_to {
            writeln!(output, "archived_to: {archived_to}")?;
        }
    }
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

#[derive(Serialize)]
#[allow(clippy::struct_excessive_bools, reason = "Flat, metadata-only JSON report")]
struct ImportReport {
    project_id: String,
    project_name: String,
    profile: String,
    source: &'static str,
    dry_run: bool,
    imported: usize,
    overwritten: usize,
    skipped: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    linked: usize,
    #[serde(skip_serializing_if = "is_zero_usize")]
    promoted: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    duplicate_matches: Vec<CliDuplicateMatch>,
    filtered_out: usize,
    invalid: usize,
    env_names: BTreeSet<String>,
    imported_names: BTreeSet<String>,
    overwritten_names: BTreeSet<String>,
    skipped_names: BTreeSet<String>,
    #[serde(skip_serializing_if = "is_zero_usize")]
    verified_matching: usize,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    verified_matching_names: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    mismatched_names: BTreeSet<String>,
    /// Imported, overwritten, or linked names whose value runtime would not
    /// serve: a higher-precedence source shadows it, the link target holds
    /// another value, or the row has expired. They are also in
    /// `mismatched_names`.
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    unserved_names: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    linked_names: BTreeSet<String>,
    #[serde(skip_serializing_if = "BTreeSet::is_empty")]
    promoted_names: BTreeSet<String>,
    filtered_out_names: BTreeSet<String>,
    missing_in_profile: BTreeSet<String>,
    extra_in_profile: BTreeSet<String>,
    warnings: Vec<Diagnostic>,
    delete_env: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_scope_note: Option<String>,
    /// Blocking consumer warnings: each keeps the file unless it is listed
    /// under `[import] ignore_warnings` or `--archive-despite-consumers` is given.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    archive_consumer_warnings: Vec<String>,
    /// Advisory consumer notes: loaders that tolerate a missing file and
    /// dependency-only notes. Reported, never blocking.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    archive_advisory_warnings: Vec<String>,
    /// The advisory notes folded into one entry per kind, with a count and
    /// one example; text output prints these.
    #[serde(skip_serializing_if = "Vec::is_empty")]
    archive_advisory_summary: Vec<AdvisorySummary>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_blocked_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_directory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    archive_error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_policy: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_policy_status: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_policy_blocked_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verify_policy_exit_code: Option<u8>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    archive_without_verify: bool,
    /// The archive went ahead past unignored consumer warnings.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    archive_despite_consumers: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    archived_to: Option<String>,
    metadata_only: bool,
    #[serde(skip)]
    profile_name_count: usize,
    /// Dry runs only: whether every skipped name's value was compared with
    /// the vault (`--archive-if-matching` with the vault reachable), or
    /// nothing was skipped. `false` means the skipped names were matched by
    /// name only; `locket parity --against` compares them.
    #[serde(skip_serializing_if = "Option::is_none")]
    values_compared: Option<bool>,
}

impl ImportReport {
    /// Splits unignored consumer warnings into the blocking and advisory lists.
    fn set_consumer_warnings(&mut self, warnings: Vec<ConsumerWarning>) {
        let (blocking, advisory): (Vec<_>, Vec<_>) =
            warnings.into_iter().partition(ConsumerWarning::is_blocking);
        self.archive_consumer_warnings = blocking.into_iter().map(|w| w.message).collect();
        self.archive_advisory_summary = summarize_advisories(&advisory);
        self.archive_advisory_warnings = advisory.into_iter().map(|w| w.message).collect();
    }

    fn block_archive(&mut self, error: &CliError) {
        self.archive_blocked_reason = Some(
            self.archive_blocked_reason
                .as_deref()
                .map_or_else(|| error.to_string(), |reason| format!("{reason}. {error}")),
        );
    }

    const fn completed_cleanly(&self) -> bool {
        self.filtered_out == 0
            && self.skipped == 0
            && self.imported + self.overwritten + self.linked + self.promoted > 0
    }

    /// Why the archive must keep the file: a value check, then any other file
    /// that may still read it, unless the user archives despite consumers.
    fn archive_blocker(&self, policy: ArchivePolicy, despite_consumers: bool) -> Option<String> {
        self.value_blocker(policy).or_else(|| {
            (!despite_consumers && !self.archive_consumer_warnings.is_empty()).then(|| {
                format!(
                    "archive warnings: {}; fix them, list each reviewed file under `[import] ignore_warnings` in locket.toml, or pass --archive-despite-consumers to archive anyway",
                    self.archive_consumer_warnings.join("; ")
                )
            })
        })
    }

    fn value_blocker(&self, policy: ArchivePolicy) -> Option<String> {
        if self.filtered_out > 0 {
            return Some(
                "filtered keys exist; archive requires importing all keys in the file".to_owned(),
            );
        }
        if self.env_names.is_empty() {
            return Some("no keys to import".to_owned());
        }
        // Every name must resolve at runtime to the file's value, written or not.
        if !self.unserved_names.is_empty() {
            return Some(format!(
                "imported or linked keys would not resolve to the file's values at runtime (a higher-precedence source shadows them, the linked value differs, or they have expired): {}",
                self.unserved_names.iter().map(String::as_str).collect::<Vec<_>>().join(", "),
            ));
        }
        if self.skipped == 0 {
            return None;
        }
        match policy {
            ArchivePolicy::CompleteImport => Some(
                "skipped keys exist; pass --archive-if-matching to verify skipped values against the vault and archive, or --overwrite to replace them".to_owned(),
            ),
            ArchivePolicy::VerifySkipped if !self.mismatched_names.is_empty() => Some(format!(
                "skipped keys differ from the vault: {}",
                self.mismatched_names.iter().map(String::as_str).collect::<Vec<_>>().join(", "),
            )),
            ArchivePolicy::VerifySkipped if self.verified_matching != self.skipped => {
                Some("some skipped keys could not be verified against the vault".to_owned())
            }
            ArchivePolicy::VerifySkipped => None,
        }
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[allow(clippy::too_many_lines)]
fn run_import(
    context: &RuntimeContext,
    store: &mut Store,
    target: &WriteTarget,
    file: fs::File,
    options: &EnvImportOptions,
    agent_vault: Option<AgentVaultState>,
    diagnostics: impl FnOnce(&[Diagnostic], &[Diagnostic]) -> Result<(), CliError>,
) -> Result<ImportReport, CliError> {
    let only = import_filter(&options.only)?;
    let exclude = import_filter(&options.exclude)?;
    let ParsedEnvFile { entries, warnings, errors } = read_env_file(file, options.literal)?;
    if !errors.is_empty() {
        drop(entries);
        diagnostics(&warnings, &errors)?;
        return Err(metadata_invalid_error(
            errors
                .iter()
                .map(|error| format!("line {}: {}", error.line, error.message))
                .collect::<Vec<_>>()
                .join("; "),
        ));
    }

    let mut filtered_out_names = BTreeSet::new();
    let mut values = Vec::new();
    for (name, value) in entries {
        if (!only.is_empty() && !only.contains(&name)) || exclude.contains(&name) {
            filtered_out_names.insert(name);
        } else {
            values.push((name, value));
        }
    }
    diagnostics(&warnings, &errors)?;

    let source = source_arg_to_str(options.source);
    let env_names: BTreeSet<String> = values.iter().map(|(name, _)| name.clone()).collect();
    // Plan from the same pre-write snapshot for both reports. Real imports keep
    // the plan and its writes in a single transaction.
    let plan_and_apply = |store: &mut Store| {
        let mut planner = ImportPlanner::load(context, store, target, source, options)?;
        let mut profile_names =
            active_profile_secret_names(store, &target.project.id, &target.profile.id)?;
        let mut plan = planner.plan(store, &values)?;
        let verify_skipped = matches!(options.archive, Some(ArchivePolicy::VerifySkipped))
            && filtered_out_names.is_empty();
        let verify_written = options.archive.is_some() && filtered_out_names.is_empty();
        let counts = planner.summarize(
            context,
            store,
            &values,
            &plan.actions,
            verify_skipped,
            verify_written,
            agent_vault,
        )?;
        planner.collect_passive_duplicate_matches(context, store, &values, &mut plan)?;
        profile_names
            .extend(counts.imported.iter().chain(&counts.linked).chain(&counts.promoted).cloned());
        if !options.dry_run {
            apply_import(context, store, &planner, values, plan.actions)?;
        }
        Ok::<_, CliError>((counts, plan.duplicate_matches, profile_names))
    };
    let (counts, duplicate_matches, profile_names) = if options.dry_run {
        plan_and_apply(store)?
    } else {
        store.with_atomic_write(plan_and_apply)?
    };
    let missing_in_profile = env_names.difference(&profile_names).cloned().collect();
    let extra_in_profile = profile_names.difference(&env_names).cloned().collect();
    Ok(ImportReport {
        project_id: target.project.id.clone(),
        project_name: target.project.name.clone(),
        profile: target.profile.name.clone(),
        source,
        dry_run: options.dry_run,
        imported: counts.imported.len(),
        overwritten: counts.overwritten.len(),
        skipped: counts.skipped.len(),
        linked: counts.linked.len(),
        promoted: counts.promoted.len(),
        duplicate_matches,
        filtered_out: filtered_out_names.len(),
        invalid: 0,
        env_names,
        imported_names: counts.imported,
        overwritten_names: counts.overwritten,
        skipped_names: counts.skipped,
        verified_matching: counts.verified_matching.len(),
        verified_matching_names: counts.verified_matching,
        mismatched_names: counts.mismatched,
        unserved_names: counts.unserved,
        linked_names: counts.linked,
        promoted_names: counts.promoted,
        filtered_out_names,
        missing_in_profile,
        extra_in_profile,
        warnings,
        delete_env: "kept",
        archive_scope_note: None,
        archive_consumer_warnings: Vec::new(),
        archive_advisory_warnings: Vec::new(),
        archive_advisory_summary: Vec::new(),
        archive_blocked_reason: None,
        archive_directory: None,
        archive_error: None,
        verify_policy: None,
        verify_policy_status: None,
        verify_policy_blocked_reason: None,
        verify_policy_exit_code: None,
        archive_without_verify: false,
        archive_despite_consumers: false,
        archived_to: None,
        metadata_only: true,
        profile_name_count: profile_names.len(),
        values_compared: None,
    })
}

fn import_filter(values: &[String]) -> Result<BTreeSet<String>, CliError> {
    values
        .iter()
        .flat_map(|value| value.split(','))
        .map(|key| {
            SecretName::new(key.trim())
                .map(SecretName::into_string)
                .map_err(|_| invalid_secret_name_error("invalid key in import filter"))
        })
        .collect()
}

#[derive(Default)]
struct ImportNames {
    imported: BTreeSet<String>,
    overwritten: BTreeSet<String>,
    skipped: BTreeSet<String>,
    verified_matching: BTreeSet<String>,
    mismatched: BTreeSet<String>,
    /// Written names runtime would not serve as written (also in `mismatched`).
    unserved: BTreeSet<String>,
    linked: BTreeSet<String>,
    promoted: BTreeSet<String>,
}

enum ImportAction {
    Import,
    Overwrite(Box<SecretRecord>),
    Skip,
    Link { target: Box<SecretRecord>, shadowing: Vec<SecretRecord> },
    Promote { shadowing: Vec<SecretRecord> },
}

struct ImportPlan {
    actions: Vec<ImportAction>,
    duplicate_matches: Vec<CliDuplicateMatch>,
}

struct ImportPlanner<'a> {
    target: &'a WriteTarget,
    source: &'static str,
    options: &'a EnvImportOptions,
    shared_profile: Option<ProfileRecord>,
    shared_fp_key: Option<Zeroizing<KeyBytes>>,
}

impl<'a> ImportPlanner<'a> {
    fn load(
        context: &RuntimeContext,
        store: &Store,
        target: &'a WriteTarget,
        source: &'static str,
        options: &'a EnvImportOptions,
    ) -> Result<Self, CliError> {
        let shared_profile = if options.link_shared || options.promote_duplicates {
            let (project, profile) = shared_vault_target(store)?;
            if target.project.id == project.id {
                return Err(metadata_invalid_error(
                    "shared deduplication requires a consuming project vault",
                ));
            }
            Some(profile)
        } else {
            None
        };
        let shared_fp_key = shared_profile
            .as_ref()
            .and_then(|_| try_load_shared_fingerprint_key_non_interactive(context, store));
        if shared_profile.is_some() && shared_fp_key.is_none() {
            return Err(typed_cli_error(
                LocketError::UnlockRequired,
                "unlock the Global Vault with `locket unlock --shared` before importing shared secrets",
            ));
        }
        Ok(Self { target, source, options, shared_profile, shared_fp_key })
    }

    fn plan(
        &self,
        store: &Store,
        values: &[(String, Zeroizing<String>)],
    ) -> Result<ImportPlan, CliError> {
        let mut plan =
            ImportPlan { actions: Vec::with_capacity(values.len()), duplicate_matches: Vec::new() };
        for (name, value) in values {
            let project_id = &self.target.project.id;
            let profile_id = &self.target.profile.id;
            let existing = store.get_secret_by_source(project_id, profile_id, name, self.source)?;
            let matches = self.duplicate_matches(store, name, value)?;
            let action = match &self.shared_profile {
                Some(profile) => self.plan_shared(store, profile, name, &matches)?,
                None => None,
            };
            plan.actions.push(match (action, existing) {
                (Some(action), _) => action,
                (None, Some(secret)) if secret.state != "active" => {
                    return Err(secret_deleted_error("secret source is deleted"));
                }
                (None, Some(secret)) if self.options.overwrite => {
                    ImportAction::Overwrite(Box::new(secret))
                }
                (None, Some(_)) => ImportAction::Skip,
                // A name an `@shared` link serves, or that a higher-precedence
                // source holds, is skipped; layering over a lower source writes.
                (None, None)
                    if !self.options.overwrite
                        && store
                            .import_layer_skip(project_id, profile_id, name, self.source)?
                            .is_some() =>
                {
                    ImportAction::Skip
                }
                (None, None) => ImportAction::Import,
            });
            plan.duplicate_matches.extend(matches);
        }
        Ok(plan)
    }

    fn collect_passive_duplicate_matches(
        &mut self,
        context: &RuntimeContext,
        store: &Store,
        values: &[(String, Zeroizing<String>)],
        plan: &mut ImportPlan,
    ) -> Result<(), CliError> {
        // Optional duplicate hints do not affect the plan. Defer their keychain lookup
        // until skipped values have passed the vault unlock checks.
        if self.shared_profile.is_none() {
            self.shared_fp_key = try_load_shared_fingerprint_key_non_interactive(context, store);
            if self.shared_fp_key.is_some() {
                for (name, value) in values {
                    plan.duplicate_matches.extend(self.duplicate_matches(store, name, value)?);
                }
            }
        }
        Ok(())
    }

    fn duplicate_matches(
        &self,
        store: &Store,
        name: &str,
        value: &str,
    ) -> Result<Vec<CliDuplicateMatch>, CliError> {
        let Some(key) = &self.shared_fp_key else { return Ok(Vec::new()) };
        find_duplicate_matches_for_value(
            store,
            key,
            &self.target.project.id,
            &self.target.profile.id,
            name,
            value,
        )
    }

    fn plan_shared(
        &self,
        store: &Store,
        shared: &ProfileRecord,
        name: &str,
        matches: &[CliDuplicateMatch],
    ) -> Result<Option<ImportAction>, CliError> {
        let project_id = &self.target.project.id;
        let profile_id = &self.target.profile.id;
        let link = store.get_secret_link(project_id, profile_id, name)?;
        let mut matches_in_vault = matches.iter().filter(|matched| {
            matched.matched_project_id == shared.project_id
                && matched.matched_profile_name == shared.name
        });
        let target = if self.options.link_shared {
            let matching_link = link.as_ref().and_then(|link| {
                matches_in_vault
                    .clone()
                    .find(|matched| matched.matched_secret_id == link.target_secret_id)
            });
            matching_link
                .or_else(|| matches_in_vault.next())
                .map(|matched| {
                    store
                        .get_secret_by_id(&matched.matched_secret_id)?
                        .filter(|target| target.state == "active" && target.profile_id == shared.id)
                        .ok_or_else(|| {
                            secret_not_found_error(
                                "matching Global Vault secret is no longer active",
                            )
                        })
                })
                .transpose()?
        } else {
            None
        };
        let promote = target.is_none()
            && self.options.promote_duplicates
            && !matches.iter().any(|matched| matched.matched_project_id == shared.project_id)
            && matches
                .iter()
                .any(|matched| !matched.is_shared && matched.matched_project_id != *project_id)
            && store.list_secrets_by_name(&shared.project_id, &shared.id, name)?.is_empty();
        if target.is_none() && !promote {
            return Ok(None);
        }
        let (shadowing, overridden): (Vec<_>, Vec<_>) = store
            .list_secrets_by_name(project_id, profile_id, name)?
            .into_iter()
            .filter(|secret| secret.state == "active")
            .partition(|secret| matches!(secret.source.as_str(), "machine-local" | "user-local"));
        let retargets_link = link.as_ref().is_some_and(|link| {
            target.as_ref().is_none_or(|target| link.target_secret_id != target.id)
        });
        let keeps_link = link.is_some() && !retargets_link && self.options.archive.is_some();
        // Any local value stands in the way: a machine-local or user-local row
        // would shadow the link (and is tombstoned under `--overwrite`), and
        // the link would override a team-managed row. Like a normal import,
        // replacing or hiding a value takes `--overwrite`.
        if !self.options.overwrite
            && (!shadowing.is_empty() || !overridden.is_empty() || retargets_link || keeps_link)
        {
            return Ok(Some(ImportAction::Skip));
        }
        Ok(Some(match target {
            Some(target) => ImportAction::Link { target: Box::new(target), shadowing },
            None => ImportAction::Promote { shadowing },
        }))
    }

    /// Names each action and, for an archive, checks what runtime will serve:
    /// with `verify_skipped`, each skipped name's effective value; with
    /// `verify_written`, each written or linked name's value after the write,
    /// which a higher-precedence source may shadow, an expiry kept by a
    /// rotation or on a link target may refuse, and a link target may hold
    /// another value. It reads the pre-write snapshot, so a dry run and the
    /// real import reach the same verdict.
    #[allow(clippy::too_many_arguments)]
    fn summarize(
        &self,
        context: &RuntimeContext,
        store: &Store,
        values: &[(String, Zeroizing<String>)],
        actions: &[ImportAction],
        verify_skipped: bool,
        verify_written: bool,
        agent_vault: Option<AgentVaultState>,
    ) -> Result<ImportNames, CliError> {
        let mut names = ImportNames::default();
        let mut check = EffectiveValueCheck {
            context,
            consumer: &self.target.profile,
            agent_vault,
            unlock_verified: None,
            checked_shared_projects: BTreeSet::new(),
        };
        for ((name, value), action) in values.iter().zip(actions) {
            match action {
                ImportAction::Import | ImportAction::Overwrite(_) => {
                    if verify_written
                        && !self.written_value_served(store, &mut check, name, value, action)?
                    {
                        names.mismatched.insert(name.clone());
                        names.unserved.insert(name.clone());
                    }
                    if matches!(action, ImportAction::Import) {
                        &mut names.imported
                    } else {
                        &mut names.overwritten
                    }
                }
                ImportAction::Skip => {
                    if verify_skipped {
                        let secret_name = SecretName::new(name.as_str())
                            .map_err(|_| invalid_secret_name_error("invalid key in import plan"))?;
                        let secret =
                            resolve_active_secret_in_profile(store, check.consumer, &secret_name)?;
                        if check.matches(store, &secret, value)? {
                            names.verified_matching.insert(name.clone());
                        } else {
                            names.mismatched.insert(name.clone());
                        }
                    }
                    &mut names.skipped
                }
                ImportAction::Link { target, .. } => {
                    // Every local row that outranks the link is tombstoned with
                    // it, so runtime serves the target as it stands.
                    if verify_written && !check.matches(store, target, value)? {
                        names.mismatched.insert(name.clone());
                        names.unserved.insert(name.clone());
                    }
                    &mut names.linked
                }
                // The promoted row is written from the file's value and linked
                // with the same tombstones, so runtime serves exactly that value.
                ImportAction::Promote { .. } => &mut names.promoted,
            }
            .insert(name.clone());
        }
        Ok(names)
    }

    /// Whether runtime will serve `value` for a name this import writes: a
    /// higher-precedence source or link must hold the same unexpired value,
    /// and otherwise the written row must not carry a past expiry.
    fn written_value_served(
        &self,
        store: &Store,
        check: &mut EffectiveValueCheck<'_>,
        name: &str,
        value: &str,
        action: &ImportAction,
    ) -> Result<bool, CliError> {
        let project_id = &self.target.project.id;
        let profile_id = &self.target.profile.id;
        if let Some(shadow) = store.shadowing_secret(project_id, profile_id, name, self.source)? {
            return check.matches(store, &shadow.secret, value);
        }
        match action {
            ImportAction::Overwrite(secret) => {
                Ok(!crate::commands::secrets::expiry::secret_has_expired(store, &secret.id)?)
            }
            _ => Ok(true),
        }
    }
}

/// Compares import values with the vault for an archive, metadata only.
struct EffectiveValueCheck<'a> {
    context: &'a RuntimeContext,
    consumer: &'a ProfileRecord,
    agent_vault: Option<AgentVaultState>,
    unlock_verified: Option<bool>,
    checked_shared_projects: BTreeSet<String>,
}

impl EffectiveValueCheck<'_> {
    /// Whether `secret`, as runtime would serve it, holds exactly `value`. An
    /// expired secret never matches: `locket run` refuses it.
    fn matches(
        &mut self,
        store: &Store,
        secret: &SecretRecord,
        value: &str,
    ) -> Result<bool, CliError> {
        let unlock_verified = if let Some(verified) = self.unlock_verified {
            verified
        } else {
            let state = match self.agent_vault {
                Some(state) => state,
                None => probe_current_agent_vault(
                    self.context,
                    &self.consumer.project_id,
                    IMPORT_ACTION,
                )?,
            };
            *self.unlock_verified.insert(verify_import_vault_unlock(state)?)
        };
        if secret.project_id != self.consumer.project_id
            && self.checked_shared_projects.insert(secret.project_id.clone())
        {
            require_linked_secret_access(
                self.context,
                store,
                self.consumer,
                secret,
                unlock_verified,
            )
            .map_err(import_verification_key_error)?;
        }
        if crate::commands::secrets::expiry::secret_has_expired(store, &secret.id)? {
            return Ok(false);
        }
        let vault_value = decrypt_secret_version(
            self.context,
            store,
            &secret.project_id,
            &secret.profile_id,
            secret,
            secret.current_version,
        )
        .map_err(import_verification_key_error)?;
        Ok(equal_value_bytes(value.as_bytes(), vault_value.as_bytes()))
    }
}

fn verify_import_vault_unlock(state: AgentVaultState) -> Result<bool, CliError> {
    match state {
        AgentVaultState::Unlocked => Ok(true),
        AgentVaultState::Locked => Err(import_verification_unlock_required()),
        AgentVaultState::Absent => Ok(false),
        AgentVaultState::Unavailable => Err(typed_cli_error(
            LocketError::AgentUnavailable,
            "could not verify the project vault unlock with the running agent",
        )),
    }
}

fn import_verification_key_error(error: CliError) -> CliError {
    match error {
        CliError::Platform(
            locket_platform::PlatformError::MasterKeyNotFound
            | locket_platform::PlatformError::KeyringInteractionRequired,
        ) => import_verification_unlock_required(),
        _ => error,
    }
}

fn import_verification_unlock_required() -> CliError {
    typed_cli_error(
        LocketError::UnlockRequired,
        "unlock the project vault with `locket unlock` before verifying skipped values against the vault",
    )
}

/// A dotenv file's entries as `import` parses them (expansion, not
/// literal), for `fleet verify --env-only`. Values stay in memory.
///
/// # Errors
///
/// Fails when the file cannot be read or has a syntax error.
pub fn read_env_file_values(path: &Path) -> Result<Vec<(String, Zeroizing<String>)>, CliError> {
    read_env_file_values_with_literal(path, false)
}

/// Parses dotenv entries for setup, optionally preserving literal expressions.
///
/// # Errors
///
/// Fails when the file cannot be read or has a syntax error.
pub fn read_env_file_values_with_literal(
    path: &Path,
    literal: bool,
) -> Result<Vec<(String, Zeroizing<String>)>, CliError> {
    let file = locket_platform::open_regular_file(path)?;
    let parsed = env_files::read_env_file(file, literal)?;
    if let Some(first) = parsed.errors.first() {
        return Err(metadata_invalid_error(format!(
            "the env file has syntax errors (line {}: {}; if values contain unquoted `$`, use `locket setup --literal` or `locket import --literal`)",
            first.line, first.message
        )));
    }
    Ok(parsed.entries)
}

/// Setup uses the same filename exclusions as workspace dotenv discovery.
pub fn is_setup_env_filename(name: &str) -> bool {
    env_files::is_env_filename(name)
}

/// Imports a reviewed dotenv snapshot using the standard keep and no-overwrite plan.
pub fn import_setup_values(
    context: &RuntimeContext,
    store: &mut Store,
    target: &WriteTarget,
    values: Vec<(String, Zeroizing<String>)>,
) -> Result<(), CliError> {
    let options = build_import_options(
        &ImportArgs {
            file: String::new(),
            profile: None,
            source: None,
            overwrite: false,
            literal: false,
        },
        &ImportSelectionArgs { keep: true, ..Default::default() },
        Vec::new(),
    );
    let source = source_arg_to_str(options.source);
    store.with_atomic_write(|store| {
        let planner = ImportPlanner::load(context, store, target, source, &options)?;
        let plan = planner.plan(store, &values)?;
        apply_import(context, store, &planner, values, plan.actions)
    })
}

/// Compares two values in constant time for equal lengths.
pub fn equal_value_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    // Compare every byte of equal-length values through an optimization barrier.
    let mut difference = 0;
    for (&left_byte, &right_byte) in left.iter().zip(right) {
        difference |= std::hint::black_box(left_byte ^ right_byte);
    }
    difference == 0
}

fn apply_import(
    context: &RuntimeContext,
    store: &mut Store,
    planner: &ImportPlanner<'_>,
    values: Vec<(String, Zeroizing<String>)>,
    actions: Vec<ImportAction>,
) -> Result<(), CliError> {
    let profile = store
        .get_profile_by_name(&planner.target.project.id, &planner.target.profile.name)?
        .filter(|profile| profile.id == planner.target.profile.id)
        .ok_or_else(|| profile_not_found_error("target profile changed; retry the import"))?;
    if planner.options.overwrite
        || actions.iter().any(|action| {
            matches!(action, ImportAction::Link { .. } | ImportAction::Promote { .. })
        })
    {
        confirm_write(
            &profile,
            profile_is_confirmed(&planner.options.confirmed_profiles, &profile),
            "pass --confirm-dangerous with the consuming profile name",
        )?;
    }
    if let Some(shared) = &planner.shared_profile
        && actions.iter().any(|action| matches!(action, ImportAction::Promote { .. }))
    {
        confirm_write(
            shared,
            profile_is_confirmed(&planner.options.confirmed_profiles, shared),
            "pass --confirm-dangerous with the Global Vault profile name",
        )?;
    }

    let mut keys = None;
    for ((name, value), action) in values.into_iter().zip(actions) {
        match action {
            ImportAction::Skip => {}
            ImportAction::Link { target, shadowing } => {
                link_import(
                    context,
                    store,
                    &profile,
                    &name,
                    &target,
                    &shadowing,
                    now_unix_nanos()?,
                )?;
            }
            ImportAction::Promote { shadowing } => {
                promote_import(context, store, planner, &name, &value, &shadowing)?;
            }
            ImportAction::Import | ImportAction::Overwrite(_) => {
                let keys = match &keys {
                    Some(keys) => keys,
                    None => keys.insert(SecretWriteKeys::load(
                        context,
                        store,
                        &profile.project_id,
                        &profile.id,
                    )?),
                };
                write_imported_value(store, planner, keys, &name, &value, action)?;
            }
        }
    }
    Ok(())
}

fn write_imported_value(
    store: &mut Store,
    planner: &ImportPlanner<'_>,
    keys: &SecretWriteKeys,
    name: &str,
    value: &str,
    action: ImportAction,
) -> Result<(), CliError> {
    let project_id = &planner.target.project.id;
    let profile_id = &planner.target.profile.id;
    let source = planner.source;
    let timestamp = now_unix_nanos()?;
    let metadata = SecretMetadataFlags::default();
    let (id, version) = if let ImportAction::Overwrite(secret) = action {
        let version = rotate_value(
            store,
            keys,
            &secret,
            &Rotation {
                value,
                origin: "imported",
                timestamp,
                grace_until: None,
                metadata: &metadata,
                action: "ROTATE",
            },
        )?;
        (secret.id, version)
    } else {
        create_value(
            store,
            keys,
            &NewSecret {
                project_id,
                profile_id,
                name,
                source,
                value,
                origin: "imported",
                timestamp,
                metadata: &metadata,
                action: "IMPORT",
            },
        )?;
        let created = store
            .get_active_secret(project_id, profile_id, name, source)?
            .ok_or_else(|| secret_not_found_error("imported secret missing"))?;
        (created.id, created.current_version)
    };
    if let Some(fp_key) = &planner.shared_fp_key {
        let tag = local_dedup_tag_v1(fp_key, value)?;
        store.upsert_local_value_fingerprint(&id, version, &tag, timestamp)?;
    }
    Ok(())
}

fn promote_import(
    context: &RuntimeContext,
    store: &mut Store,
    planner: &ImportPlanner<'_>,
    name: &str,
    value: &str,
    shadowing: &[SecretRecord],
) -> Result<(), CliError> {
    let profile = &planner.target.profile;
    let shared = planner.shared_profile.as_ref().ok_or_else(project_not_found_error)?;
    let timestamp = now_unix_nanos()?;
    let shared_keys = SecretWriteKeys::load(context, store, &shared.project_id, &shared.id)?;
    create_value(
        store,
        &shared_keys,
        &NewSecret {
            project_id: &shared.project_id,
            profile_id: &shared.id,
            name,
            value,
            timestamp,
            source: "user-local",
            origin: "imported",
            metadata: &SecretMetadataFlags::default(),
            action: "IMPORT",
        },
    )?;
    let target = store
        .get_active_secret(&shared.project_id, &shared.id, name, "user-local")?
        .ok_or_else(|| secret_not_found_error("promoted Global Vault secret missing"))?;
    let tag = local_dedup_tag_v1(&shared_keys.fingerprint, value)?;
    store.upsert_local_value_fingerprint(&target.id, target.current_version, &tag, timestamp)?;
    let source_audit = load_project_key(context, store, &profile.project_id, KeyPurpose::Audit)?;
    SecretTransferAudit {
        action: "SECRET_PROMOTE",
        operation: "create",
        from_project_id: &profile.project_id,
        from_profile_id: &profile.id,
        from_secret: None,
        target_profile: shared,
        target_name: name,
        prior_target_version: None,
        target_version: target.current_version,
        timestamp,
    }
    .append(store, source_audit.as_ref(), shared_keys.audit.as_ref())?;
    link_import(context, store, profile, name, &target, shadowing, timestamp)
}

fn link_import(
    context: &RuntimeContext,
    store: &mut Store,
    profile: &ProfileRecord,
    name: &str,
    target: &SecretRecord,
    shadowing: &[SecretRecord],
    timestamp: i64,
) -> Result<(), CliError> {
    create_link_record_with_audit(
        context,
        store,
        &profile.project_id,
        &profile.id,
        name,
        &target.project_id,
        &target.profile_id,
        target,
        timestamp,
    )?;
    if !shadowing.is_empty() {
        let key = load_project_key(context, store, &profile.project_id, KeyPurpose::Audit)?;
        for secret in shadowing {
            let metadata = secret_audit_metadata(
                "DELETE",
                name,
                &profile.id,
                &secret.source,
                Some(secret.current_version),
            );
            let audit = AuditWrite {
                project_id: &profile.project_id,
                profile_id: Some(&profile.id),
                action: "DELETE",
                status: "SUCCESS",
                secret_name: Some(name),
                command: None,
                metadata_json: &metadata,
                timestamp,
            };
            store.tombstone_current_secret_with_audit(
                secret,
                timestamp,
                AuditContext { key: key.as_ref(), write: &audit },
            )?;
        }
    }
    Ok(())
}

fn import_target_profile(
    store: &Store,
    resolved: &ResolvedProject,
    profile_name: Option<&str>,
) -> Result<ProfileRecord, CliError> {
    let profile_name = profile_name.unwrap_or(resolved.config.default_profile.as_str());
    let profile_name = ProfileName::new(profile_name.to_owned())
        .map_err(|_| invalid_profile_name_error("invalid profile name"))?;
    store
        .get_profile_by_name(resolved.config.project_id.as_str(), profile_name.as_str())?
        .ok_or_else(|| profile_not_found_error("profile not found"))
}

fn confirm_dangerous_import_overwrite(
    output: &mut impl Write,
    profile: &ProfileRecord,
    confirmation_reader: &dyn ConfirmationReader,
) -> Result<(), CliError> {
    writeln!(output, "dangerous_profile: {}", profile.name)?;
    writeln!(output, "metadata_only: yes")?;
    let prompt = format!("type '{}' to confirm dangerous import overwrite", profile.name);
    writeln!(output, "{prompt}")?;
    let confirmation = confirmation_reader.read_confirmation(&prompt)?;
    validate_overwrite_confirmation(profile, &confirmation)
}

fn profile_is_confirmed(confirmations: &[String], profile: &ProfileRecord) -> bool {
    confirmations.iter().any(|name| name.trim_end() == profile.name)
}

fn validate_overwrite_confirmation(
    profile: &ProfileRecord,
    confirmation: &str,
) -> Result<(), CliError> {
    if confirmation.trim_end() != profile.name {
        return Err(confirmation_failed_error(format!(
            "dangerous profile import overwrite confirmation did not match '{}'",
            profile.name
        )));
    }
    Ok(())
}

fn format_name_set(names: &BTreeSet<String>) -> String {
    if names.is_empty() {
        "none".to_owned()
    } else {
        names.iter().cloned().collect::<Vec<_>>().join(",")
    }
}

/// Creates the archive directory, claims a new timestamp directory in it
/// (unless `in_run_directory`: the archive directory is already the run's
/// timestamp directory), and creates the parents of `relative` there, one
/// level at a time, each 0700 and none a symbolic link. Returns the copy's
/// path, checked like the copy itself, and the directories created,
/// outermost first. Nothing is written yet.
fn archive_destination(
    directory: &Path,
    in_run_directory: bool,
    relative: &Path,
) -> Result<(PathBuf, Vec<PathBuf>), CliError> {
    let mut directories = fs::DirBuilder::new();
    directories.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        directories.mode(0o700);
    }
    directories.create(directory)?;
    let base = validate_archive_directory(directory)?.canonicalize()?;
    let mut created = Vec::new();
    let archived = (|| {
        let run = if in_run_directory {
            base
        } else {
            let run = claim_run_directory(&base, &archive_stamp()?)?;
            created.push(run.clone());
            run
        };
        let mut parent = run.clone();
        for component in relative.parent().into_iter().flat_map(Path::components) {
            parent.push(component);
            if create_private_directory(&parent, false)? {
                created.push(parent.clone());
            }
        }
        require_archive_run_git_ignore(&run, relative)?;
        Ok::<_, CliError>(run.join(relative))
    })();
    match archived {
        Ok(archived) => Ok((archived, created)),
        Err(error) => {
            remove_created_directories(&created);
            Err(error)
        }
    }
}

/// Removes directories an archive created that are still empty, innermost
/// first. A directory holding anything stays.
fn remove_created_directories(created: &[PathBuf]) {
    for directory in created.iter().rev() {
        let _ignored = fs::remove_dir(directory);
    }
}

/// Where a source goes under its run's timestamp directory: its path
/// relative to the project root, or its bare name when it is outside the
/// root or the relative path is not plain.
fn archive_relative_path(path: &Path, root: Option<&Path>) -> PathBuf {
    let name = PathBuf::from(path.file_name().unwrap_or_else(|| OsStr::new(".env")));
    let Some(root) = root else { return name };
    let canonical = || {
        let parent = path.parent()?.canonicalize().ok()?;
        let relative = parent.strip_prefix(root.canonicalize().ok()?).ok()?;
        Some(relative.join(path.file_name()?))
    };
    let plain = |relative: &PathBuf| {
        relative.file_name().is_some()
            && relative.components().all(|component| matches!(component, Component::Normal(_)))
    };
    path.strip_prefix(root)
        .ok()
        .map(Path::to_path_buf)
        .filter(plain)
        .or_else(|| canonical().filter(plain))
        .unwrap_or(name)
}

/// The `YYYYMMDD-HHMMSS` name of a run's timestamp directory, in local time
/// (UTC where the local zone is unavailable). A name repeated by a clock
/// change gets `-2` like any other taken name.
pub fn archive_stamp() -> Result<String, CliError> {
    #[cfg(test)]
    if let Some(stamp) = archive_test_seam::stamp() {
        return Ok(stamp);
    }
    let seconds = now_unix_nanos()?.div_euclid(NANOS_PER_SECOND);
    locket_agent::local_time_stamp(seconds)
        .or_else(|| format_archive_stamp(seconds))
        .ok_or(CliError::Time)
}

/// The UTC fallback for [`archive_stamp`].
fn format_archive_stamp(seconds: i64) -> Option<String> {
    let seconds = u64::try_from(seconds).ok()?;
    let (year, month, day) = crate::support::time::days_to_ymd(seconds / 86_400)?;
    let time = seconds % 86_400;
    let (hour, minute, second) = (time / 3_600, time % 3_600 / 60, time % 60);
    Some(format!("{year:04}{month:02}{day:02}-{hour:02}{minute:02}{second:02}"))
}

/// Creates a new timestamp directory `<base>/<stamp>`, 0700, for one run's
/// archives. A name another run already holds gets `-2`, `-3`, … instead;
/// a symbolic link there is refused.
pub fn claim_run_directory(base: &Path, stamp: &str) -> io::Result<PathBuf> {
    const MAX_ATTEMPTS: usize = 1000;
    for attempt in 1..=MAX_ATTEMPTS {
        let name = if attempt == 1 { stamp.to_owned() } else { format!("{stamp}-{attempt}") };
        let run = base.join(name);
        if create_private_directory(&run, false)? {
            return Ok(run);
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        format!("{} already holds {MAX_ATTEMPTS} archive runs named {stamp}", base.display()),
    ))
}

/// Creates one directory, 0700, without following a symbolic link at
/// `path`, and returns whether it was created rather than already there.
/// An existing symbolic link or non-directory is refused. With `restrict`
/// an existing directory is set to 0700 through a no-follow handle.
#[cfg(unix)]
pub fn create_private_directory(path: &Path, restrict: bool) -> io::Result<bool> {
    use std::os::unix::fs::DirBuilderExt;
    let created = match fs::DirBuilder::new().mode(0o700).create(path) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(error),
    };
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::other(format!(
            "{} must be a directory, not a symbolic link",
            path.display()
        )));
    }
    if created && let Some(parent) = path.parent() {
        // The new entry is durable before anything is archived under it.
        fs::File::open(parent)?.sync_all()?;
    }
    if restrict {
        use rustix::fs::{Mode, OFlags};
        let directory = rustix::fs::open(
            path,
            OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
            Mode::empty(),
        )?;
        rustix::fs::fchmod(&directory, Mode::from_raw_mode(0o700))?;
    }
    Ok(created)
}

#[cfg(not(unix))]
pub fn create_private_directory(path: &Path, _restrict: bool) -> io::Result<bool> {
    let created = match fs::create_dir(path) {
        Ok(()) => true,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => false,
        Err(error) => return Err(error),
    };
    let metadata = fs::symlink_metadata(path)?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(io::Error::other(format!(
            "{} must be a directory, not a symbolic link",
            path.display()
        )));
    }
    Ok(created)
}

/// Copies the dotenv source to `archived`, which must not exist yet. The
/// source stays in place; the caller removes it once the copy is durable.
fn stage_env_archive(
    path: &Path,
    mut source: fs::File,
    original: &fs::Metadata,
    archived: &Path,
) -> Result<(), CliError> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        // `create_new` (O_EXCL) also refuses a symbolic link at `archived`.
        options.mode(0o600);
    }
    let mut backup = options.open(archived)?;
    let copied = (|| {
        source.rewind()?;
        let copied = io::copy(&mut source.take(original.len().saturating_add(1)), &mut backup)?;
        if copied != original.len() || !same_archive_source(original, &fs::symlink_metadata(path)?)?
        {
            return Err(metadata_invalid_error("dotenv source changed during import"));
        }
        backup.sync_all()?;
        #[cfg(unix)]
        if let Some(directory) = archived.parent() {
            fs::File::open(directory)?.sync_all()?;
        }
        if !same_archive_source(original, &fs::symlink_metadata(path)?)? {
            return Err(metadata_invalid_error("dotenv source changed during import"));
        }
        Ok::<_, CliError>(())
    })();
    if let Err(error) = copied {
        let _ignored = fs::remove_file(archived);
        return Err(error);
    }
    Ok(())
}

fn validate_archive_directory(path: &Path) -> Result<PathBuf, CliError> {
    let mut directory = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                directory.pop();
            }
            Component::Normal(name) => {
                directory.push(name);
                match fs::symlink_metadata(&directory) {
                    Ok(metadata) if metadata.is_dir() => {}
                    Ok(_) => {
                        return Err(metadata_invalid_error(
                            "archive destination must be a directory without a symbolic link",
                        ));
                    }
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) => return Err(error.into()),
                }
            }
            _ => directory.push(component),
        }
    }
    Ok(directory)
}

fn git_worktree_root(directory: &Path) -> io::Result<Option<&Path>> {
    for ancestor in directory.ancestors() {
        match fs::symlink_metadata(ancestor.join(".git")) {
            Ok(_) => return Ok(Some(ancestor)),
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(None)
}

/// Inside a Git worktree, Git must ignore both the run's timestamp
/// directory and the copy in it. The copy keeps its dotenv name, which the
/// project's own `.env` rule may ignore wherever it sits, so the directory is
/// what shows the archive location itself is ignored.
fn require_archive_run_git_ignore(run: &Path, relative: &Path) -> Result<(), CliError> {
    require_archive_git_ignore(run)?;
    require_archive_git_ignore(&run.join(relative))
}

fn require_archive_git_ignore(backup: &Path) -> Result<(), CliError> {
    let (directory, _) = input_parent(backup)?;
    let Some(root) = git_worktree_root(directory)? else { return Ok(()) };
    let relative = backup.strip_prefix(root).map_err(io::Error::other)?;
    let status = Command::new("git")
        .current_dir(root)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .args(["check-ignore", "--quiet", "--"])
        .arg(Path::new(".").join(relative))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !status.is_ok_and(|status| status.success()) {
        return Err(metadata_invalid_error(
            "archive destination inside a Git worktree must be ignored by Git",
        ));
    }
    Ok(())
}

fn same_archive_source(original: &fs::Metadata, current: &fs::Metadata) -> io::Result<bool> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        if (original.dev(), original.ino(), original.ctime(), original.ctime_nsec())
            != (current.dev(), current.ino(), current.ctime(), current.ctime_nsec())
        {
            return Ok(false);
        }
    }
    Ok(current.is_file()
        && original.len() == current.len()
        && original.modified()? == current.modified()?)
}

pub fn archive_name_fragment(name: &str) -> String {
    name.chars()
        .take(64)
        .map(
            |ch| {
                if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_') { ch } else { '_' }
            },
        )
        .collect()
}

fn write_env_delete_prompt(
    output: &mut impl Write,
    path: &Path,
    confirmation_reader: &dyn ConfirmationReader,
) -> Result<(), CliError> {
    if path.file_name().and_then(OsStr::to_str) != Some(".env") {
        writeln!(output, "delete_env_prompt: not_applicable")?;
        return Ok(());
    }
    writeln!(output, "delete_env_prompt: type 'delete .env' to remove the plaintext .env file")?;
    output.flush()?;
    let Ok(confirmation) = confirmation_reader
        .read_confirmation("type 'delete .env' to remove the plaintext .env file")
    else {
        writeln!(output, "delete_env_prompt: skipped_noninteractive")?;
        writeln!(output, "delete_env: kept")?;
        return Ok(());
    };
    if confirmation.trim_end() == "delete .env" {
        fs::remove_file(path)?;
        writeln!(output, "delete_env: deleted")?;
    } else {
        writeln!(output, "delete_env: kept")?;
    }
    Ok(())
}

#[cfg(test)]
pub enum EnvImportEntry {
    Secret { key: String, value: String },
    Invalid,
}

/// Legacy line-oriented regression helper. Strict commands use `parse_dotenv`.
#[cfg(test)]
pub fn parse_env_import(content: &str) -> Vec<EnvImportEntry> {
    content
        .lines()
        .filter_map(|line| {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                return None;
            }
            Some(parse_env_line(trimmed))
        })
        .collect()
}

#[cfg(test)]
fn parse_env_line(line: &str) -> EnvImportEntry {
    let line = line.strip_prefix("export ").unwrap_or(line);
    let Some((key, value)) = line.split_once('=') else {
        return EnvImportEntry::Invalid;
    };
    let key = key.trim();
    if SecretName::new(key.to_owned()).is_err() {
        return EnvImportEntry::Invalid;
    }
    let raw_value = value.trim();
    if has_unmatched_env_quote(raw_value) {
        return EnvImportEntry::Invalid;
    }
    let value = unquote_env_value(raw_value);
    if value.contains('\0') {
        return EnvImportEntry::Invalid;
    }
    EnvImportEntry::Secret { key: key.to_owned(), value }
}

#[cfg(test)]
const fn has_unmatched_env_quote(value: &str) -> bool {
    let bytes = value.as_bytes();
    matches!(bytes.first(), Some(b'"')) && !matches!(bytes.last(), Some(b'"'))
        || matches!(bytes.first(), Some(b'\'')) && !matches!(bytes.last(), Some(b'\''))
}

#[cfg(test)]
fn unquote_env_value(value: &str) -> String {
    if value.len() >= 2 {
        let bytes = value.as_bytes();
        if matches!(
            (bytes.first(), bytes.last()),
            (Some(b'"'), Some(b'"')) | (Some(b'\''), Some(b'\''))
        ) {
            return value[1..value.len() - 1].to_owned();
        }
    }
    value.to_owned()
}

#[cfg(all(test, unix))]
mod restore_tests {
    use std::fs;

    use super::{archive_test_seam, restore_archived_source};

    #[test]
    fn a_restore_that_fails_mid_copy_leaves_no_partial_env_file()
    -> Result<(), Box<dyn std::error::Error>> {
        let workspace = tempfile::tempdir()?;
        let staged = workspace.path().join("archived-copy");
        fs::write(&staged, "TOKEN=restore-fixture\n")?;
        let original = fs::metadata(&staged)?;
        let project = workspace.path().join("project");
        fs::create_dir(&project)?;
        let path = project.join(".env");

        archive_test_seam::set_fail_restore();
        assert!(restore_archived_source(&staged, &path, &original).is_err());
        assert!(!path.exists(), "a partial .env was left behind");
        assert_eq!(fs::read_dir(&project)?.count(), 0, "the temporary copy was left behind");

        restore_archived_source(&staged, &path, &original)?;
        assert_eq!(fs::read_to_string(&path)?, "TOKEN=restore-fixture\n");
        assert_eq!(fs::read_dir(&project)?.count(), 1);
        // A file created meanwhile is never replaced.
        fs::write(&path, "NEW=1\n")?;
        assert!(restore_archived_source(&staged, &path, &original).is_err());
        assert_eq!(fs::read_to_string(&path)?, "NEW=1\n");
        assert_eq!(fs::read_dir(&project)?.count(), 1);
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod archive_path_tests {
    use std::fs;
    use std::os::unix::fs::{PermissionsExt as _, symlink};
    use std::path::Path;

    use super::{
        archive_destination, archive_relative_path, archive_test_seam, claim_run_directory,
        format_archive_stamp,
    };

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    fn mode(path: &Path) -> std::io::Result<u32> {
        Ok(fs::symlink_metadata(path)?.permissions().mode() & 0o777)
    }

    #[test]
    fn the_fallback_stamp_is_utc_year_month_day_hour_minute_second() {
        assert_eq!(format_archive_stamp(1_795_907_702).as_deref(), Some("20261128-231502"));
        assert_eq!(format_archive_stamp(0).as_deref(), Some("19700101-000000"));
        assert_eq!(format_archive_stamp(-1), None);
    }

    #[test]
    fn the_relative_path_is_kept_only_when_it_is_plain() -> TestResult {
        let workspace = tempfile::tempdir()?;
        let root = workspace.path().join("project");
        fs::create_dir_all(root.join("apps/web"))?;
        let nested = root.join("apps/web/.env");
        assert_eq!(archive_relative_path(&nested, Some(&root)), Path::new("apps/web/.env"));
        // A root reached through another spelling still gives the relative path.
        let spelled = root.join("apps/../apps/web/.env");
        assert_eq!(archive_relative_path(&spelled, Some(&root)), Path::new("apps/web/.env"));
        assert_eq!(archive_relative_path(&nested, None), Path::new(".env"));
        let outside = workspace.path().join(".env.staging");
        assert_eq!(archive_relative_path(&outside, Some(&root)), Path::new(".env.staging"));
        Ok(())
    }

    #[test]
    fn a_new_archive_keeps_its_relative_path_under_a_private_timestamp_directory() -> TestResult {
        let workspace = tempfile::tempdir()?;
        let base = workspace.path().canonicalize()?.join("backups");
        archive_test_seam::set_stamp("20261128-231502");
        let (staged, created) = archive_destination(&base, false, Path::new("svc/api/.env"))?;
        let run = base.join("20261128-231502");
        assert_eq!(staged, run.join("svc/api/.env"));
        assert_eq!(created, [run.clone(), run.join("svc"), run.join("svc/api")]);
        for directory in [&base, &run, &run.join("svc"), &run.join("svc/api")] {
            assert_eq!(mode(directory)?, 0o700, "{}", directory.display());
        }
        assert!(!staged.exists(), "nothing is written before the copy");

        // Another run in the same second gets `-2`; the first stays untouched.
        let (second, created) = archive_destination(&base, false, Path::new(".env"))?;
        assert_eq!(second, base.join("20261128-231502-2/.env"));
        assert_eq!(created, [base.join("20261128-231502-2")]);
        assert_eq!(claim_run_directory(&base, "20261128-231502")?, base.join("20261128-231502-3"));

        // Within one run, a second file reuses the run and creates only what is new.
        let (third, created) = archive_destination(&run, true, Path::new("svc/web/.env"))?;
        assert_eq!(third, run.join("svc/web/.env"));
        assert_eq!(created, [run.join("svc/web")]);
        Ok(())
    }

    #[test]
    fn a_symbolic_link_in_a_timestamp_or_relative_directory_is_refused() -> TestResult {
        let workspace = tempfile::tempdir()?;
        let base = workspace.path().canonicalize()?.join("backups");
        let outside = workspace.path().canonicalize()?.join("outside");
        fs::create_dir_all(&base)?;
        fs::create_dir_all(&outside)?;
        symlink(&outside, base.join("20261128-231502"))?;
        assert!(claim_run_directory(&base, "20261128-231502").is_err());

        let run = base.join("20261128-235959");
        fs::create_dir(&run)?;
        symlink(&outside, run.join("svc"))?;
        let error = archive_destination(&run, true, Path::new("svc/api/.env"))
            .err()
            .ok_or("a symbolic link was followed")?;
        assert!(error.to_string().contains("symbolic link"), "{error}");
        assert_eq!(fs::read_dir(&outside)?.count(), 0);
        Ok(())
    }
}
