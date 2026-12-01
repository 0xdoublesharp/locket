//! `locket status` command.

use std::io::Write;
use std::path::Path;

use locket_store::ProfileRecord;
use serde_json::{Value, json};

use crate::commands::agent::{
    agent_snapshot_version, agent_version_mismatch_warning, request_project_status_snapshot,
    request_status_snapshot,
};
use crate::commands::config::spec::{config_get_value, read_user_config};
use crate::commands::discovery::{global_vault_project, read_metadata_store};
use crate::commands::scan::scanner;
use crate::{
    CliError, EXAMPLE_FILE, LOCKET_TOML, ResolvedProject, RuntimeContext, active_secrets_by_name,
    agent_socket_path, config_bool_value, invalid_policy_error, metadata_invalid_error, open_store,
    privacy_alias, read_policy_document, resolve_project, root_hash,
};

pub fn status_json(context: &RuntimeContext, scan: bool) -> Result<Value, CliError> {
    let resolved = resolve_project(&context.cwd)?;
    let store = read_metadata_store(context)?;
    let redact_names = status_privacy_redact_names_enabled(context)?;
    let shared_project_id = match &store {
        Some(store) => global_vault_project(store)?
            .map(|project| status_project_id_label(&project.id, redact_names)),
        None => None,
    };
    let socket = agent_socket_path(context);
    let Some(resolved) = resolved else {
        return Ok(json!({
            "has_locket_config": false,
            "project_id": null,
            "project_name": null,
            "profile": null,
            "has_shared_vault": shared_project_id.is_some(),
            "shared_project_id": shared_project_id,
            "agent_running": request_status_snapshot(&socket).is_ok(),
            "secret_count": 0,
            "policy_names": [],
            "metadata_only": true,
        }));
    };

    let project_id = resolved.config.project_id.as_str();
    let snapshot = request_project_status_snapshot(&socket, project_id).ok();
    let project_snapshot = matching_project_snapshot(snapshot.as_ref(), project_id);
    let vault_unlocked = match project_snapshot.and_then(|snapshot| snapshot["lock_state"].as_str())
    {
        Some("locked") => Some(false),
        Some("unlocked") => Some(true),
        _ => None,
    };
    let profile_name = project_snapshot
        .and_then(|snapshot| snapshot["profile_name"].as_str())
        .unwrap_or(resolved.config.default_profile.as_str());
    let (profile, secret_count) = match &store {
        Some(store) => {
            let profile = store.get_profile_by_name(project_id, profile_name)?;
            let count = match &profile {
                Some(profile) => active_secrets_by_name(store, project_id, &profile.id)?.len(),
                None => 0,
            };
            (profile, count)
        }
        None => (None, 0),
    };
    let policy_names = read_policy_document(&resolved.root.join(LOCKET_TOML))
        .map_err(|_| invalid_policy_error("could not read project policy metadata"))?
        .commands
        .into_keys()
        .map(|name| if redact_names { privacy_alias("policy", &name) } else { name })
        .collect::<Vec<_>>();
    let mut status = json!({
        "has_locket_config": true,
        "project_id": status_project_id_label(project_id, redact_names),
        "project_name": status_project_label(&resolved, redact_names),
        "profile": status_profile_label(profile.as_ref(), profile_name, redact_names),
        "has_shared_vault": shared_project_id.is_some(),
        "shared_project_id": shared_project_id,
        "agent_running": snapshot.is_some(),
        "vault_unlocked": vault_unlocked,
        "secret_count": secret_count,
        "policy_names": policy_names,
        "metadata_only": true,
    });
    if let Some(unlocked_snapshot) = project_snapshot.filter(|_| vault_unlocked == Some(true)) {
        if let Some(until) = unlocked_snapshot["unlocked_until_unix"].as_i64() {
            status["unlocked_until_unix"] = json!(until);
            status["unlocked_until"] = json!(crate::commands::agent::local_time_label(until));
        }
        if let Some(idle) = unlocked_snapshot["unlock_idle_seconds"].as_u64() {
            status["unlock_idle_seconds"] = json!(idle);
        }
        if let Some(max) = unlocked_snapshot["unlock_max_seconds"].as_u64() {
            status["unlock_max_seconds"] = json!(max);
        }
    }
    if scan {
        status["scan_warnings"] = json!(status_scan_warning_count(&resolved.root)?);
    }
    let archives =
        store.as_ref().map(|store| env_archive_locations(store, project_id)).unwrap_or_default();
    status["archives"] = env_archive_locations_json(&archives, redact_names);
    Ok(status)
}

/// `unlocked_until: <local time>` for an unlocked project snapshot.
fn write_unlocked_until(
    output: &mut impl Write,
    snapshot: Option<&serde_json::Value>,
) -> Result<(), CliError> {
    let Some(snapshot) = snapshot else { return Ok(()) };
    if let Some(idle) = snapshot["unlock_idle_seconds"].as_u64() {
        writeln!(output, "unlock_idle_seconds: {idle}")?;
    }
    if let Some(max) = snapshot["unlock_max_seconds"].as_u64() {
        writeln!(output, "unlock_max_seconds: {max}")?;
    }
    if let Some(until) = snapshot["unlocked_until_unix"].as_i64() {
        writeln!(output, "unlocked_until: {}", crate::commands::agent::local_time_label(until))?;
    }
    Ok(())
}

pub fn status_with_scan(
    context: &RuntimeContext,
    output: &mut impl Write,
    scan: bool,
) -> Result<(), CliError> {
    let Some(resolved) = resolve_project(&context.cwd)? else {
        writeln!(output, "locket: not initialized")?;
        writeln!(output, "next_action: run locket setup")?;
        return Ok(());
    };

    let store = open_store(context)?;
    let project = store.get_project(resolved.config.project_id.as_str())?;
    let root_hash = root_hash(&resolved.root)?;
    let trusted = store.project_root_is_trusted(resolved.config.project_id.as_str(), &root_hash)?;
    let profile = store.get_profile_by_name(
        resolved.config.project_id.as_str(),
        resolved.config.default_profile.as_str(),
    )?;
    let redact_names = status_privacy_redact_names_enabled(context)?;
    let project_label = status_project_label(&resolved, redact_names);
    let profile_label = status_profile_label(
        profile.as_ref(),
        resolved.config.default_profile.as_str(),
        redact_names,
    );
    let running_sessions =
        store.list_incomplete_runtime_sessions(resolved.config.project_id.as_str())?.len();
    let project_id = resolved.config.project_id.as_str();
    let snapshot = request_project_status_snapshot(&agent_socket_path(context), project_id).ok();
    let project_snapshot = matching_project_snapshot(snapshot.as_ref(), project_id);
    let active_name = project_snapshot
        .and_then(|snapshot| snapshot.get("profile_name"))
        .and_then(serde_json::Value::as_str);
    let active_profile_label = active_name.map_or_else(
        || "unknown".to_owned(),
        |name| {
            if redact_names { privacy_alias("profile", name) } else { name.to_owned() }
        },
    );
    let lock_state = project_snapshot
        .and_then(|snapshot| snapshot.get("lock_state"))
        .and_then(serde_json::Value::as_str)
        .filter(|state| matches!(*state, "locked" | "unlocked"))
        .unwrap_or("unknown");
    let scan_warning_count =
        if scan { Some(status_scan_warning_count(&resolved.root)?) } else { None };
    let example_exists = resolved.root.join(EXAMPLE_FILE).exists();
    let next_action = status_next_action(
        project.as_ref(),
        profile.as_ref(),
        trusted,
        example_exists,
        scan_warning_count.unwrap_or(0),
    );

    writeln!(output, "project: {project_label}")?;
    writeln!(
        output,
        "project_id: {}",
        status_project_id_label(resolved.config.project_id.as_str(), redact_names)
    )?;
    writeln!(output, "root: {}", resolved.root.display())?;
    let canonical_cwd = context.cwd.canonicalize().ok();
    let cwd_display = canonical_cwd
        .as_deref()
        .map_or_else(|| context.cwd.display().to_string(), |path| path.display().to_string());
    let cwd_matches_root = canonical_cwd.as_deref() == Some(&resolved.root);
    writeln!(output, "cwd: {cwd_display}")?;
    writeln!(output, "cwd_matches_root: {}", if cwd_matches_root { "yes" } else { "no" })?;
    if !cwd_matches_root {
        writeln!(
            output,
            "cwd_hint: locket.toml resolved from a parent directory; commands act on the project at root:"
        )?;
    }
    writeln!(output, "default_profile: {profile_label}")?;
    writeln!(output, "active_profile: {active_profile_label}")?;
    writeln!(output, "lock_state: {lock_state}")?;
    write_unlocked_until(output, project_snapshot.filter(|_| lock_state == "unlocked"))?;
    let agent_state = if snapshot.is_some() { "running" } else { "unavailable" };
    writeln!(output, "agent: {agent_state}")?;
    writeln!(output, "agent_state: {agent_state}")?;
    if let Some(snapshot) = &snapshot {
        let version = agent_snapshot_version(snapshot);
        writeln!(output, "agent_version: {version}")?;
        if let Some(warning) = agent_version_mismatch_warning(version) {
            writeln!(output, "warning: {warning}")?;
        }
    }
    writeln!(output, "running_sessions: {running_sessions}")?;
    write_secret_expiry_summary(&store, resolved.config.project_id.as_str(), output)?;
    match scan_warning_count {
        Some(count) => writeln!(output, "scan_warnings: {count}")?,
        None => writeln!(output, "scan_warnings: unknown")?,
    }
    writeln!(output, "store: {}", if project.is_some() { "ready" } else { "partial" })?;
    writeln!(output, "trusted_root: {}", if trusted { "yes" } else { "no" })?;
    writeln!(output, "profile: {}", if profile.is_some() { "ready" } else { "missing" })?;
    for location in env_archive_locations(&store, project_id) {
        writeln!(output, "archived: {}", format_env_archive_location(&location, redact_names))?;
    }
    writeln!(output, "metadata_only: yes")?;
    writeln!(output, "next_action: {next_action}")?;
    Ok(())
}

fn matching_project_snapshot<'a>(
    snapshot: Option<&'a Value>,
    project_id: &str,
) -> Option<&'a Value> {
    snapshot
        .filter(|snapshot| snapshot.get("project_id").and_then(Value::as_str) == Some(project_id))
}

fn write_secret_expiry_summary(
    store: &locket_store::Store,
    project_id: &str,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let notices = crate::commands::secrets::expiry::expiry_notices(
        store,
        project_id,
        crate::now_unix_nanos()?,
    )?;
    let expired = notices
        .iter()
        .filter(|notice| notice.expiry_status == Some(locket_store::SecretExpiryStatus::Expired))
        .count();
    let expiring_soon = notices
        .iter()
        .filter(|notice| {
            notice.expiry_status == Some(locket_store::SecretExpiryStatus::ExpiringSoon)
        })
        .count();
    let stale = notices.iter().filter(|notice| notice.stale).count();
    writeln!(
        output,
        "secret_expiry: expired={expired} expiring_soon={expiring_soon} stale={stale}"
    )?;
    Ok(())
}

fn status_privacy_redact_names_enabled(context: &RuntimeContext) -> Result<bool, CliError> {
    let config = read_user_config(context)?;
    Ok(config_bool_value(&config, "privacy.redact_names")?.unwrap_or(false))
}

fn status_project_label(resolved: &ResolvedProject, redact_names: bool) -> String {
    if redact_names {
        privacy_alias("project", resolved.config.project_id.as_str())
    } else {
        resolved.config.name.clone()
    }
}

fn status_project_id_label(project_id: &str, redact_names: bool) -> String {
    if redact_names { privacy_alias("project", project_id) } else { project_id.to_owned() }
}

fn status_profile_label(
    profile: Option<&ProfileRecord>,
    default_profile: &str,
    redact_names: bool,
) -> String {
    if redact_names {
        let profile_id = profile.map_or(default_profile, |profile| profile.id.as_str());
        privacy_alias("profile", profile_id)
    } else {
        default_profile.to_owned()
    }
}

fn status_scan_warning_count(root: &Path) -> Result<usize, CliError> {
    let mut findings = Vec::new();
    let mut suppressed = Vec::new();
    let entropy_rule = scanner::read_scan_entropy_rule(&root.join(LOCKET_TOML))?;
    scanner::scan_path(root, root, &[], entropy_rule, true, &mut findings, &mut suppressed)?;
    findings.retain(|finding| !matches!(finding.path_label.as_str(), LOCKET_TOML | EXAMPLE_FILE));
    Ok(findings.len())
}

const fn status_next_action(
    project: Option<&locket_store::ProjectRecord>,
    profile: Option<&ProfileRecord>,
    trusted_root: bool,
    example_exists: bool,
    scan_warning_count: usize,
) -> &'static str {
    if project.is_none() || profile.is_none() {
        "run locket setup to resume local metadata setup"
    } else if !trusted_root {
        "run locket project trust-root"
    } else if !example_exists {
        "run locket emit-example"
    } else if scan_warning_count > 0 {
        "run locket scan"
    } else {
        "run locket setup"
    }
}

/// Profile names that are never run locally, so their files become ready on a
/// key-name match alone (values are checked later by `--archive-if-matching`).
const NON_RUNNABLE_PROFILE_NAMES: &[&str] = &["prod", "production", "staging", "stage"];

/// Dotenv suffixes that usually hold container, CI, or test scaffolding rather
/// than a profile's secrets.
/// Only suffixes that route to their own profile are listed: anything else
/// targets the default profile, which always exists.
const TEMPLATE_LIKE_ENV_SUFFIXES: &[&str] = &["docker", "ci", "test", "testing"];

/// Why a live env file counts as ready to archive.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReadyBy {
    /// A policy run under the file's target profile succeeded.
    VerifiedRun,
    /// `fleet verify --env-only` found every name the policy delivers under
    /// the file's target profile arriving with the files' values. Weaker
    /// than a verified run: the app's start was not checked.
    EnvProbe,
    /// The target profile is not runnable locally and holds every key name.
    NamesMatch,
}

impl ReadyBy {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::VerifiedRun => "verified_run",
            Self::EnvProbe => "env_probe",
            Self::NamesMatch => "names_match",
        }
    }

    /// Human label for `status --fleet` and `archive --fleet`.
    pub const fn label(self) -> &'static str {
        match self {
            Self::VerifiedRun => "ready_by verified_run",
            Self::EnvProbe => "ready by env probe, app start not verified",
            Self::NamesMatch => "ready_by names_match",
        }
    }
}

/// One live env file of a registered project, as fleet status sees it.
#[allow(clippy::struct_excessive_bools)]
pub struct FleetEnvFile {
    pub rel_path: String,
    pub target_profile: String,
    pub target_profile_missing: bool,
    pub target_profile_verified_runs: usize,
    /// Passing env probes under the target profile for a current policy digest.
    pub target_profile_env_probes: usize,
    pub runnable_locally: bool,
    pub world_or_group_readable_mode: Option<u32>,
    /// `None` when the file could not be read (unreadable or too large).
    pub missing_keys_in_profile: Option<usize>,
    pub is_non_dotenv: bool,
    pub template_like: bool,
    pub ready_by: Option<ReadyBy>,
    /// A dotenv file that defines no keys: nothing to import.
    pub empty: bool,
    /// Keys this nested file defines with a different value than a file in
    /// another folder targeting the same profile (names only). Never ready
    /// while set.
    pub conflict_keys: Vec<String>,
    /// Keys this nested file defines with the same value as a file in another
    /// folder targeting the same profile (names only). Informational: the file
    /// keeps its own readiness.
    pub duplicate_keys: Vec<String>,
}

#[derive(Clone, Copy, Default)]
struct ProfileRunCounts {
    /// `RUN_POLICY`/`EXEC` rows of any status.
    attempts: usize,
    /// `RUN_POLICY`/`EXEC` rows with status `SUCCESS`.
    verified: usize,
    /// Passing `fleet verify --env-only` rows for a current policy digest.
    /// Env probes are neither attempts nor verified runs.
    env_probes: usize,
}

struct FleetProfileInfo {
    name: String,
    keys: std::collections::BTreeSet<String>,
    runs: ProfileRunCounts,
}

/// One registered project, as fleet status sees it.
pub struct FleetProjectRow {
    pub name: String,
    pub project_id: String,
    pub root: Option<String>,
    pub state: &'static str,
    pub active_secrets: usize,
    pub policies_total: usize,
    pub verified_runs: usize,
    pub pending_policies: Vec<String>,
    pub broken_profiles: Vec<String>,
    pub ignore_files: Vec<String>,
    /// Whether `locket.toml` already has an `[import]` table.
    pub has_import_table: bool,
    pub env_files_on_disk: Vec<FleetEnvFile>,
    /// Successful dotenv archives, newest first.
    pub archives: Vec<EnvArchiveLocation>,
}

#[allow(clippy::struct_excessive_bools)]
struct UnmanagedEnvFile {
    name: String,
    is_non_dotenv: bool,
    is_git_tracked: bool,
    /// A dotenv file that defines no keys. Never deleted automatically.
    empty: bool,
}

struct UnmanagedEnvDir {
    path: String,
    env_files: Vec<UnmanagedEnvFile>,
    /// Inside a registered project, past a `.git` boundary (a submodule or
    /// nested checkout): a candidate for its own project.
    in_submodule: bool,
}

impl UnmanagedEnvDir {
    fn tracked_templates_only(&self) -> bool {
        self.env_files.iter().all(|file| file.is_git_tracked)
    }
}

struct FleetSummary {
    rows: Vec<FleetProjectRow>,
    /// Unmanaged folders holding at least one untracked `.env*` file.
    unmanaged: Vec<UnmanagedEnvDir>,
    /// Unmanaged folders whose only `.env*` files are git-tracked.
    unmanaged_tracked_only: Vec<UnmanagedEnvDir>,
    /// Whether `--scan-unmanaged` ran.
    unmanaged_scanned: bool,
    archived: usize,
    ready_to_archive: usize,
    staged: usize,
    pending_approval: usize,
    broken_profiles: usize,
    needs_policy: usize,
    missing_root: usize,
}

/// Fleet rows for every registered (non-shared) project, metadata only.
pub fn collect_fleet_rows(context: &RuntimeContext) -> Result<Vec<FleetProjectRow>, CliError> {
    Ok(collect_fleet_summary(context, None)?.rows)
}

fn collect_fleet_summary(
    context: &RuntimeContext,
    scan_unmanaged: Option<&Path>,
) -> Result<FleetSummary, CliError> {
    let mut summary = FleetSummary {
        rows: Vec::new(),
        unmanaged: Vec::new(),
        unmanaged_tracked_only: Vec::new(),
        unmanaged_scanned: scan_unmanaged.is_some(),
        archived: 0,
        ready_to_archive: 0,
        staged: 0,
        pending_approval: 0,
        broken_profiles: 0,
        needs_policy: 0,
        missing_root: 0,
    };
    let mut registered_roots = std::collections::BTreeSet::new();
    if let Some(store) = read_metadata_store(context)? {
        let mut projects = store.list_projects()?;
        projects.sort_by(|left, right| left.name.cmp(&right.name).then(left.id.cmp(&right.id)));

        for project in projects {
            if project.id.starts_with(crate::commands::discovery::SHARED_PROJECT_PREFIX) {
                continue;
            }
            let row = inspect_fleet_project(&store, &project)?;
            if let Some(root) = &row.root {
                registered_roots.insert(std::path::PathBuf::from(root));
            }
            match row.state {
                "archived" => summary.archived += 1,
                "ready_to_archive" => summary.ready_to_archive += 1,
                "staged" => summary.staged += 1,
                "pending_approval" => summary.pending_approval += 1,
                "broken_profiles" => summary.broken_profiles += 1,
                "needs_policy" => summary.needs_policy += 1,
                _ => summary.missing_root += 1,
            }
            summary.rows.push(row);
        }
    }
    if let Some(dir) = scan_unmanaged {
        let ignore_paths = load_fleet_ignore_paths(context)?;
        let abs = crate::absolutize(&context.cwd, dir);
        let root = abs.canonicalize().unwrap_or(abs);
        let (tracked_only, needs_decision): (Vec<_>, Vec<_>) =
            find_unmanaged_env_dirs(&root, &registered_roots, &ignore_paths)
                .into_iter()
                .partition(UnmanagedEnvDir::tracked_templates_only);
        summary.unmanaged = needs_decision;
        summary.unmanaged_tracked_only = tracked_only;
    }
    Ok(summary)
}

struct ProjectPolicyInfo {
    policies_total: usize,
    pending_policies: Vec<String>,
    /// Each command of the live `locket.toml` whose approved index matches it,
    /// with its source digest: the only revisions a run can verify.
    approved_digests: std::collections::BTreeMap<String, String>,
    ignore_files: Vec<String>,
    has_import_table: bool,
}

fn inspect_project_policies(
    store: &locket_store::Store,
    project_id: &str,
    resolved: &ResolvedProject,
) -> ProjectPolicyInfo {
    let toml_path = resolved.root.join(LOCKET_TOML);
    let mut policies_total = 0_usize;
    let mut pending_policies = Vec::new();
    let mut approved_digests = std::collections::BTreeMap::new();
    let mut ignore_files = Vec::new();
    let mut has_import_table = false;
    if let Ok(raw) = crate::commands::policy::read_locket_toml(&toml_path)
        && let Ok(parsed) = locket_core::PolicyDocument::from_toml_value(&raw)
    {
        has_import_table = raw.get("import").is_some();
        policies_total = parsed.commands.len();
        ignore_files = parsed.ignore_import_files;
        for name in parsed.commands.keys() {
            let approved =
                locket_core::policy::policy_source_digest(&raw, name).ok().filter(|digest| {
                    store.get_command_policy_index(project_id, name).ok().flatten().is_some_and(
                        |idx| {
                            crate::commands::policy::policy_index_matches_source(
                                &idx, resolved, &raw, name, digest,
                            )
                            .unwrap_or(false)
                        },
                    )
                });
            match approved {
                Some(digest) => {
                    approved_digests.insert(name.clone(), digest);
                }
                None => pending_policies.push(name.clone()),
            }
        }
    }
    ProjectPolicyInfo {
        policies_total,
        pending_policies,
        approved_digests,
        ignore_files,
        has_import_table,
    }
}

/// The live env file at `rel_path` of the project, as `status --fleet` sees
/// it now. `None` when the project has no trusted root or the file is no
/// longer a live env file.
///
/// # Errors
///
/// Fails when the store cannot be read.
pub fn fleet_env_file(
    store: &locket_store::Store,
    project_id: &str,
    rel_path: &str,
) -> Result<Option<FleetEnvFile>, CliError> {
    let Some(project) = store.get_project(project_id)? else { return Ok(None) };
    let row = inspect_fleet_project(store, &project)?;
    Ok(row.env_files_on_disk.into_iter().find(|file| file.rel_path == rel_path))
}

/// The project's fleet row as `status --fleet` sees it now: its trusted
/// root and live env files with their target profiles. `None` when the
/// project is not registered.
///
/// # Errors
///
/// Fails when the store cannot be read.
pub fn fleet_project_row(
    store: &locket_store::Store,
    project_id: &str,
) -> Result<Option<FleetProjectRow>, CliError> {
    let Some(project) = store.get_project(project_id)? else { return Ok(None) };
    inspect_fleet_project(store, &project).map(Some)
}

fn inspect_fleet_project(
    store: &locket_store::Store,
    project: &locket_store::ProjectRecord,
) -> Result<FleetProjectRow, CliError> {
    let profiles = store.list_profiles(&project.id)?;
    let resolved = crate::commands::discovery::trusted_project_config(store, &project.id)?;
    // A run verifies only a revision the live `locket.toml` still holds and
    // that is approved, so no root or an unreadable file verifies nothing.
    let policy_info =
        resolved.as_ref().map(|resolved| inspect_project_policies(store, &project.id, resolved));
    let approved_digests =
        policy_info.as_ref().map(|info| info.approved_digests.clone()).unwrap_or_default();
    let runs_by_profile_id = count_policy_runs_by_profile(store, &project.id, &approved_digests);
    let verified_runs: usize = runs_by_profile_id.values().map(|runs| runs.verified).sum();
    let mut active_secrets = 0_usize;
    let mut profile_infos = std::collections::BTreeMap::new();
    let mut broken_profiles = Vec::new();
    for profile in &profiles {
        active_secrets += active_secrets_by_name(store, &project.id, &profile.id)?.len();
        // Linked `@shared` names count: import skips them and `locket run` serves them.
        let keys = crate::active_profile_secret_names(store, &project.id, &profile.id)?;
        let runs = runs_by_profile_id.get(&profile.id).copied().unwrap_or_default();
        profile_infos.insert(
            profile.name.to_ascii_lowercase(),
            FleetProfileInfo { name: profile.name.clone(), keys, runs },
        );
        let has_secret_key = store
            .get_key_by_scope(
                &project.id,
                Some(&profile.id),
                locket_crypto::KeyPurpose::ProfileSecret.as_str(),
            )?
            .is_some();
        let has_fp_key = store
            .get_key_by_scope(
                &project.id,
                Some(&profile.id),
                locket_crypto::KeyPurpose::ProfileFingerprint.as_str(),
            )?
            .is_some();
        if !has_secret_key || !has_fp_key {
            broken_profiles.push(profile.name.clone());
        }
    }

    let (Some(resolved), Some(policy_info)) = (resolved, policy_info) else {
        let state = if broken_profiles.is_empty() { "missing_root" } else { "broken_profiles" };
        return Ok(FleetProjectRow {
            name: project.name.clone(),
            project_id: project.id.clone(),
            root: None,
            state,
            active_secrets,
            policies_total: 0,
            verified_runs,
            pending_policies: Vec::new(),
            broken_profiles,
            ignore_files: Vec::new(),
            has_import_table: false,
            env_files_on_disk: Vec::new(),
            archives: env_archive_locations(store, &project.id),
        });
    };

    let default_profile = resolved.config.default_profile.as_str();
    let ProjectPolicyInfo {
        policies_total, pending_policies, ignore_files, has_import_table, ..
    } = policy_info;
    let env_files_on_disk = list_live_env_files_recursive(
        &resolved.root,
        default_profile,
        &profile_infos,
        &ignore_files,
    );

    let state = if !broken_profiles.is_empty() {
        "broken_profiles"
    } else if !pending_policies.is_empty() {
        "pending_approval"
    } else if env_files_on_disk.iter().all(|file| file.empty) {
        "archived"
    } else if policies_total == 0 {
        "needs_policy"
    } else if env_files_on_disk.iter().any(|file| file.ready_by.is_none() && !file.empty) {
        "staged"
    } else {
        "ready_to_archive"
    };

    Ok(FleetProjectRow {
        name: project.name.clone(),
        project_id: project.id.clone(),
        root: Some(resolved.root.display().to_string()),
        state,
        active_secrets,
        policies_total,
        verified_runs,
        pending_policies,
        broken_profiles,
        ignore_files,
        has_import_table,
        env_files_on_disk,
        archives: env_archive_locations(store, &project.id),
    })
}

/// Counts policy runs per profile from the audit log, metadata only.
///
/// `RUN_POLICY` (`locket run`, `import --verify-policy`) and `EXEC` rows record
/// the child's outcome and count as attempts. Only a `RUN_POLICY` `SUCCESS`
/// whose recorded `policy_digest` is the digest of the command as the live
/// `locket.toml` holds it, and as it was approved (`approved_digests`), counts
/// as verified. A run of a policy that was since edited, removed, or replaced
/// and re-approved no longer counts, even before a refresh. `EXEC` runs an
/// arbitrary command with no policy or revision, so it shows the profile is
/// runnable but never verifies it. `PREPARE_EXEC` is written when a grant is
/// issued, before the child runs, so it says nothing about the outcome and is
/// not counted. A success that passed by uptime (`ended_by` `interrupt` or
/// `deadline`) counts only when the agent observed the child's lifetime
/// itself (`observed_by_agent`); a launcher-reported exit-0 success counts.
/// Delayed rows (`delayed`, flushed from the user-writable pending spool)
/// never count as verified.
/// SQL predicate over one `audit_log` row: a `RUN_POLICY` success that
/// readiness may count (given a current `policy_digest`). Delayed rows never
/// count, and an uptime success (`ended_by` `interrupt` or `deadline`) counts
/// only when the agent observed the child itself.
pub const VERIFIED_RUN_ROW: &str = "(action = 'RUN_POLICY' AND status = 'SUCCESS' \
     AND COALESCE(json_extract(metadata_json, '$.delayed'), 0) = 0 \
     AND json_extract(metadata_json, '$.verification') IS NULL \
     AND (COALESCE(json_extract(metadata_json, '$.ended_by'), 'exit') \
          NOT IN ('interrupt', 'deadline') \
          OR COALESCE(json_extract(metadata_json, '$.observed_by_agent'), 0) = 1))";

/// SQL predicate over one `audit_log` row: a `fleet verify --env-only`
/// probe (`verification` `env_probe`). Such a row is never an attempt or a
/// verified run.
pub const ENV_PROBE_ROW: &str = "(action = 'RUN_POLICY' \
     AND COALESCE(json_extract(metadata_json, '$.verification'), '') = 'env_probe')";

/// SQL predicate over one `audit_log` row: a passing env probe readiness may
/// count (given a current `policy_digest`). Delayed rows never count.
pub const PASSED_ENV_PROBE_ROW: &str = "(action = 'RUN_POLICY' AND status = 'SUCCESS' \
     AND COALESCE(json_extract(metadata_json, '$.verification'), '') = 'env_probe' \
     AND COALESCE(json_extract(metadata_json, '$.delayed'), 0) = 0)";

/// Whether the `RUN_POLICY` row of `run_id` counts toward readiness.
pub fn run_counts_toward_readiness(
    store: &locket_store::Store,
    project_id: &str,
    run_id: &str,
) -> bool {
    store
        .connection()
        .query_row(
            &format!(
                "SELECT COUNT(*) FROM audit_log WHERE project_id = ?1 \
                 AND action = 'RUN_POLICY' \
                 AND json_extract(metadata_json, '$.run_id') = ?2 AND {VERIFIED_RUN_ROW}"
            ),
            rusqlite::params![project_id, run_id],
            |row| row.get::<_, i64>(0),
        )
        .is_ok_and(|count| count > 0)
}

/// Whether the env probe row of `run_id` counts toward readiness (before
/// the digest check, which the caller's run already passed).
pub fn env_probe_counts_toward_readiness(
    store: &locket_store::Store,
    project_id: &str,
    run_id: &str,
) -> bool {
    store
        .connection()
        .query_row(
            &format!(
                "SELECT COUNT(*) FROM audit_log WHERE project_id = ?1 \
                 AND action = 'RUN_POLICY' \
                 AND json_extract(metadata_json, '$.run_id') = ?2 AND {PASSED_ENV_PROBE_ROW}"
            ),
            rusqlite::params![project_id, run_id],
            |row| row.get::<_, i64>(0),
        )
        .is_ok_and(|count| count > 0)
}

fn count_policy_runs_by_profile(
    store: &locket_store::Store,
    project_id: &str,
    approved_digests: &std::collections::BTreeMap<String, String>,
) -> std::collections::BTreeMap<String, ProfileRunCounts> {
    let mut counts: std::collections::BTreeMap<String, ProfileRunCounts> =
        std::collections::BTreeMap::new();
    let Ok(mut stmt) = store.connection().prepare(&format!(
        "SELECT COALESCE(profile_id, ''), {VERIFIED_RUN_ROW}, \
         json_extract(metadata_json, '$.policy'), \
         json_extract(metadata_json, '$.policy_digest'), \
         {ENV_PROBE_ROW}, {PASSED_ENV_PROBE_ROW}, COUNT(*) \
         FROM audit_log \
         WHERE project_id = ?1 AND action IN ('RUN_POLICY', 'EXEC') \
         GROUP BY 1, 2, 3, 4, 5, 6",
    )) else {
        return counts;
    };
    let Ok(rows) = stmt.query_map(rusqlite::params![project_id], |row| {
        Ok((
            row.get::<_, String>(0)?,
            row.get::<_, bool>(1)?,
            row.get::<_, Option<String>>(2).ok().flatten(),
            row.get::<_, Option<String>>(3).ok().flatten(),
            (row.get::<_, bool>(4)?, row.get::<_, bool>(5)?),
            row.get::<_, i64>(6)?,
        ))
    }) else {
        return counts;
    };
    for (profile_id, succeeded, policy, digest, (env_probe, probe_passed), rows) in rows.flatten() {
        let Ok(rows) = usize::try_from(rows) else { continue };
        let current = policy
            .as_deref()
            .and_then(|policy| approved_digests.get(policy))
            .is_some_and(|approved| digest.as_deref() == Some(approved.as_str()));
        let entry = counts.entry(profile_id).or_default();
        if env_probe {
            if probe_passed && current {
                entry.env_probes += rows;
            }
            continue;
        }
        entry.attempts += rows;
        if succeeded && current {
            entry.verified += rows;
        }
    }
    counts
}

/// Where one successful dotenv archive put its file, from `ENV_ARCHIVE`
/// audit metadata. Metadata only: a path, never the contents.
pub struct EnvArchiveLocation {
    /// Bare file name of the archived source (rows do not record its folder).
    pub source_file: String,
    pub profile: Option<String>,
    /// `None` for rows written before 0.3.21, which did not record it.
    pub archive_path: Option<String>,
    pub archived_at_unix_nanos: i64,
}

/// Text shown for an archive whose row predates `archive_path`.
pub const ARCHIVE_LOCATION_NOT_RECORDED: &str = "archived before 0.3.21, location not recorded";

/// Every successful, not rolled back `ENV_ARCHIVE` operation of the project,
/// newest first. Each operation's `SUCCESS` row carries its `archive_path`.
/// Empty when the audit log cannot be read.
pub fn env_archive_locations(
    store: &locket_store::Store,
    project_id: &str,
) -> Vec<EnvArchiveLocation> {
    let Ok(mut stmt) = store.connection().prepare(
        "SELECT COALESCE(json_extract(metadata_json, '$.source_file'), ''), \
         json_extract(metadata_json, '$.profile_name'), \
         json_extract(metadata_json, '$.archive_path'), timestamp \
         FROM audit_log \
         WHERE project_id = ?1 AND action = 'ENV_ARCHIVE' AND status = 'SUCCESS' \
         AND COALESCE(json_extract(metadata_json, '$.rolled_back'), 0) = 0 \
         ORDER BY timestamp DESC, sequence DESC",
    ) else {
        return Vec::new();
    };
    let Ok(rows) = stmt.query_map(rusqlite::params![project_id], |row| {
        Ok(EnvArchiveLocation {
            source_file: row.get(0)?,
            profile: row.get::<_, Option<String>>(1).ok().flatten(),
            archive_path: row.get::<_, Option<String>>(2).ok().flatten(),
            archived_at_unix_nanos: row.get(3)?,
        })
    }) else {
        return Vec::new();
    };
    rows.flatten().collect()
}

/// The archive's file and profile names, aliased under `privacy.redact_names`
/// (a file name such as `.env.<profile>` can name a profile too).
fn env_archive_labels(location: &EnvArchiveLocation, redact: bool) -> (String, Option<String>) {
    if redact {
        (
            privacy_alias("env_file", &location.source_file),
            location.profile.as_deref().map(|profile| privacy_alias("profile", profile)),
        )
    } else {
        (location.source_file.clone(), location.profile.clone())
    }
}

fn env_archive_locations_json(locations: &[EnvArchiveLocation], redact_paths: bool) -> Value {
    Value::Array(
        locations
            .iter()
            .map(|location| {
                let (file, profile) = env_archive_labels(location, redact_paths);
                json!({
                    "file": file,
                    "profile": profile,
                    "archive_path": if redact_paths { None } else { location.archive_path.as_deref() },
                    "location_recorded": location.archive_path.is_some(),
                    "archived_at_unix_nanos": location.archived_at_unix_nanos,
                })
            })
            .collect(),
    )
}

fn format_env_archive_location(location: &EnvArchiveLocation, redact_paths: bool) -> String {
    let (file, profile) = env_archive_labels(location, redact_paths);
    let profile = profile.map_or_else(String::new, |profile| format!(" [{profile}]"));
    let place = match &location.archive_path {
        None => ARCHIVE_LOCATION_NOT_RECORDED.to_owned(),
        Some(_) if redact_paths => "-> (path hidden by privacy.redact_names)".to_owned(),
        Some(path) => format!("-> {path}"),
    };
    format!("{file}{profile} {place}")
}

/// The default profile is what `locket run` uses, so it is always runnable
/// locally, whatever its name. Any other profile is runnable unless it is named
/// like a deployed environment or no policy has ever run under it.
fn profile_runnable_locally(profile: &str, default_profile: &str, run_attempts: usize) -> bool {
    if profile.eq_ignore_ascii_case(default_profile) {
        true
    } else if NON_RUNNABLE_PROFILE_NAMES.iter().any(|name| profile.eq_ignore_ascii_case(name)) {
        false
    } else {
        run_attempts > 0
    }
}

fn is_template_like_env_filename(name: &str) -> bool {
    let Some(suffix) = name.strip_prefix(".env.") else { return false };
    let lower = suffix.to_ascii_lowercase();
    let trimmed = lower.strip_suffix(".local").unwrap_or(&lower);
    TEMPLATE_LIKE_ENV_SUFFIXES.contains(&trimmed)
}

fn file_ready_by(file: &FleetEnvFile) -> Option<ReadyBy> {
    if file.is_non_dotenv || file.target_profile_missing || file.missing_keys_in_profile != Some(0)
    {
        None
    } else if file.target_profile_verified_runs > 0 {
        Some(ReadyBy::VerifiedRun)
    } else if file.target_profile_env_probes > 0 {
        Some(ReadyBy::EnvProbe)
    } else if file.runnable_locally {
        None
    } else {
        Some(ReadyBy::NamesMatch)
    }
}

fn is_non_dotenv_env_filename(name: &str) -> bool {
    std::path::Path::new(name).extension().is_some_and(|ext| {
        ext.eq_ignore_ascii_case("json")
            || ext.eq_ignore_ascii_case("yaml")
            || ext.eq_ignore_ascii_case("yml")
            || ext.eq_ignore_ascii_case("toml")
    })
}

fn is_live_env_filename(name: &str) -> bool {
    if name == ".env" {
        return true;
    }
    let Some(suffix) = name.strip_prefix(".env.") else { return false };
    let lower = suffix.to_ascii_lowercase();
    !lower.is_empty()
        && !matches!(lower.as_str(), "example" | "sample" | "template" | "schema" | "dist")
        && !lower.starts_with("locket-backup")
        && !lower.contains("example")
        && !lower.contains("sample")
        && !lower.contains("template")
}

/// Counts dotenv key names missing from `vault_keys`, or `None` when the file
/// cannot be inspected or has a syntax error the import would refuse.
fn count_missing_env_keys(
    path: &Path,
    vault_keys: &std::collections::BTreeSet<String>,
) -> Option<usize> {
    Some(env_key_names(path)?.iter().filter(|name| !vault_keys.contains(*name)).count())
}

/// The key names a dotenv file defines, or `None` when the file cannot be
/// inspected or has a syntax error the import would refuse.
fn env_key_names(path: &Path) -> Option<std::collections::BTreeSet<String>> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return None;
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).ok()?);
    // The import parser decides which names a file holds. Literal mode keeps
    // names whose values use expansion syntax.
    let mut document = locket_core::dotenv::parse_dotenv(
        &text,
        locket_core::dotenv::DotenvOptions { literal: true },
    );
    for entry in &mut document.entries {
        zeroize::Zeroize::zeroize(&mut entry.value);
    }
    let names = document.entries.into_iter().map(|entry| entry.key).collect();
    document.errors.is_empty().then_some(names)
}

#[cfg(unix)]
fn world_or_group_readable_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::symlink_metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

#[cfg(not(unix))]
const fn world_or_group_readable_mode(_path: &Path) -> Option<u32> {
    None
}

/// What the fleet scan finds under a project root.
struct ProjectTree {
    /// Live env files: absolute path, file name, and path relative to the root.
    env_files: Vec<(std::path::PathBuf, String, String)>,
    /// Subdirectories holding their own `.git` file or directory, such as a
    /// git submodule: boundaries whose env files are not the project's.
    git_boundaries: Vec<std::path::PathBuf>,
}

/// Whether `dir` holds a `.git` file (a submodule or worktree link) or
/// directory (a nested checkout).
fn has_git_entry(dir: &Path) -> bool {
    std::fs::symlink_metadata(dir.join(".git")).is_ok_and(|meta| meta.is_file() || meta.is_dir())
}

/// Walks a project root the way `status --fleet` attributes env files to it.
/// Stops at nested Locket projects, which track their own env files, and at
/// subdirectories with their own `.git`, whose files belong to another
/// repository. `--scan-unmanaged` uses the same walk to find those
/// boundaries, so a file is never both the project's and a candidate.
fn walk_project_tree(root: &Path) -> ProjectTree {
    const MAX_DEPTH: usize = 4;
    const MAX_DIRS: usize = 128;
    const SKIP: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        "dist",
        "build",
        "out",
        ".next",
        ".nuxt",
        ".venv",
        "venv",
        "__pycache__",
        ".turbo",
        ".cache",
        "vendor",
        "coverage",
        "testdata",
        "fixtures",
        "__fixtures__",
    ];
    let mut tree = ProjectTree { env_files: Vec::new(), git_boundaries: Vec::new() };
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    let mut visited = 0_usize;
    while let Some((dir, depth)) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let mut children: Vec<std::path::PathBuf> =
            entries.filter_map(Result::ok).map(|e| e.path()).collect();
        children.sort_unstable();
        for path in children {
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if meta.is_dir() {
                if name.starts_with('.') || SKIP.contains(&name) {
                    continue;
                }
                if depth + 1 >= MAX_DEPTH || visited >= MAX_DIRS {
                    continue;
                }
                if path.join(LOCKET_TOML).is_file() {
                    continue;
                }
                if has_git_entry(&path) {
                    tree.git_boundaries.push(path);
                    continue;
                }
                visited += 1;
                stack.push((path, depth + 1));
            } else if meta.is_file() && is_live_env_filename(name) {
                let rel_path = path
                    .strip_prefix(root)
                    .map_or_else(|_| name.to_owned(), |p| p.display().to_string());
                tree.env_files.push((path.clone(), name.to_owned(), rel_path));
            }
        }
    }
    tree.git_boundaries.sort_unstable();
    tree
}

fn list_live_env_files_recursive(
    root: &Path,
    default_profile: &str,
    profile_infos: &std::collections::BTreeMap<String, FleetProfileInfo>,
    ignore_files: &[String],
) -> Vec<FleetEnvFile> {
    let mut found = Vec::new();
    for (path, name, rel_path) in walk_project_tree(root).env_files {
        if ignore_files.iter().any(|pat| pat == &rel_path || pat == &name) {
            continue;
        }
        let file = classify_env_file(&path, &name, rel_path, default_profile, profile_infos);
        let values = if file.is_non_dotenv { None } else { env_values(&path) };
        found.push((file, values));
    }
    mark_empty_and_nested_overlaps(&mut found);
    let mut found: Vec<FleetEnvFile> = found.into_iter().map(|(file, _)| file).collect();
    found.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
    found
}

/// Parsed dotenv values, kept in memory only to compare two files. Parsed in
/// literal mode, as the names scan is, so expansion syntax is compared as
/// written and never resolved. `None` when the file cannot be inspected or
/// has a syntax error.
type EnvValues = std::collections::BTreeMap<String, zeroize::Zeroizing<String>>;

fn env_values(path: &Path) -> Option<EnvValues> {
    let meta = std::fs::symlink_metadata(path).ok()?;
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return None;
    }
    let text = zeroize::Zeroizing::new(std::fs::read_to_string(path).ok()?);
    let document = locket_core::dotenv::parse_dotenv(
        &text,
        locket_core::dotenv::DotenvOptions { literal: true },
    );
    let ok = document.errors.is_empty();
    let values: EnvValues = document
        .entries
        .into_iter()
        .map(|entry| (entry.key, zeroize::Zeroizing::new(entry.value)))
        .collect();
    ok.then_some(values)
}

/// Marks dotenv files that define no keys as `empty`, and compares each
/// nested file with the files of other folders that target the same profile.
/// For each key both define, the values are compared in memory in constant
/// time and only `same` or `different` is kept: a different value makes the
/// file a `conflict` (never ready; it probably belongs to its own project),
/// and only equal values make it a `duplicate`, which is informational: the
/// file keeps its own readiness and evidence.
fn mark_empty_and_nested_overlaps(found: &mut [(FleetEnvFile, Option<EnvValues>)]) {
    let folder = |file: &FleetEnvFile| {
        Path::new(&file.rel_path).parent().map(Path::to_path_buf).unwrap_or_default()
    };
    let mut different = vec![std::collections::BTreeSet::new(); found.len()];
    let mut same = vec![std::collections::BTreeSet::new(); found.len()];
    for (index, (file, values)) in found.iter().enumerate() {
        let Some(values) = values else { continue };
        if folder(file).components().next().is_none() {
            continue;
        }
        for (other, other_values) in
            found.iter().filter_map(|(other, values)| Some((other, values.as_ref()?)))
        {
            if !other.target_profile.eq_ignore_ascii_case(&file.target_profile)
                || folder(other) == folder(file)
            {
                continue;
            }
            for (key, value) in values {
                let Some(other_value) = other_values.get(key) else { continue };
                if crate::commands::secrets::import::equal_value_bytes(
                    value.as_bytes(),
                    other_value.as_bytes(),
                ) {
                    same[index].insert(key.clone());
                } else {
                    different[index].insert(key.clone());
                }
            }
        }
    }
    for (((file, values), different), mut same) in found.iter_mut().zip(different).zip(same) {
        file.empty = values.as_ref().is_some_and(std::collections::BTreeMap::is_empty);
        same.retain(|key| !different.contains(key));
        file.conflict_keys = different.into_iter().collect();
        file.duplicate_keys = same.into_iter().collect();
        if file.empty || !file.conflict_keys.is_empty() {
            file.ready_by = None;
        }
    }
}

/// Resolves a live env file's target profile and readiness.
fn classify_env_file(
    path: &Path,
    name: &str,
    rel_path: String,
    default_profile: &str,
    profile_infos: &std::collections::BTreeMap<String, FleetProfileInfo>,
) -> FleetEnvFile {
    let is_non_dotenv = is_non_dotenv_env_filename(name);
    let (target_profile, info) = if let Some((canonical, aliases)) =
        crate::commands::secrets::import::env_file_profile_hint(name)
    {
        let matched =
            aliases.iter().find_map(|alias| profile_infos.get(&alias.to_ascii_lowercase()));
        let label = matched.map_or_else(|| canonical.to_owned(), |i| i.name.clone());
        (label, matched)
    } else if let Some(custom) = crate::commands::secrets::import::match_custom_env_file_profile(
        name,
        profile_infos.values().map(|i| i.name.as_str()),
    ) {
        let matched = profile_infos.get(&custom.to_ascii_lowercase());
        (custom, matched)
    } else {
        let matched = profile_infos.get(&default_profile.to_ascii_lowercase());
        (default_profile.to_owned(), matched)
    };
    let empty_keys = std::collections::BTreeSet::new();
    let (target_profile_missing, runs, keys) = info.map_or_else(
        || (true, ProfileRunCounts::default(), &empty_keys),
        |info| (false, info.runs, &info.keys),
    );
    let missing_keys_in_profile =
        if is_non_dotenv { Some(0) } else { count_missing_env_keys(path, keys) };
    let mut file = FleetEnvFile {
        runnable_locally: profile_runnable_locally(&target_profile, default_profile, runs.attempts),
        rel_path,
        target_profile,
        target_profile_missing,
        target_profile_verified_runs: runs.verified,
        target_profile_env_probes: runs.env_probes,
        world_or_group_readable_mode: world_or_group_readable_mode(path),
        missing_keys_in_profile,
        is_non_dotenv,
        template_like: is_template_like_env_filename(name),
        ready_by: None,
        empty: false,
        conflict_keys: Vec::new(),
        duplicate_keys: Vec::new(),
    };
    file.ready_by = file_ready_by(&file);
    file
}

fn find_unmanaged_env_dirs(
    scan_root: &Path,
    registered_roots: &std::collections::BTreeSet<std::path::PathBuf>,
    ignore_paths: &[FleetIgnorePath],
) -> Vec<UnmanagedEnvDir> {
    const MAX_DEPTH: usize = 5;
    const MAX_DIRS: usize = 4096;
    const SKIP: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        "dist",
        "build",
        "out",
        "cache",
        "artifacts",
        "broadcast",
        ".next",
        ".nuxt",
        ".venv",
        "venv",
        "vendor",
        ".turbo",
        ".cache",
        "coverage",
        "testdata",
        "fixtures",
        "__fixtures__",
        "docs",
        "android",
        "ios",
    ];
    let mut found = Vec::new();
    let mut queue = std::collections::VecDeque::from([(scan_root.to_path_buf(), 0_usize, false)]);
    let mut visited = 0_usize;
    while let Some((dir, depth, in_submodule)) = queue.pop_front() {
        if ignore_paths.iter().any(|pattern| pattern.matches(&dir)) {
            continue;
        }
        let is_registered = registered_roots.contains(&dir) || dir.join(LOCKET_TOML).is_file();
        if is_registered {
            // A registered project's own files are tracked by `status --fleet`;
            // only folders past a `.git` boundary inside it are candidates.
            for boundary in walk_project_tree(&dir).git_boundaries {
                if visited >= MAX_DIRS {
                    break;
                }
                visited += 1;
                queue.push_back((boundary, depth + 1, true));
            }
            continue;
        }
        let Ok(entries) = std::fs::read_dir(&dir) else { continue };
        let mut env_files = Vec::new();
        let mut subdirs = Vec::new();
        for entry in entries.filter_map(Result::ok) {
            let path = entry.path();
            let Ok(meta) = std::fs::symlink_metadata(&path) else { continue };
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if meta.is_file() && is_live_env_filename(name) {
                let is_non_dotenv = is_non_dotenv_env_filename(name);
                env_files.push(UnmanagedEnvFile {
                    name: name.to_owned(),
                    is_non_dotenv,
                    is_git_tracked: false,
                    empty: !is_non_dotenv
                        && env_key_names(&path).is_some_and(|names| names.is_empty()),
                });
            } else if meta.is_dir() && !name.starts_with('.') && !SKIP.contains(&name) {
                subdirs.push(path);
            }
        }
        if !env_files.is_empty() {
            let tracked = git_tracked_filenames_in_dir(&dir, &env_files);
            for file in &mut env_files {
                file.is_git_tracked = tracked.contains(&file.name);
            }
            env_files.sort_by(|left, right| left.name.cmp(&right.name));
            found.push(UnmanagedEnvDir {
                path: dir.display().to_string(),
                env_files,
                in_submodule,
            });
        }
        if depth < MAX_DEPTH {
            subdirs.sort_unstable();
            for sub in subdirs {
                if visited >= MAX_DIRS {
                    break;
                }
                visited += 1;
                queue.push_back((sub, depth + 1, in_submodule));
            }
        }
    }
    found.sort_by(|left, right| left.path.cmp(&right.path));
    found
}

/// One validated `[fleet] ignore_paths` entry: an absolute path glob split into
/// components. `*` and `?` match within one component; a `**` component matches
/// zero or more components. A matching folder is skipped with its subtree.
#[derive(Debug)]
struct FleetIgnorePath {
    root: std::path::PathBuf,
    components: Vec<String>,
}

impl FleetIgnorePath {
    fn matches(&self, path: &Path) -> bool {
        if !path.is_absolute() || !same_fleet_path_volume(&self.root, path) {
            return false;
        }
        let mut components = Vec::new();
        for component in path.components() {
            match component {
                std::path::Component::Normal(part) => match part.to_str() {
                    Some(part) => components.push(part),
                    None => return false,
                },
                std::path::Component::ParentDir | std::path::Component::CurDir => return false,
                std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
            }
        }
        glob_components_match(&self.components, &components)
    }
}

#[cfg(windows)]
fn same_fleet_path_volume(left: &Path, right: &Path) -> bool {
    use std::path::{Component, Prefix};

    let (Some(Component::Prefix(left)), Some(Component::Prefix(right))) =
        (left.components().next(), right.components().next())
    else {
        return false;
    };
    match (left.kind(), right.kind()) {
        (
            Prefix::Disk(left) | Prefix::VerbatimDisk(left),
            Prefix::Disk(right) | Prefix::VerbatimDisk(right),
        ) => left == right,
        (
            Prefix::UNC(left_host, left_share) | Prefix::VerbatimUNC(left_host, left_share),
            Prefix::UNC(right_host, right_share) | Prefix::VerbatimUNC(right_host, right_share),
        ) => {
            left_host.eq_ignore_ascii_case(right_host)
                && left_share.eq_ignore_ascii_case(right_share)
        }
        (left, right) => left == right,
    }
}

#[cfg(not(windows))]
const fn same_fleet_path_volume(_left: &Path, _right: &Path) -> bool {
    true
}

fn load_fleet_ignore_paths(context: &RuntimeContext) -> Result<Vec<FleetIgnorePath>, CliError> {
    let config = read_user_config(context)?;
    let Some(value) = config_get_value(&config, "fleet.ignore_paths") else {
        return Ok(Vec::new());
    };
    let home = directories::BaseDirs::new().map(|dirs| dirs.home_dir().to_path_buf());
    parse_fleet_ignore_paths(value, home.as_deref())
}

fn parse_fleet_ignore_paths(
    value: &toml::Value,
    home: Option<&Path>,
) -> Result<Vec<FleetIgnorePath>, CliError> {
    let Some(entries) = value.as_array() else {
        return Err(metadata_invalid_error(
            "fleet.ignore_paths must be an array of path globs, e.g. [\"~/Workspaces/worktrees/*\"]",
        ));
    };
    entries
        .iter()
        .enumerate()
        .map(|(index, entry)| {
            let Some(raw) = entry.as_str() else {
                return Err(metadata_invalid_error(format!(
                    "fleet.ignore_paths entry {index} must be a string, found {entry}"
                )));
            };
            parse_fleet_ignore_path(raw, home)
        })
        .collect()
}

fn parse_fleet_ignore_path(raw: &str, home: Option<&Path>) -> Result<FleetIgnorePath, CliError> {
    parse_fleet_ignore_path_with(raw, home, Path::canonicalize)
}

fn parse_fleet_ignore_path_with(
    raw: &str,
    home: Option<&Path>,
    canonicalize: impl FnOnce(&Path) -> std::io::Result<std::path::PathBuf>,
) -> Result<FleetIgnorePath, CliError> {
    let invalid =
        |reason: &str| metadata_invalid_error(format!("fleet.ignore_paths entry {raw:?} {reason}"));
    if raw.trim().is_empty() || raw.chars().any(char::is_control) {
        return Err(invalid("must be a non-empty path without control characters"));
    }
    if raw.contains(['[', ']', '{', '}']) {
        return Err(invalid("uses [ ] or { }; only *, ? and ** are supported"));
    }
    let expanded = if raw == "~" || raw.starts_with("~/") {
        let Some(home) = home else {
            return Err(invalid("starts with ~ but the home directory is unknown"));
        };
        let rest = raw.trim_start_matches('~').trim_start_matches('/');
        if rest.is_empty() { home.to_path_buf() } else { home.join(rest) }
    } else if raw.starts_with('~') {
        return Err(invalid("must start with ~/ (other users' homes are not supported)"));
    } else {
        std::path::PathBuf::from(raw)
    };
    if !expanded.is_absolute() {
        return Err(invalid("must be an absolute path or start with ~/"));
    }
    let mut components = Vec::new();
    for component in expanded.components() {
        match component {
            std::path::Component::Normal(part) => {
                let part = part.to_str().ok_or_else(|| invalid("is not valid UTF-8"))?;
                if part.contains("**") && part != "**" {
                    return Err(invalid("uses ** inside a name; ** must be a whole path segment"));
                }
                components.push(part.to_owned());
            }
            std::path::Component::ParentDir | std::path::Component::CurDir => {
                return Err(invalid("must not contain . or .. segments"));
            }
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
        }
    }
    if components.is_empty() {
        return Err(invalid("must name a folder below /"));
    }
    let root = expanded.ancestors().last().ok_or_else(|| invalid("has no root"))?;
    let pattern = FleetIgnorePath { root: root.to_path_buf(), components };
    Ok(canonicalize_literal_prefix(&expanded, pattern, canonicalize))
}

/// Resolves symlinks in the literal leading segments so patterns compare
/// against the canonical paths the scan walks.
fn canonicalize_literal_prefix(
    expanded: &Path,
    pattern: FleetIgnorePath,
    canonicalize: impl FnOnce(&Path) -> std::io::Result<std::path::PathBuf>,
) -> FleetIgnorePath {
    let literal = pattern.components.iter().take_while(|part| !part.contains(['*', '?'])).count();
    let wildcard_tail = &pattern.components[literal..];
    let Some(prefix) = expanded.ancestors().nth(wildcard_tail.len()) else { return pattern };
    let Ok(canonical) = canonicalize(prefix) else { return pattern };
    let Some(root) = canonical.ancestors().last() else { return pattern };
    let mut resolved = Vec::new();
    for component in canonical.components() {
        match component {
            std::path::Component::Normal(part) => match part.to_str() {
                Some(part) => resolved.push(part.to_owned()),
                None => return pattern,
            },
            std::path::Component::RootDir | std::path::Component::Prefix(_) => {}
            _ => return pattern,
        }
    }
    resolved.extend_from_slice(wildcard_tail);
    FleetIgnorePath { root: root.to_path_buf(), components: resolved }
}

fn glob_components_match(pattern: &[String], path: &[&str]) -> bool {
    match pattern.split_first() {
        None => path.is_empty(),
        Some((first, rest)) if first == "**" => {
            (0..=path.len()).any(|skip| glob_components_match(rest, &path[skip..]))
        }
        Some((first, rest)) => path.split_first().is_some_and(|(head, tail)| {
            glob_segment_matches(first, head) && glob_components_match(rest, tail)
        }),
    }
}

/// Matches one path segment against `*`/`?` wildcards in linear-ish time.
fn glob_segment_matches(pattern: &str, value: &str) -> bool {
    let pattern: Vec<char> = pattern.chars().collect();
    let value: Vec<char> = value.chars().collect();
    let (mut p, mut v) = (0_usize, 0_usize);
    let mut backtrack: Option<(usize, usize)> = None;
    while v < value.len() {
        match pattern.get(p) {
            Some('*') => {
                backtrack = Some((p, v));
                p += 1;
            }
            Some('?') => {
                p += 1;
                v += 1;
            }
            Some(&ch) if ch == value[v] => {
                p += 1;
                v += 1;
            }
            _ => match backtrack {
                Some((star, matched)) => {
                    p = star + 1;
                    v = matched + 1;
                    backtrack = Some((star, matched + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|ch| *ch == '*')
}

fn git_tracked_filenames_in_dir(
    dir: &Path,
    files: &[UnmanagedEnvFile],
) -> std::collections::BTreeSet<String> {
    let mut cmd = std::process::Command::new("git");
    cmd.current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .args(["ls-files", "--"]);
    for file in files {
        cmd.arg(&file.name);
    }
    let Ok(output) = cmd.output() else {
        return std::collections::BTreeSet::new();
    };
    if !output.status.success() {
        return std::collections::BTreeSet::new();
    }
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .map(str::trim)
        .filter(|line| !line.is_empty())
        .map(str::to_owned)
        .collect()
}

/// Suggested `[import] ignore_files` value for template-like files whose
/// target profile is missing.
struct FleetIgnoreHint {
    project: String,
    toml_path: String,
    paths: Vec<String>,
    line: String,
    replaces_existing: bool,
    import_table_exists: bool,
}

struct FleetNextCommands {
    repairs: Vec<String>,
    create_profiles: Vec<String>,
    ignore_files: Vec<FleetIgnoreHint>,
    refresh: Option<String>,
    /// `locket setup --here` for each folder holding a conflicting nested file.
    nested_projects: Vec<String>,
}

fn build_fleet_next_commands(summary: &FleetSummary) -> FleetNextCommands {
    let mut repairs = Vec::new();
    let mut create_profiles = Vec::new();
    let mut ignore_files = Vec::new();
    let mut nested_projects = Vec::new();
    for row in &summary.rows {
        let selector = crate::support::handoff::shell_quote(&row.name);
        for profile in &row.broken_profiles {
            repairs.push(format!("locket profile create {profile} --project {selector}"));
        }
        let mut missing_profiles = std::collections::BTreeSet::new();
        let mut template_paths = Vec::new();
        for file in row.env_files_on_disk.iter().filter(|file| file.target_profile_missing) {
            if !file.is_non_dotenv
                && !file.empty
                && missing_profiles.insert(file.target_profile.as_str())
            {
                create_profiles.push(format!(
                    "locket profile create {} --project {selector}",
                    crate::support::handoff::shell_quote(&file.target_profile)
                ));
            }
            if file.template_like {
                template_paths.push(file.rel_path.clone());
            }
        }
        // An empty file has nothing to import: ignore it (or delete it).
        for file in row.env_files_on_disk.iter().filter(|file| file.empty) {
            if !template_paths.contains(&file.rel_path) {
                template_paths.push(file.rel_path.clone());
            }
        }
        if let Some(root) = &row.root {
            let mut folders = std::collections::BTreeSet::new();
            for file in row.env_files_on_disk.iter().filter(|file| !file.conflict_keys.is_empty()) {
                if let Some(folder) = Path::new(&file.rel_path).parent()
                    && folders.insert(folder.to_path_buf())
                {
                    let path = Path::new(root).join(folder).display().to_string();
                    nested_projects.push(format!(
                        "cd {} && locket setup --here",
                        crate::support::handoff::shell_quote(&path)
                    ));
                }
            }
        }
        if let (Some(root), false) = (&row.root, template_paths.is_empty()) {
            let quoted: Vec<String> = row
                .ignore_files
                .iter()
                .chain(&template_paths)
                .map(|path| toml::Value::String(path.clone()).to_string())
                .collect();
            ignore_files.push(FleetIgnoreHint {
                project: row.name.clone(),
                toml_path: Path::new(root).join(LOCKET_TOML).display().to_string(),
                paths: template_paths,
                line: format!("[import] ignore_files = [{}]", quoted.join(", ")),
                replaces_existing: !row.ignore_files.is_empty(),
                import_table_exists: row.has_import_table,
            });
        }
    }
    let refresh = refresh_command(&summary.rows);
    FleetNextCommands { repairs, create_profiles, ignore_files, refresh, nested_projects }
}

/// `locket policy refresh --all --project …` for every row with pending
/// policies (`next_refresh`), or `None` when no row has any.
pub fn refresh_command(rows: &[FleetProjectRow]) -> Option<String> {
    let projects: Vec<String> = rows
        .iter()
        .filter(|row| !row.pending_policies.is_empty())
        .map(|row| format!("--project {}", crate::support::handoff::shell_quote(&row.name)))
        .collect();
    (!projects.is_empty()).then(|| format!("locket policy refresh --all {}", projects.join(" ")))
}

fn unmanaged_dir_json(entry: &UnmanagedEnvDir) -> Value {
    let names: Vec<&str> = entry.env_files.iter().map(|f| f.name.as_str()).collect();
    let details: Vec<Value> = entry
        .env_files
        .iter()
        .map(|f| {
            json!({
                "name": f.name,
                "format": if f.is_non_dotenv { "non_dotenv" } else { "dotenv" },
                "git_tracked": f.is_git_tracked,
                "empty": f.empty,
            })
        })
        .collect();
    json!({
        "path": entry.path,
        "env_files": names,
        "files": details,
        "in_submodule": entry.in_submodule,
    })
}

pub fn fleet_status_json(
    context: &RuntimeContext,
    scan_unmanaged: Option<&Path>,
) -> Result<Value, CliError> {
    let summary = collect_fleet_summary(context, scan_unmanaged)?;
    let next = build_fleet_next_commands(&summary);
    let projects: Vec<Value> = summary
        .rows
        .iter()
        .map(|row| {
            let env_files: Vec<Value> = row
                .env_files_on_disk
                .iter()
                .map(|file| {
                    json!({
                        "path": file.rel_path,
                        "target_profile": file.target_profile,
                        "target_profile_missing": file.target_profile_missing,
                        "target_profile_verified_runs": file.target_profile_verified_runs,
                        "runnable_locally": file.runnable_locally,
                        "ready": file.ready_by.is_some(),
                        "ready_by": file.ready_by.map(ReadyBy::as_str),
                        "names_checked": file.missing_keys_in_profile.is_some(),
                        "missing_keys_in_profile": file.missing_keys_in_profile,
                        "missing_keys_in_vault": file.missing_keys_in_profile,
                        "comparison": "names_only",
                        "format": if file.is_non_dotenv { "non_dotenv" } else { "dotenv" },
                        "template_like": file.template_like,
                        "empty": file.empty,
                        "conflict": !file.conflict_keys.is_empty(),
                        "conflict_keys": file.conflict_keys,
                        "duplicate": file.conflict_keys.is_empty() && !file.duplicate_keys.is_empty(),
                        "duplicate_keys": file.duplicate_keys,
                        "overlap_comparison": "values",
                        "world_or_group_readable_mode": file.world_or_group_readable_mode.map(|m| format!("{m:04o}")),
                    })
                })
                .collect();
            json!({
                "name": row.name,
                "project_id": row.project_id,
                "root": row.root,
                "state": row.state,
                "active_secrets": row.active_secrets,
                "policies_total": row.policies_total,
                "verified_runs": row.verified_runs,
                "pending_policies": row.pending_policies,
                "broken_profiles": row.broken_profiles,
                "env_files_on_disk": env_files,
                "archives": env_archive_locations_json(&row.archives, false),
            })
        })
        .collect();
    let needs_decision: Vec<Value> = summary.unmanaged.iter().map(unmanaged_dir_json).collect();
    let tracked_only: Vec<Value> =
        summary.unmanaged_tracked_only.iter().map(unmanaged_dir_json).collect();
    let ignore_hints: Vec<Value> = next
        .ignore_files
        .iter()
        .map(|hint| {
            json!({
                "project": hint.project,
                "toml_path": hint.toml_path,
                "paths": hint.paths,
                "line": hint.line,
                "replaces_existing": hint.replaces_existing,
                "import_table_exists": hint.import_table_exists,
            })
        })
        .collect();
    Ok(json!({
        "metadata_only": true,
        "env_comparison": "names_only",
        "summary": {
            "total": summary.rows.len(),
            "archived": summary.archived,
            "ready_to_archive": summary.ready_to_archive,
            "staged": summary.staged,
            "pending_approval": summary.pending_approval,
            "broken_profiles": summary.broken_profiles,
            "needs_policy": summary.needs_policy,
            "missing_root": summary.missing_root,
            "unmanaged_dirs": summary.unmanaged_scanned.then_some(summary.unmanaged.len()),
            "unmanaged_tracked_templates_only": summary.unmanaged_tracked_only.len(),
            "unmanaged_scanned": summary.unmanaged_scanned,
        },
        "projects": projects,
        "unmanaged": {
            "needs_decision": needs_decision,
            "tracked_templates_only": tracked_only,
        },
        "next_commands": {
            "repair_profiles": next.repairs,
            "create_profiles": next.create_profiles,
            "ignore_files": ignore_hints,
            "refresh_policies": next.refresh,
            "nested_projects": next.nested_projects,
        },
    }))
}

fn format_env_file_summary(files: &[FleetEnvFile]) -> String {
    files
        .iter()
        .map(|file| {
            let mut tags = Vec::new();
            if file.empty {
                tags.push(
                    "empty (0 keys): nothing to import; delete it or add it to [import] ignore_files"
                        .to_owned(),
                );
            } else if !file.conflict_keys.is_empty() {
                let folder = Path::new(&file.rel_path)
                    .parent()
                    .map_or_else(String::new, |folder| folder.display().to_string());
                tags.push(format!(
                    "conflict: {} defined with a different value by another '{}' file; run `locket setup --here` in {folder} for a nested project, or compare values from the project root with `locket parity --against {} --profile {}`",
                    file.conflict_keys.join(", "),
                    file.target_profile,
                    crate::support::handoff::shell_quote(&file.rel_path),
                    crate::support::handoff::shell_quote(&file.target_profile),
                ));
            } else if let Some(ready_by) = file.ready_by {
                tags.push(ready_by.label().to_owned());
            } else if file.is_non_dotenv {
                tags.push("not dotenv format, cannot be imported".to_owned());
            } else if file.target_profile_missing {
                let template = if file.template_like { ", looks like a template" } else { "" };
                let profile = &file.target_profile;
                tags.push(file.missing_keys_in_profile.map_or_else(
                    || format!("profile '{profile}' missing{template}"),
                    |missing| {
                        format!("{missing} not in profile '{profile}' (profile missing{template})")
                    },
                ));
            } else if let Some(missing) = file.missing_keys_in_profile.filter(|m| *m > 0) {
                tags.push(format!("{missing} not in profile '{}'", file.target_profile));
            } else if file.missing_keys_in_profile.is_none() {
                tags.push("key names not checked (unreadable or over 256 KiB)".to_owned());
            } else {
                tags.push(format!("profile '{}': 0 verified runs", file.target_profile));
            }
            if file.conflict_keys.is_empty() && !file.duplicate_keys.is_empty() {
                tags.push(format!(
                    "duplicate: {} same value as another '{}' file (informational)",
                    file.duplicate_keys.join(", "),
                    file.target_profile,
                ));
            }
            if let Some(mode) = file.world_or_group_readable_mode {
                tags.push(format!("mode {mode:04o}"));
            }
            if tags.is_empty() {
                file.rel_path.clone()
            } else {
                format!("{} [{}]", file.rel_path, tags.join(", "))
            }
        })
        .collect::<Vec<_>>()
        .join(", ")
}

fn write_fleet_next_commands(
    output: &mut impl Write,
    next: &FleetNextCommands,
) -> Result<(), CliError> {
    for cmd in &next.repairs {
        writeln!(output, "next_repair: {cmd}")?;
    }
    for cmd in &next.create_profiles {
        writeln!(output, "next_profile: {cmd}")?;
    }
    for hint in &next.ignore_files {
        if hint.replaces_existing {
            writeln!(
                output,
                "next_ignore: set in {}: {} (replaces the existing ignore_files)",
                hint.toml_path, hint.line
            )?;
        } else if hint.import_table_exists {
            writeln!(
                output,
                "next_ignore: add to {}: {} (put ignore_files in the existing [import] table)",
                hint.toml_path, hint.line
            )?;
        } else {
            writeln!(output, "next_ignore: add to {}: {}", hint.toml_path, hint.line)?;
        }
    }
    if let Some(cmd) = &next.refresh {
        writeln!(output, "next_refresh: {cmd}")?;
    }
    for cmd in &next.nested_projects {
        writeln!(output, "next_nested_project: {cmd}")?;
    }
    Ok(())
}

fn write_unmanaged_text(output: &mut impl Write, summary: &FleetSummary) -> Result<(), CliError> {
    if !summary.unmanaged_scanned {
        writeln!(output, "unmanaged: not scanned (pass --scan-unmanaged <DIR> to look for them)")?;
    } else if !summary.unmanaged.is_empty() {
        writeln!(output, "unmanaged plaintext ({} directories):", summary.unmanaged.len())?;
        for entry in &summary.unmanaged {
            let formatted = entry
                .env_files
                .iter()
                .map(|file| {
                    let mut tags = Vec::new();
                    if file.empty {
                        tags.push("empty (0 keys)");
                    }
                    if file.is_non_dotenv {
                        tags.push("not dotenv format, cannot be imported");
                    }
                    if file.is_git_tracked {
                        tags.push("git-tracked: template or leak, check it");
                    }
                    if tags.is_empty() {
                        file.name.clone()
                    } else {
                        format!("{} [{}]", file.name, tags.join(", "))
                    }
                })
                .collect::<Vec<_>>()
                .join(", ");
            let submodule = if entry.in_submodule {
                " (inside a project, past a .git boundary: a candidate for its own project)"
            } else {
                ""
            };
            writeln!(output, "  {}{submodule} — {formatted}", entry.path)?;
        }
    }
    if !summary.unmanaged_tracked_only.is_empty() {
        writeln!(
            output,
            "tracked templates only: {} directories hold only git-tracked .env files (listed under unmanaged.tracked_templates_only in --json)",
            summary.unmanaged_tracked_only.len()
        )?;
    }
    Ok(())
}

pub fn fleet_status_text(
    context: &RuntimeContext,
    output: &mut impl Write,
    scan_unmanaged: Option<&Path>,
) -> Result<(), CliError> {
    let summary = collect_fleet_summary(context, scan_unmanaged)?;
    writeln!(
        output,
        "fleet: {} projects — {} archived, {} ready to archive, {} staged, {} waiting on approval, {} broken profiles, {} need policy{}",
        summary.rows.len(),
        summary.archived,
        summary.ready_to_archive,
        summary.staged,
        summary.pending_approval,
        summary.broken_profiles,
        summary.needs_policy,
        if summary.missing_root > 0 {
            format!(", {} missing root", summary.missing_root)
        } else {
            String::new()
        }
    )?;
    for row in &summary.rows {
        let detail = match row.state {
            "broken_profiles" => format!("missing keys on: {}", row.broken_profiles.join(", ")),
            "pending_approval" => format!("pending policies: {}", row.pending_policies.join(", ")),
            "ready_to_archive" | "staged" => format!(
                "{} verified runs; env files: {}",
                row.verified_runs,
                format_env_file_summary(&row.env_files_on_disk)
            ),
            "needs_policy" => format!(
                "no policies configured ({})",
                format_env_file_summary(&row.env_files_on_disk)
            ),
            "archived" if !row.env_files_on_disk.is_empty() => format!(
                "nothing to import; env files: {}",
                format_env_file_summary(&row.env_files_on_disk)
            ),
            "archived" if row.policies_total == 0 => "no policies, 0 .env on disk".to_owned(),
            "archived" => format!("{} policies approved, 0 .env on disk", row.policies_total),
            _ => "no trusted root on disk".to_owned(),
        };
        writeln!(
            output,
            "  [{:16}] {} ({} secrets) — {detail}",
            row.state, row.name, row.active_secrets
        )?;
        if row.state == "archived" {
            // One line per archive operation, newest first: the rows record a
            // bare file name, so two folders' `.env` files stay apart.
            for location in &row.archives {
                writeln!(
                    output,
                    "      archived: {}",
                    format_env_archive_location(location, false)
                )?;
            }
        }
    }
    write_unmanaged_text(output, &summary)?;
    write_fleet_next_commands(output, &build_fleet_next_commands(&summary))?;
    writeln!(
        output,
        "env_comparison: names_only (values not checked while locked; use `locket parity --against <file>` to compare values)"
    )?;
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

#[cfg(test)]
#[path = "status_formal_tests.rs"]
mod formal_tests;

#[cfg(test)]
mod tests {
    use super::{
        FleetEnvFile, NON_RUNNABLE_PROFILE_NAMES, ReadyBy, count_missing_env_keys, file_ready_by,
        glob_segment_matches, parse_fleet_ignore_path, profile_runnable_locally,
    };
    use std::path::PathBuf;

    #[test]
    fn missing_key_count_reads_names_like_the_dotenv_parser()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join(".env");
        let keys = ["KEY", "SPACED"].map(str::to_owned).into_iter().collect();
        // `export` followed by any whitespace, as `parse_dotenv` accepts it.
        std::fs::write(&path, "export\tKEY=val\nexport   SPACED=x\n")?;
        assert_eq!(count_missing_env_keys(&path, &keys), Some(0));
        assert_eq!(count_missing_env_keys(&path, &std::collections::BTreeSet::new()), Some(2));
        // Expansion syntax still names a key, and a multi-line quoted value is one key.
        std::fs::write(&path, "KEY=1\nREF=$HOME\nPEM=\"a\nNOT_A_KEY=b\"\n")?;
        assert_eq!(count_missing_env_keys(&path, &keys), Some(2));
        Ok(())
    }

    #[test]
    fn a_malformed_dotenv_file_is_unreadable_not_ready() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join(".env");
        let keys = ["KEY"].map(str::to_owned).into_iter().collect();
        // The import refuses a file with a syntax error, so it is never ready.
        std::fs::write(&path, "KEY=1\nthis line is not an assignment\n")?;
        assert_eq!(count_missing_env_keys(&path, &keys), None);
        std::fs::write(&path, "KEY=\"unterminated\n")?;
        assert_eq!(count_missing_env_keys(&path, &keys), None);
        Ok(())
    }

    #[test]
    fn ignore_path_expands_home_and_matches_one_segment_per_star()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let home = directory.path().canonicalize()?.join("home");
        let relative: PathBuf = ["Workspaces", "worktrees", "coolify"].into_iter().collect();
        let folder = home.join(&relative);
        let pattern = parse_fleet_ignore_path("~/Workspaces/worktrees/coolify/*", Some(&home))?;
        assert!(pattern.matches(&folder.join("a")));
        assert!(!pattern.matches(&folder));
        assert!(!pattern.matches(&folder.join("a").join("b")));
        assert!(!pattern.matches(&home.with_file_name("other").join(&relative).join("a")));

        let deep = parse_fleet_ignore_path("~/**/node-copy?", Some(&home))?;
        assert!(deep.matches(&home.join("node-copy1")));
        assert!(deep.matches(&home.join("a").join("b").join("node-copy2")));
        assert!(!deep.matches(&home.join("a").join("node-copy")));

        assert!(parse_fleet_ignore_path("~/x", None).is_err());
        assert!(parse_fleet_ignore_path("~other/x", Some(&home)).is_err());
        assert!(parse_fleet_ignore_path("~/b**", Some(&home)).is_err());
        let root = home.ancestors().last().ok_or("fixture root")?;
        assert!(parse_fleet_ignore_path(&root.to_string_lossy(), Some(&home)).is_err());
        Ok(())
    }

    #[cfg(windows)]
    #[test]
    fn ignore_path_preserves_windows_volume() -> Result<(), Box<dyn std::error::Error>> {
        use std::path::Path;

        let parse = |raw| {
            super::parse_fleet_ignore_path_with(raw, None, |_| {
                Err(std::io::ErrorKind::NotFound.into())
            })
        };
        let redirected =
            super::parse_fleet_ignore_path_with(r"Z:\alias\**\copy?", None, |prefix| {
                assert_eq!(prefix, Path::new(r"Z:\alias"));
                Ok(PathBuf::from(r"\\?\Y:\resolved"))
            })?;
        assert!(redirected.matches(Path::new(r"Y:\resolved\nested\copy1")));
        assert!(!redirected.matches(Path::new(r"Z:\resolved\nested\copy1")));

        let drive = parse(r"Z:\locket-test\**\copy?")?;
        assert!(!drive.matches(Path::new(r"Y:\locket-test\nested\copy1")));
        assert!(drive.matches(Path::new(r"\\?\Z:\locket-test\nested\copy1")));
        let verbatim = parse(r"\\?\Z:\locket-test\*\copy?")?;
        assert!(verbatim.matches(Path::new(r"Z:\locket-test\nested\copy1")));

        let unc = super::parse_fleet_ignore_path_with(
            r"\\locket-test.invalid\share\*\copy?",
            None,
            |prefix| {
                assert_eq!(prefix, Path::new(r"\\locket-test.invalid\share"));
                Ok(PathBuf::from(r"\\?\UNC\locket-test.invalid\share"))
            },
        )?;
        assert!(unc.matches(Path::new(r"\\?\UNC\locket-test.invalid\share\nested\copy1")));

        let share = parse(r"\\?\UNC\locket-test.invalid\share\*\copy?")?;
        assert!(!share.matches(Path::new(r"\\locket-test.invalid\other\nested\copy1")));
        assert!(!share.matches(Path::new(r"\\other.invalid\share\nested\copy1")));
        assert!(!share.matches(Path::new(r"Z:\nested\copy1")));
        assert!(share.matches(Path::new(r"\\locket-test.invalid\share\nested\copy1")));
        Ok(())
    }

    #[test]
    fn glob_segment_supports_star_and_question_mark() {
        assert!(glob_segment_matches("*", ""));
        assert!(glob_segment_matches("bitgem*copy", "bitgem-recovery copy"));
        assert!(glob_segment_matches("a?c", "abc"));
        assert!(!glob_segment_matches("a?c", "ac"));
        assert!(!glob_segment_matches("*.env", "x.envy"));
        assert!(glob_segment_matches("**", "anything"));
    }

    #[test]
    fn deployed_profiles_are_not_runnable_locally() {
        for name in ["prod", "Production", "staging", "STAGE"] {
            assert!(!profile_runnable_locally(name, "dev", 5), "{name}");
        }
        assert!(profile_runnable_locally("dev", "dev", 0));
        assert!(!profile_runnable_locally("admin", "dev", 0));
        assert!(profile_runnable_locally("admin", "dev", 1));
    }

    const DEFAULT_PROFILE: &str = "dev";

    /// The three ways a target profile is treated by readiness.
    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum ProfileKind {
        /// The project's default profile, always runnable locally.
        Default,
        /// Named like a deployed environment, never runnable locally unless it
        /// is the default profile.
        ProdLike,
        /// Any other profile: runnable once a policy has run under it.
        Other,
    }

    /// Target profile names per kind, including case variants.
    const PROFILES: &[(&str, ProfileKind)] = &[
        ("dev", ProfileKind::Default),
        ("DEV", ProfileKind::Default),
        ("prod", ProfileKind::ProdLike),
        ("Production", ProfileKind::ProdLike),
        ("staging", ProfileKind::ProdLike),
        ("STAGE", ProfileKind::ProdLike),
        ("admin", ProfileKind::Other),
        ("preview", ProfileKind::Other),
    ];
    const ATTEMPTS: [usize; 2] = [0, 3];
    const VERIFIED: [usize; 2] = [0, 2];
    const ENV_PROBES: [usize; 2] = [0, 1];
    const MISSING_KEYS: [Option<usize>; 3] = [Some(0), Some(2), None];

    /// One point of the readiness input space.
    #[derive(Clone, Copy, Debug)]
    struct Case {
        profile: &'static str,
        kind: ProfileKind,
        attempts: usize,
        verified: usize,
        env_probes: usize,
        missing_keys: Option<usize>,
        is_non_dotenv: bool,
        target_profile_missing: bool,
    }

    impl Case {
        /// The file is a dotenv file whose every key name exists in an existing
        /// target profile.
        const fn names_match(&self) -> bool {
            !self.is_non_dotenv
                && !self.target_profile_missing
                && matches!(self.missing_keys, Some(0))
        }
    }

    fn all_cases() -> Vec<Case> {
        let mut cases = Vec::new();
        for &(profile, kind) in PROFILES {
            for attempts in ATTEMPTS {
                for verified in VERIFIED {
                    for env_probes in ENV_PROBES {
                        for missing_keys in MISSING_KEYS {
                            for is_non_dotenv in [false, true] {
                                for target_profile_missing in [false, true] {
                                    cases.push(Case {
                                        profile,
                                        kind,
                                        attempts,
                                        verified,
                                        env_probes,
                                        missing_keys,
                                        is_non_dotenv,
                                        target_profile_missing,
                                    });
                                }
                            }
                        }
                    }
                }
            }
        }
        cases
    }

    /// Builds the file the way `classify_env_file` does and scores it.
    fn classify(case: Case) -> (bool, Option<&'static str>) {
        let runnable_locally =
            profile_runnable_locally(case.profile, DEFAULT_PROFILE, case.attempts);
        let file = FleetEnvFile {
            rel_path: format!(".env.{}", case.profile),
            target_profile: case.profile.to_owned(),
            target_profile_missing: case.target_profile_missing,
            target_profile_verified_runs: case.verified,
            target_profile_env_probes: case.env_probes,
            runnable_locally,
            world_or_group_readable_mode: None,
            missing_keys_in_profile: case.missing_keys,
            is_non_dotenv: case.is_non_dotenv,
            template_like: false,
            ready_by: None,
            empty: false,
            conflict_keys: Vec::new(),
            duplicate_keys: Vec::new(),
        };
        (runnable_locally, file_ready_by(&file).map(ReadyBy::as_str))
    }

    /// The readiness table, written out per profile kind.
    const fn expected_ready_by(case: Case) -> Option<&'static str> {
        // Whether matching names alone make the file ready.
        let names_alone = match case.kind {
            ProfileKind::Default => false,
            ProfileKind::ProdLike => true,
            ProfileKind::Other => case.attempts == 0,
        };
        if !case.names_match() {
            None
        } else if case.verified > 0 {
            Some("verified_run")
        } else if case.env_probes > 0 {
            Some("env_probe")
        } else if names_alone {
            Some("names_match")
        } else {
            None
        }
    }

    #[test]
    fn profile_runnable_locally_table_covers_every_kind_and_attempt_count() {
        for &(profile, kind) in PROFILES {
            for attempts in [0, 1, 7] {
                let expected = match kind {
                    ProfileKind::Default => true,
                    ProfileKind::ProdLike => false,
                    ProfileKind::Other => attempts > 0,
                };
                assert_eq!(
                    profile_runnable_locally(profile, DEFAULT_PROFILE, attempts),
                    expected,
                    "{profile} ({kind:?}) attempts={attempts}"
                );
            }
        }
        // Every deployed-environment name is covered, in any case, and is
        // runnable when it is itself the default profile.
        for name in NON_RUNNABLE_PROFILE_NAMES {
            for variant in [(*name).to_owned(), name.to_ascii_uppercase()] {
                assert!(!profile_runnable_locally(&variant, DEFAULT_PROFILE, 0), "{variant}");
                assert!(!profile_runnable_locally(&variant, DEFAULT_PROFILE, 9), "{variant}");
                for attempts in [0, 9] {
                    assert!(profile_runnable_locally(&variant, name, attempts), "{variant}");
                }
            }
        }
        // A deployed-environment substring is not a deployed-environment name.
        for name in ["prod-replica", "preprod", "staging2", "dev-prod"] {
            assert!(!profile_runnable_locally(name, DEFAULT_PROFILE, 0), "{name}");
            assert!(profile_runnable_locally(name, DEFAULT_PROFILE, 1), "{name}");
        }
    }

    #[test]
    fn file_ready_by_table_is_exhaustive() {
        let cases = all_cases();
        assert_eq!(cases.len(), PROFILES.len() * 2 * 2 * 2 * 3 * 2 * 2);
        for case in cases {
            let (_, ready_by) = classify(case);
            assert_eq!(ready_by, expected_ready_by(case), "{case:?}");
        }
    }

    #[test]
    fn ready_files_always_exist_in_their_profile_with_matching_dotenv_names() {
        for case in all_cases() {
            let (_, ready_by) = classify(case);
            if ready_by.is_some() {
                assert!(!case.target_profile_missing, "{case:?}");
                assert_eq!(case.missing_keys, Some(0), "{case:?}");
                assert!(!case.is_non_dotenv, "{case:?}");
            }
            // An unreadable file never counts as matching, even after a verified run.
            if case.missing_keys.is_none() {
                assert_eq!(ready_by, None, "{case:?}");
            }
        }
    }

    #[test]
    fn default_profile_files_are_ready_only_through_run_evidence() {
        for case in all_cases().into_iter().filter(|case| case.kind == ProfileKind::Default) {
            let (runnable_locally, ready_by) = classify(case);
            assert!(runnable_locally, "{case:?}");
            assert!(
                matches!(ready_by, None | Some("verified_run" | "env_probe")),
                "{case:?}: {ready_by:?}"
            );
            if case.names_match() {
                assert_eq!(
                    ready_by.is_some(),
                    case.verified > 0 || case.env_probes > 0,
                    "{case:?}"
                );
            }
        }
    }

    #[test]
    fn deployed_profile_files_are_never_gated_on_a_verified_run() {
        for case in all_cases().into_iter().filter(|case| case.kind == ProfileKind::ProdLike) {
            let (runnable_locally, ready_by) = classify(case);
            assert!(!runnable_locally, "{case:?}");
            // Matching names alone make the file ready, whatever the run history.
            assert_eq!(ready_by.is_some(), case.names_match(), "{case:?}");
            if case.names_match() && case.verified == 0 && case.env_probes == 0 {
                assert_eq!(ready_by, Some("names_match"), "{case:?}");
            }
        }
    }

    #[test]
    fn other_profile_files_need_a_verified_run_once_a_policy_has_run_under_them() {
        for case in all_cases().into_iter().filter(|case| case.kind == ProfileKind::Other) {
            let (runnable_locally, ready_by) = classify(case);
            assert_eq!(runnable_locally, case.attempts > 0, "{case:?}");
            if case.names_match() && case.attempts > 0 && case.verified == 0 && case.env_probes == 0
            {
                assert_eq!(ready_by, None, "a failed run must not count: {case:?}");
            }
        }
    }

    #[test]
    fn a_verified_run_takes_precedence_over_a_names_match() {
        for case in all_cases().into_iter().filter(|case| case.names_match() && case.verified > 0) {
            assert_eq!(classify(case).1, Some("verified_run"), "{case:?}");
        }
    }

    /// An env probe is weaker than a verified run and stronger than a names match.
    #[test]
    fn an_env_probe_ranks_between_a_verified_run_and_a_names_match() {
        for case in all_cases()
            .into_iter()
            .filter(|case| case.names_match() && case.verified == 0 && case.env_probes > 0)
        {
            assert_eq!(classify(case).1, Some("env_probe"), "{case:?}");
        }
    }

    /// A default profile named like a deployed environment is still the
    /// profile `locket run` uses, so its files become ready only through a
    /// verified run, never on a key-name match alone.
    #[test]
    fn default_profile_named_like_a_deployment_is_ready_only_by_a_verified_run() {
        for default in ["prod", "Production", "staging", "STAGE"] {
            for attempts in [0, 4] {
                assert!(profile_runnable_locally(default, default, attempts), "{default}");
            }
            // The same name is still deployed when it is not the default.
            assert!(!profile_runnable_locally(default, DEFAULT_PROFILE, 4), "{default}");
            for verified in [0, 1] {
                let file = FleetEnvFile {
                    rel_path: ".env".to_owned(),
                    target_profile: default.to_owned(),
                    target_profile_missing: false,
                    target_profile_verified_runs: verified,
                    target_profile_env_probes: 0,
                    runnable_locally: profile_runnable_locally(default, default, verified),
                    world_or_group_readable_mode: None,
                    missing_keys_in_profile: Some(0),
                    is_non_dotenv: false,
                    template_like: false,
                    ready_by: None,
                    empty: false,
                    conflict_keys: Vec::new(),
                    duplicate_keys: Vec::new(),
                };
                let expected = (verified > 0).then_some("verified_run");
                assert_eq!(file_ready_by(&file).map(ReadyBy::as_str), expected, "{default}");
            }
        }
    }
}
