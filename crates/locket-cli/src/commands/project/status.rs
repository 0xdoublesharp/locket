//! `locket status` command.

use std::io::Write;
use std::path::Path;

use locket_store::ProfileRecord;
use serde_json::{Value, json};

use crate::commands::agent::{
    agent_snapshot_version, agent_version_mismatch_warning, request_project_status_snapshot,
    request_status_snapshot,
};
use crate::commands::config::spec::read_user_config;
use crate::commands::discovery::{global_vault_project, read_metadata_store};
use crate::commands::scan::scanner;
use crate::{
    CliError, EXAMPLE_FILE, LOCKET_TOML, ResolvedProject, RuntimeContext, active_secrets_by_name,
    agent_socket_path, config_bool_value, invalid_policy_error, open_store, privacy_alias,
    read_policy_document, resolve_project, root_hash,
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
    if scan {
        status["scan_warnings"] = json!(status_scan_warning_count(&resolved.root)?);
    }
    Ok(status)
}

pub fn status_with_scan(
    context: &RuntimeContext,
    output: &mut impl Write,
    scan: bool,
) -> Result<(), CliError> {
    let Some(resolved) = resolve_project(&context.cwd)? else {
        writeln!(output, "locket: not initialized")?;
        writeln!(output, "next_action: run locket init")?;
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
        "run locket init to resume local metadata setup"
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

struct FleetEnvFile {
    rel_path: String,
    target_profile: String,
    target_profile_missing: bool,
    target_profile_runs: usize,
    world_or_group_readable_mode: Option<u32>,
    missing_keys_in_profile: usize,
    is_non_dotenv: bool,
}

struct FleetProfileInfo {
    name: String,
    keys: std::collections::BTreeSet<String>,
    policy_runs: usize,
}

struct FleetProjectRow {
    name: String,
    project_id: String,
    root: Option<String>,
    state: &'static str,
    active_secrets: usize,
    policies_total: usize,
    policy_runs: usize,
    pending_policies: Vec<String>,
    broken_profiles: Vec<String>,
    env_files_on_disk: Vec<FleetEnvFile>,
}

struct UnmanagedEnvFile {
    name: String,
    is_non_dotenv: bool,
    is_git_tracked: bool,
}

struct UnmanagedEnvDir {
    path: String,
    env_files: Vec<UnmanagedEnvFile>,
}

struct FleetSummary {
    rows: Vec<FleetProjectRow>,
    unmanaged: Vec<UnmanagedEnvDir>,
    archived: usize,
    ready_to_archive: usize,
    staged: usize,
    pending_approval: usize,
    broken_profiles: usize,
    needs_policy: usize,
    missing_root: usize,
}

fn collect_fleet_summary(
    context: &RuntimeContext,
    scan_unmanaged: Option<&Path>,
) -> Result<FleetSummary, CliError> {
    let mut summary = FleetSummary {
        rows: Vec::new(),
        unmanaged: Vec::new(),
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
        let abs = crate::absolutize(&context.cwd, dir);
        let root = abs.canonicalize().unwrap_or(abs);
        summary.unmanaged = find_unmanaged_env_dirs(&root, &registered_roots);
    }
    Ok(summary)
}

fn inspect_project_policies(
    store: &locket_store::Store,
    project_id: &str,
    resolved: &ResolvedProject,
) -> (usize, Vec<String>, Vec<String>) {
    let toml_path = resolved.root.join(LOCKET_TOML);
    let mut policies_total = 0_usize;
    let mut pending_policies = Vec::new();
    let mut ignore_files = Vec::new();
    if let Ok(raw) = crate::commands::policy::read_locket_toml(&toml_path)
        && let Ok(parsed) = locket_core::PolicyDocument::from_toml_value(&raw)
    {
        policies_total = parsed.commands.len();
        ignore_files = parsed.ignore_import_files;
        for name in parsed.commands.keys() {
            let approved = locket_core::policy::policy_source_digest(&raw, name)
                .ok()
                .and_then(|digest| {
                    store.get_command_policy_index(project_id, name).ok().flatten().map(|idx| {
                        crate::commands::policy::policy_index_matches_source(
                            &idx, resolved, &raw, name, &digest,
                        )
                        .unwrap_or(false)
                    })
                })
                .unwrap_or(false);
            if !approved {
                pending_policies.push(name.clone());
            }
        }
    }
    (policies_total, pending_policies, ignore_files)
}

fn inspect_fleet_project(
    store: &locket_store::Store,
    project: &locket_store::ProjectRecord,
) -> Result<FleetProjectRow, CliError> {
    let profiles = store.list_profiles(&project.id)?;
    let runs_by_profile_id = count_policy_runs_by_profile(store, &project.id);
    let mut active_secrets = 0_usize;
    let mut profile_infos = std::collections::BTreeMap::new();
    let mut broken_profiles = Vec::new();
    for profile in &profiles {
        let names = active_secrets_by_name(store, &project.id, &profile.id)?;
        active_secrets += names.len();
        let keys: std::collections::BTreeSet<String> = names.into_keys().collect();
        let runs = runs_by_profile_id.get(&profile.id).copied().unwrap_or(0);
        profile_infos.insert(
            profile.name.to_ascii_lowercase(),
            FleetProfileInfo { name: profile.name.clone(), keys, policy_runs: runs },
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
    let policy_runs: usize = runs_by_profile_id.values().sum();

    let resolved = crate::commands::discovery::trusted_project_config(store, &project.id)?;
    let Some(resolved) = resolved else {
        let state = if broken_profiles.is_empty() { "missing_root" } else { "broken_profiles" };
        return Ok(FleetProjectRow {
            name: project.name.clone(),
            project_id: project.id.clone(),
            root: None,
            state,
            active_secrets,
            policies_total: 0,
            policy_runs,
            pending_policies: Vec::new(),
            broken_profiles,
            env_files_on_disk: Vec::new(),
        });
    };

    let default_profile = resolved.config.default_profile.as_str();
    let (policies_total, pending_policies, ignore_files) =
        inspect_project_policies(store, &project.id, &resolved);
    let env_files_on_disk = list_live_env_files_recursive(
        &resolved.root,
        default_profile,
        &profile_infos,
        &ignore_files,
    );

    let any_unready_file = env_files_on_disk.iter().any(|file| {
        file.missing_keys_in_profile > 0
            || file.target_profile_missing
            || file.target_profile_runs == 0
            || file.is_non_dotenv
    });
    let state = if !broken_profiles.is_empty() {
        "broken_profiles"
    } else if !pending_policies.is_empty() {
        "pending_approval"
    } else if policies_total == 0 {
        "needs_policy"
    } else if env_files_on_disk.is_empty() {
        "archived"
    } else if any_unready_file || policy_runs == 0 {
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
        policy_runs,
        pending_policies,
        broken_profiles,
        env_files_on_disk,
    })
}

fn count_policy_runs_by_profile(
    store: &locket_store::Store,
    project_id: &str,
) -> std::collections::BTreeMap<String, usize> {
    let mut counts = std::collections::BTreeMap::new();
    let Ok(mut stmt) = store.connection().prepare(
        "SELECT COALESCE(profile_id, ''), COUNT(*) FROM audit_log \
         WHERE project_id = ?1 AND action IN ('EXEC', 'PREPARE_EXEC') AND status = 'SUCCESS' \
         GROUP BY profile_id",
    ) else {
        return counts;
    };
    let Ok(rows) = stmt.query_map(rusqlite::params![project_id], |row| {
        Ok((row.get::<_, String>(0)?, row.get::<_, i64>(1)?))
    }) else {
        return counts;
    };
    for row in rows.flatten() {
        if let Ok(count) = usize::try_from(row.1) {
            counts.insert(row.0, count);
        }
    }
    counts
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

fn count_missing_env_keys(path: &Path, vault_keys: &std::collections::BTreeSet<String>) -> usize {
    let Ok(meta) = std::fs::symlink_metadata(path) else { return 0 };
    if !meta.is_file() || meta.len() > 256 * 1024 {
        return 0;
    }
    let Ok(text) = std::fs::read_to_string(path) else { return 0 };
    let mut missing = 0_usize;
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let line = line.strip_prefix("export ").map_or(line, str::trim_start);
        let Some((raw_key, _)) = line.split_once('=') else { continue };
        let key = raw_key.trim();
        if locket_core::SecretName::new(key).is_ok() && !vault_keys.contains(key) {
            missing += 1;
        }
    }
    missing
}

#[cfg(unix)]
fn world_or_group_readable_mode(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    let mode = std::fs::symlink_metadata(path).ok()?.permissions().mode() & 0o777;
    (mode & 0o077 != 0).then_some(mode)
}

#[cfg(not(unix))]
fn world_or_group_readable_mode(_path: &Path) -> Option<u32> {
    None
}

fn list_live_env_files_recursive(
    root: &Path,
    default_profile: &str,
    profile_infos: &std::collections::BTreeMap<String, FleetProfileInfo>,
    ignore_files: &[String],
) -> Vec<FleetEnvFile> {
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
    let empty_keys = std::collections::BTreeSet::new();
    let mut found = Vec::new();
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
                // Stop at nested Locket projects: they track their own env files.
                if path != root && path.join(LOCKET_TOML).is_file() {
                    continue;
                }
                visited += 1;
                stack.push((path, depth + 1));
            } else if meta.is_file() && is_live_env_filename(name) {
                let rel_path = path
                    .strip_prefix(root)
                    .map_or_else(|_| name.to_owned(), |p| p.display().to_string());
                if ignore_files.iter().any(|pat| pat == &rel_path || pat == name) {
                    continue;
                }
                let is_non_dotenv = is_non_dotenv_env_filename(name);
                let (target_profile, info) = if let Some((canonical, aliases)) =
                    crate::commands::secrets::import::env_file_profile_hint(name)
                {
                    let matched = aliases
                        .iter()
                        .find_map(|alias| profile_infos.get(&alias.to_ascii_lowercase()));
                    let label = matched.map_or_else(|| canonical.to_owned(), |i| i.name.clone());
                    (label, matched)
                } else if let Some(custom) =
                    crate::commands::secrets::import::match_custom_env_file_profile(
                        name,
                        profile_infos.values().map(|i| i.name.as_str()),
                    )
                {
                    let matched = profile_infos.get(&custom.to_ascii_lowercase());
                    (custom, matched)
                } else {
                    let matched = profile_infos.get(&default_profile.to_ascii_lowercase());
                    (default_profile.to_owned(), matched)
                };
                let (target_profile_missing, target_profile_runs, keys) = info
                    .map_or((true, 0, &empty_keys), |info| (false, info.policy_runs, &info.keys));
                let missing_keys_in_profile =
                    if is_non_dotenv { 0 } else { count_missing_env_keys(&path, keys) };
                found.push(FleetEnvFile {
                    rel_path,
                    target_profile,
                    target_profile_missing,
                    target_profile_runs,
                    world_or_group_readable_mode: world_or_group_readable_mode(&path),
                    missing_keys_in_profile,
                    is_non_dotenv,
                });
            }
        }
    }
    found.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
    found
}

fn find_unmanaged_env_dirs(
    scan_root: &Path,
    registered_roots: &std::collections::BTreeSet<std::path::PathBuf>,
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
    let mut queue = std::collections::VecDeque::from([(scan_root.to_path_buf(), 0_usize)]);
    let mut visited = 0_usize;
    while let Some((dir, depth)) = queue.pop_front() {
        let is_registered = registered_roots.contains(&dir) || dir.join(LOCKET_TOML).is_file();
        if is_registered {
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
                env_files.push(UnmanagedEnvFile {
                    name: name.to_owned(),
                    is_non_dotenv: is_non_dotenv_env_filename(name),
                    is_git_tracked: false,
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
            found.push(UnmanagedEnvDir { path: dir.display().to_string(), env_files });
        }
        if depth < MAX_DEPTH {
            subdirs.sort_unstable();
            for sub in subdirs {
                if visited >= MAX_DIRS {
                    break;
                }
                visited += 1;
                queue.push_back((sub, depth + 1));
            }
        }
    }
    found.sort_by(|left, right| left.path.cmp(&right.path));
    found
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

fn build_fleet_next_commands(summary: &FleetSummary) -> (Vec<String>, Option<String>) {
    let mut repairs = Vec::new();
    let mut refresh_projects = Vec::new();
    for row in &summary.rows {
        let selector = crate::support::handoff::shell_quote(&row.name);
        for profile in &row.broken_profiles {
            repairs.push(format!("locket profile create {profile} --project {selector}"));
        }
        if !row.pending_policies.is_empty() {
            refresh_projects.push(format!("--project {selector}"));
        }
    }
    let refresh_cmd = (!refresh_projects.is_empty())
        .then(|| format!("locket policy refresh --all {}", refresh_projects.join(" ")));
    (repairs, refresh_cmd)
}

pub fn fleet_status_json(
    context: &RuntimeContext,
    scan_unmanaged: Option<&Path>,
) -> Result<Value, CliError> {
    let summary = collect_fleet_summary(context, scan_unmanaged)?;
    let (repairs, refresh_cmd) = build_fleet_next_commands(&summary);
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
                        "target_profile_runs": file.target_profile_runs,
                        "missing_keys_in_profile": file.missing_keys_in_profile,
                        "missing_keys_in_vault": file.missing_keys_in_profile,
                        "comparison": "names_only",
                        "format": if file.is_non_dotenv { "non_dotenv" } else { "dotenv" },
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
                "policy_runs": row.policy_runs,
                "pending_policies": row.pending_policies,
                "broken_profiles": row.broken_profiles,
                "env_files_on_disk": env_files,
            })
        })
        .collect();
    let unmanaged: Vec<Value> = summary
        .unmanaged
        .iter()
        .map(|entry| {
            let names: Vec<&str> = entry.env_files.iter().map(|f| f.name.as_str()).collect();
            let details: Vec<Value> = entry
                .env_files
                .iter()
                .map(|f| {
                    json!({
                        "name": f.name,
                        "format": if f.is_non_dotenv { "non_dotenv" } else { "dotenv" },
                        "git_tracked": f.is_git_tracked,
                    })
                })
                .collect();
            json!({ "path": entry.path, "env_files": names, "files": details })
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
            "unmanaged_dirs": summary.unmanaged.len(),
        },
        "projects": projects,
        "unmanaged": unmanaged,
        "next_commands": {
            "repair_profiles": repairs,
            "refresh_policies": refresh_cmd,
        },
    }))
}

fn format_env_file_summary(files: &[FleetEnvFile]) -> String {
    files
        .iter()
        .map(|file| {
            let mut tags = Vec::new();
            if file.is_non_dotenv {
                tags.push("not dotenv format, cannot be imported".to_owned());
            } else if file.target_profile_missing {
                tags.push(format!(
                    "{} not in profile '{}' (profile missing)",
                    file.missing_keys_in_profile, file.target_profile
                ));
            } else if file.missing_keys_in_profile > 0 {
                tags.push(format!(
                    "{} not in profile '{}'",
                    file.missing_keys_in_profile, file.target_profile
                ));
            } else if file.target_profile_runs == 0 {
                tags.push(format!("profile '{}': 0 runs", file.target_profile));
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
                "{} policy runs; env files: {}",
                row.policy_runs,
                format_env_file_summary(&row.env_files_on_disk)
            ),
            "needs_policy" => {
                if row.env_files_on_disk.is_empty() {
                    "no policies configured (no .env on disk)".to_owned()
                } else {
                    format!(
                        "no policies configured ({})",
                        format_env_file_summary(&row.env_files_on_disk)
                    )
                }
            }
            "archived" => format!("{} policies approved, 0 .env on disk", row.policies_total),
            _ => "no trusted root on disk".to_owned(),
        };
        writeln!(
            output,
            "  [{:16}] {} ({} secrets) — {detail}",
            row.state, row.name, row.active_secrets
        )?;
    }
    if !summary.unmanaged.is_empty() {
        writeln!(output, "unmanaged plaintext ({} directories):", summary.unmanaged.len())?;
        for entry in &summary.unmanaged {
            let formatted = entry
                .env_files
                .iter()
                .map(|file| {
                    let mut tags = Vec::new();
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
            writeln!(output, "  {} — {formatted}", entry.path)?;
        }
    }
    let (repairs, refresh_cmd) = build_fleet_next_commands(&summary);
    for cmd in repairs {
        writeln!(output, "next_repair: {cmd}")?;
    }
    if let Some(cmd) = refresh_cmd {
        writeln!(output, "next_refresh: {cmd}")?;
    }
    writeln!(
        output,
        "env_comparison: names_only (values not checked while locked; use `locket import --archive-if-matching` to verify values)"
    )?;
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}
