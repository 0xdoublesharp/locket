use std::fs;
use std::io::{self, Write};
#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::str::FromStr;

use flate2::Compression;
use flate2::write::GzEncoder;
use locket_core::PROJECT_CONFIG_SCHEMA_VERSION;
use locket_crypto::KeyPurpose;
use locket_store::{AuditWrite, RuntimeSessionSecretNameRetention, SCHEMA_VERSION};
use serde_json::{Value, json};

use crate::commands::agent::{agent_snapshot_version, request_status_snapshot};
use crate::commands::config::spec::{
    CONFIG_KEY_SPECS, UNLOCK_CONFIG_CONFLICT, config_get_value, read_user_config,
    unlock_max_conflict,
};
use crate::runtime::error::corrupt_db_error;
use crate::{
    CliError, GITIGNORE_FILE, HOOK_BEGIN, LOCKET_TOML, RuntimeContext, absolutize, agent_log_path,
    agent_pid_path, agent_socket_path, format_hex, git_dir_for_worktree, invalid_reference_error,
    metadata_invalid_error, now_unix_nanos, open_store, privacy_alias,
    privacy_redact_names_enabled, read_project_config, resolve_project, root_hash,
};

const SKIPPED_LOCKED_CHECKS: [&str; 5] = [
    "audit_hmac_verification",
    "key_unwrap_probe",
    "recovery_envelope_decryptability",
    "known_value_scanner_readiness",
    "bundle_decryptability",
];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CheckStatus {
    Pass,
    Warn,
    Fail,
    Skip,
    /// Worth knowing, but not a problem: never a warning or a failure.
    Info,
}

/// Who reads the check details: the local terminal, or a shareable bundle
/// that must not name local file paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum DetailScope {
    Local,
    Shareable,
}

#[derive(Debug)]
struct DiagnosticCheck {
    name: &'static str,
    status: CheckStatus,
    critical: bool,
    detail: String,
    /// Per-item details shown only in `doctor --json` (`items`), so one
    /// check can summarise many projects in text.
    items: Vec<String>,
}

impl DiagnosticCheck {
    fn pass(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: CheckStatus::Pass,
            critical: false,
            detail: detail.into(),
            items: Vec::new(),
        }
    }

    fn warn(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: CheckStatus::Warn,
            critical: false,
            detail: detail.into(),
            items: Vec::new(),
        }
    }

    fn fail(name: &'static str, critical: bool, detail: impl Into<String>) -> Self {
        Self { name, status: CheckStatus::Fail, critical, detail: detail.into(), items: Vec::new() }
    }

    fn skip(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: CheckStatus::Skip,
            critical: false,
            detail: detail.into(),
            items: Vec::new(),
        }
    }

    fn info(name: &'static str, detail: impl Into<String>) -> Self {
        Self {
            name,
            status: CheckStatus::Info,
            critical: false,
            detail: detail.into(),
            items: Vec::new(),
        }
    }
}

#[derive(Clone, Copy, Debug, Default)]
struct DiagnosticCounts {
    pass: u32,
    warn: u32,
    fail: u32,
    skip: u32,
    info: u32,
    critical_fail: u32,
}

impl DiagnosticCounts {
    const fn record(&mut self, check: &DiagnosticCheck) {
        match check.status {
            CheckStatus::Pass => self.pass += 1,
            CheckStatus::Warn => self.warn += 1,
            CheckStatus::Fail => {
                self.fail += 1;
                if check.critical {
                    self.critical_fail += 1;
                }
            }
            CheckStatus::Skip => self.skip += 1,
            CheckStatus::Info => self.info += 1,
        }
    }

    const fn exit_code(self) -> u8 {
        if self.critical_fail > 0 {
            2
        } else if self.fail > 0 {
            1
        } else {
            0
        }
    }
}

#[derive(Debug)]
struct DiagnosticReport {
    checks: Vec<DiagnosticCheck>,
    counts: DiagnosticCounts,
}

impl DiagnosticReport {
    fn new(checks: Vec<DiagnosticCheck>) -> Self {
        let mut counts = DiagnosticCounts::default();
        for check in &checks {
            counts.record(check);
        }
        Self { checks, counts }
    }

    const fn exit_code(&self) -> u8 {
        self.counts.exit_code()
    }

    fn as_json(&self) -> Value {
        json!({
            "schema_version": 1,
            "counts": {
                "pass": self.counts.pass,
                "warn": self.counts.warn,
                "fail": self.counts.fail,
                "skip": self.counts.skip,
                "info": self.counts.info,
                "critical_fail": self.counts.critical_fail,
            },
            "checks": self.checks.iter().map(|check| {
                let mut value = json!({
                    "name": check.name,
                    "status": status_label(check.status),
                    "critical": check.critical,
                    "detail": check.detail,
                });
                if !check.items.is_empty() {
                    value["items"] = json!(check.items);
                }
                value
            }).collect::<Vec<_>>(),
        })
    }

    fn audit_metadata(&self) -> Value {
        json!({
            "schema_version": 1,
            "action": "DOCTOR",
            "status": if self.counts.fail == 0 { "SUCCESS" } else { "FAILED" },
            "command": "doctor",
            "check_names": self.checks.iter().map(|check| check.name).collect::<Vec<_>>(),
            "pass_count": self.counts.pass,
            "warn_count": self.counts.warn,
            "fail_count": self.counts.fail,
            "skip_count": self.counts.skip,
            "critical_fail_count": self.counts.critical_fail,
        })
    }
}

/// Flags of `locket doctor`.
#[derive(Clone, Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
pub struct DoctorOptions {
    pub fix: bool,
    pub prune_runtime_session_secret_names: bool,
    pub prune_legacy_keychain: bool,
    pub dry_run: bool,
    /// List and delete every legacy item, not only provenance-verified ones.
    pub include_unrelated: bool,
    /// An old Locket home to compare legacy items against (read-only).
    pub old_store: Option<PathBuf>,
    pub json: bool,
}

pub fn doctor_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    options: &DoctorOptions,
) -> Result<u8, CliError> {
    // A side-by-side home deletes no legacy item: the default home may
    // still need it. Listing with --dry-run stays allowed.
    if options.prune_legacy_keychain && !options.dry_run {
        crate::commands::default_home::refuse_legacy_delete(context)?;
    }
    // No agent may start while legacy Keychain items are deleted.
    let _startup = (options.prune_legacy_keychain && !options.dry_run)
        .then(|| {
            crate::commands::agent::exclude_agent_startup(context, "prune legacy Keychain items")
        })
        .transpose()?;
    if options.include_unrelated {
        return crate::commands::legacy_items::prune_including_unrelated(
            context,
            output,
            options.old_store.as_deref(),
            options.dry_run,
        );
    }
    let (result, keychain) = crate::runtime::keychain_report::with_keychain_counts(|| {
        flush_pending_run_audits_if_available(context);
        let report = collect_diagnostics(context, options, DetailScope::Local);
        write_doctor_audit_if_available(context, &report).map(|()| report)
    });
    let report = result?;
    if options.json {
        let mut value = report.as_json();
        value["keychain"] = keychain.to_json();
        crate::runtime::locket_home::annotate_json(context, &mut value);
        value["exit_code"] = Value::from(report.exit_code());
        value["metadata_only"] = Value::Bool(true);
        serde_json::to_writer(&mut *output, &value)?;
        writeln!(output)?;
    } else {
        write_doctor_report(output, &report)?;
    }
    Ok(report.exit_code())
}

pub fn debug_bundle_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    redacted: bool,
    output_path: Option<&str>,
) -> Result<(), CliError> {
    if !redacted {
        return Err(invalid_reference_error(
            "debug bundle currently requires --redacted; unredacted bundles are not supported",
        ));
    }

    // A bundle is meant to be shared: no local file paths in check details.
    let diagnostics =
        collect_diagnostics(context, &DoctorOptions::default(), DetailScope::Shareable);
    let project = resolve_project(&context.cwd)?;
    let redact_names = privacy_redact_names_enabled(context, false)?;
    let alias_replacements =
        debug_bundle_alias_replacements(context, project.as_ref(), redact_names);
    let user_config = read_user_config(context).unwrap_or_default();
    let config_keys = CONFIG_KEY_SPECS
        .iter()
        .filter_map(|spec| config_key_is_set(&user_config, spec.key).then_some(spec.key))
        .collect::<Vec<_>>();
    let audit_actions = project.as_ref().map_or_else(Vec::new, |project| {
        open_store(context).map_or_else(
            |_| Vec::new(),
            |store| {
                store
                    .list_recent_audit_actions(project.config.project_id.as_str(), 25)
                    .unwrap_or_default()
            },
        )
    });
    let project_json = project.as_ref().map(|project| {
        let project_label =
            debug_bundle_alias(&alias_replacements, project.config.project_id.as_str());
        let project_name = debug_bundle_alias(&alias_replacements, &project.config.name);
        let default_profile =
            debug_bundle_alias(&alias_replacements, project.config.default_profile.as_str());
        json!({
            "id": project_label,
            "name": project_name,
            "default_profile": default_profile,
            "root_kind": "project_root",
            "root_hash": root_hash(&project.root).map(|hash| format_hex(&hash)).ok(),
        })
    });
    let diagnostics_json = redact_debug_bundle_value(diagnostics.as_json(), &alias_replacements);
    let bundle = json!({
        "schema_version": 1,
        "redacted": true,
        "versions": {
            "locket_cli": env!("CARGO_PKG_VERSION"),
            "project_config_schema": PROJECT_CONFIG_SCHEMA_VERSION,
            "store_schema": SCHEMA_VERSION,
        },
        "platform": {
            "os": std::env::consts::OS,
            "arch": std::env::consts::ARCH,
            "cwd_kind": "current_working_directory",
            "store_path_hash": path_hash(&context.store_path),
            "config_path_hash": path_hash(&context.config_path),
        },
        "project": project_json,
        "config_keys": config_keys,
        "recent_audit_actions": audit_actions,
        "agent": agent_metadata(context),
        "diagnostics": diagnostics_json,
    });
    let text = serde_json::to_string_pretty(&bundle)
        .map_err(|error| metadata_invalid_error(error.to_string()))?;

    let path = output_path.map_or_else(
        || default_debug_bundle_path(context),
        |output_path| Ok(absolutize(&context.cwd, Path::new(output_path))),
    )?;
    write_debug_bundle_file(&path, &text)?;
    writeln!(output, "debug_bundle: {}", path.display())?;
    writeln!(output, "redacted: yes")?;

    Ok(())
}

fn debug_bundle_alias_replacements(
    context: &RuntimeContext,
    project: Option<&crate::ResolvedProject>,
    redact_names: bool,
) -> Vec<(String, String)> {
    if !redact_names {
        return Vec::new();
    }
    let Some(project) = project else {
        return Vec::new();
    };

    let project_alias = privacy_alias("project", project.config.project_id.as_str());
    let profile_alias = privacy_alias("profile", project.config.default_profile.as_str());
    let mut replacements = vec![
        (project.config.project_id.to_string(), project_alias.clone()),
        (project.config.name.clone(), project_alias),
        (project.config.default_profile.to_string(), profile_alias),
    ];

    if let Ok(store) = open_store(context)
        && let Ok(Some(profile)) = store.get_profile_by_name(
            project.config.project_id.as_str(),
            project.config.default_profile.as_str(),
        )
    {
        let profile_alias = privacy_alias("profile", &profile.id);
        replacements.push((profile.id, profile_alias.clone()));
        replacements.push((profile.name, profile_alias));
    }

    replacements.retain(|(exact, _)| !exact.is_empty());
    replacements
}

fn debug_bundle_alias(replacements: &[(String, String)], value: &str) -> String {
    replacements
        .iter()
        .find_map(|(exact, alias)| (exact == value).then(|| alias.clone()))
        .unwrap_or_else(|| value.to_owned())
}

fn redact_debug_bundle_value(mut value: Value, replacements: &[(String, String)]) -> Value {
    match &mut value {
        Value::String(text) => {
            for (exact, alias) in replacements {
                *text = text.replace(exact, alias);
            }
        }
        Value::Array(values) => {
            for entry in values {
                *entry = redact_debug_bundle_value(std::mem::take(entry), replacements);
            }
        }
        Value::Object(entries) => {
            for entry in entries.values_mut() {
                *entry = redact_debug_bundle_value(std::mem::take(entry), replacements);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    value
}

#[allow(clippy::too_many_lines)]
fn collect_diagnostics(
    context: &RuntimeContext,
    options: &DoctorOptions,
    scope: DetailScope,
) -> DiagnosticReport {
    let mut checks = Vec::new();
    if read_user_config(context).is_ok_and(|config| unlock_max_conflict(&config)) {
        checks.push(DiagnosticCheck::warn("agent_unlock_max", UNLOCK_CONFIG_CONFLICT));
    }

    match resolve_project(&context.cwd) {
        Ok(Some(project)) => {
            checks.push(DiagnosticCheck::pass(
                "project_resolution",
                format!(
                    "project_id={} root_hash={}",
                    project.config.project_id,
                    root_hash(&project.root)
                        .map_or_else(|_| "unavailable".to_owned(), |hash| format_hex(&hash))
                ),
            ));
            checks.push(check_locket_toml(&project.root.join(LOCKET_TOML)));
            match open_store(context) {
                Ok(store) => {
                    checks.push(DiagnosticCheck::pass(
                        "store_open_schema_bootstrap",
                        format!("schema_version={SCHEMA_VERSION}"),
                    ));
                    let integrity_ok = store
                        .integrity_check()
                        .is_ok_and(|rows| rows.iter().any(|row| row == "ok"));
                    checks.push(if integrity_ok {
                        DiagnosticCheck::pass("sqlite_integrity", "ok")
                    } else {
                        DiagnosticCheck::fail("sqlite_integrity", true, "integrity_check failed")
                    });
                    checks.push(check_bundle_conflict_index(&store));
                    checks.push(match store.get_project(project.config.project_id.as_str()) {
                        Ok(Some(record)) => DiagnosticCheck::pass(
                            "project_store_metadata",
                            format!("project_id={} name={}", record.id, record.name),
                        ),
                        Ok(None) => DiagnosticCheck::fail(
                            "project_store_metadata",
                            false,
                            "project metadata is not present in the local store",
                        ),
                        Err(error) => DiagnosticCheck::fail(
                            "project_store_metadata",
                            false,
                            error.to_string(),
                        ),
                    });
                    checks.push(check_trusted_roots(
                        &store,
                        &project.root,
                        project.config.project_id.as_str(),
                    ));
                    checks.push(check_runtime_session_secret_name_retention(
                        context,
                        &store,
                        project.config.project_id.as_str(),
                        options.prune_runtime_session_secret_names,
                    ));
                    checks.push(check_stranded_env_archives(
                        &store,
                        project.config.project_id.as_str(),
                        scope,
                    ));
                    checks.push(
                        match store.get_profile_by_name(
                            project.config.project_id.as_str(),
                            project.config.default_profile.as_str(),
                        ) {
                            Ok(Some(profile)) => DiagnosticCheck::pass(
                                "default_profile",
                                format!("profile_id={} name={}", profile.id, profile.name),
                            ),
                            Ok(None) => DiagnosticCheck::fail(
                                "default_profile",
                                false,
                                "default profile is missing from the local store",
                            ),
                            Err(error) => {
                                DiagnosticCheck::fail("default_profile", false, error.to_string())
                            }
                        },
                    );
                    checks.push(check_device_private_key_storage(
                        context,
                        &store,
                        project.config.project_id.as_str(),
                    ));
                    checks.push(check_recovery_envelope_freshness(
                        &store,
                        &project.root,
                        project.config.project_id.as_str(),
                    ));
                }
                Err(error) => checks.push(DiagnosticCheck::fail(
                    "store_open_schema_bootstrap",
                    true,
                    error.to_string(),
                )),
            }
            checks.push(check_gitignore(&project.root));
            checks.push(check_pre_commit_hook(&project.root));
        }
        Ok(None) => {
            checks.push(DiagnosticCheck::fail(
                "project_resolution",
                false,
                "no locket.toml found from current directory",
            ));
            match open_store(context) {
                Ok(_) => checks.push(DiagnosticCheck::pass(
                    "store_open_schema_bootstrap",
                    format!("schema_version={SCHEMA_VERSION}"),
                )),
                Err(error) => checks.push(DiagnosticCheck::fail(
                    "store_open_schema_bootstrap",
                    true,
                    error.to_string(),
                )),
            }
        }
        Err(error) => {
            checks.push(DiagnosticCheck::fail("project_resolution", true, error.to_string()));
        }
    }

    if matches!(scope, DetailScope::Local) {
        checks.extend(check_legacy_automation_clients(context, options.fix));
    }
    let agent_snapshot = diagnostic_agent_snapshot(context);
    checks.push(check_agent_placeholder(context));
    checks.push(check_agent_version_match(agent_snapshot.as_ref()));
    checks.push(check_agent_socket_path_matches_spec(context));
    checks.push(check_degraded_audit_log_perms(context));
    checks.push(check_hardening(agent_snapshot.as_ref()));
    checks.push(check_degraded_audit_log(context));
    checks.push(check_pending_run_audits(context));
    checks.extend(check_master_key_wrapping(
        context,
        options.prune_legacy_keychain,
        options.dry_run,
    ));
    checks.extend(check_legacy_keychain_items(context, scope));
    checks.extend(check_locket_home(context, scope));
    checks.extend(check_device_identity(context, scope));
    checks.extend(locket_platform::windows_wrapped_keys_locations().and_then(|(old, current)| {
        wrapped_keys_location_check(&locket_platform::wrapped_keys_location_status(&old, &current))
    }));
    for check in SKIPPED_LOCKED_CHECKS {
        checks.push(DiagnosticCheck::skip(check, "locked-safe metadata-only invocation"));
    }

    DiagnosticReport::new(checks)
}

/// Flags a recovery envelope sealed before this vault's current master key.
///
/// The project-scoped audit and metadata key rows are written when the master
/// key is generated (`init`, including a resumed `init` that generates a new
/// key), with the same timestamp init stamps on a new envelope; `recovery
/// rotate` stamps a later one. Profile key rows are not compared, because a
/// profile created later is legitimately newer than the envelope. Needs no
/// recovery code and reads no Keychain item.
fn check_recovery_envelope_freshness(
    store: &locket_store::Store,
    root: &Path,
    project_id: &str,
) -> DiagnosticCheck {
    const NAME: &str = "recovery_envelope_freshness";
    let envelope = match locket_platform::load_recovery_envelope(
        &root.join(".locket").join("recovery"),
    ) {
        Ok(envelope) => envelope,
        Err(locket_platform::PlatformError::Io(error))
            if error.kind() == io::ErrorKind::NotFound =>
        {
            return DiagnosticCheck::info(
                NAME,
                "no recovery envelope; `locket recovery rotate` creates one and shows its code once",
            );
        }
        Err(error) => {
            return DiagnosticCheck::warn(
                NAME,
                format!("recovery envelope is unreadable: {error}"),
            );
        }
    };
    let mut key_created_at: Option<i64> = None;
    for purpose in [KeyPurpose::ProjectMetadata, KeyPurpose::Audit] {
        match store.get_key_by_scope(project_id, None, purpose.as_str()) {
            Ok(Some(row)) => {
                key_created_at =
                    Some(key_created_at.map_or(row.created_at, |at| at.min(row.created_at)));
            }
            Ok(None) => {}
            Err(error) => return DiagnosticCheck::warn(NAME, error.to_string()),
        }
    }
    let Some(key_created_at) = key_created_at else {
        return DiagnosticCheck::skip(NAME, "no project key rows in the local store");
    };
    if envelope.created_at_unix_nanos < i128::from(key_created_at) {
        DiagnosticCheck::warn(
            NAME,
            "stale: the recovery envelope was sealed before this vault's current master key, so it likely holds a previous vault key and will not recover this vault; run `locket recovery rotate --reseal` to seal the current key under a new code",
        )
    } else {
        DiagnosticCheck::pass(NAME, "sealed at or after this vault's current master key")
    }
}

/// Reports wrapped-key state for stores that keep legacy per-project Keychain
/// items: `master_key_wrapping` (or the prune result) and `legacy_only`, the
/// number of store vaults with no wrapped key yet. Reads only files unless
/// `prune_legacy_keychain` is set.
fn check_master_key_wrapping(
    context: &RuntimeContext,
    prune_legacy_keychain: bool,
    dry_run: bool,
) -> Vec<DiagnosticCheck> {
    let Some(migration) = context.key_store.legacy_migration() else {
        return Vec::new();
    };
    let wrapped = match migration.wrapped_project_ids() {
        Ok(wrapped) => wrapped,
        Err(error) => return vec![DiagnosticCheck::warn("master_key_wrapping", error.to_string())],
    };
    let wrapping = if prune_legacy_keychain {
        check_legacy_keychain_prune(migration, dry_run)
    } else if wrapped.is_empty() && context.key_store.side_by_side_home().is_some() {
        DiagnosticCheck::pass(
            "master_key_wrapping",
            "0 wrapped project keys in master-keys.v1.json; this side-by-side home reads no legacy item, so run `locket init` in each project folder to create its key here",
        )
    } else if wrapped.is_empty() {
        DiagnosticCheck::pass(
            "master_key_wrapping",
            "0 wrapped project keys in master-keys.v1.json; run `locket keychain migrate` to wrap them under root:local-v1",
        )
    } else if crate::commands::default_home::is_side_by_side(context) {
        DiagnosticCheck::pass(
            "master_key_wrapping",
            format!(
                "{} wrapped project key(s) under root:local-v1; this side-by-side home deletes no legacy item, so after the swap clean them up from the default home with `locket doctor --prune-legacy-keychain --include-unrelated --old-store <old dir>`",
                wrapped.len()
            ),
        )
    } else {
        // Plain prune deletes only the legacy items of keys marked as migrated
        // from them. Keys a rebuild created fresh are never marked (nor are
        // keys migrated before provenance marks existed), so for those the
        // cleanup is `--include-unrelated --old-store`.
        let marked = migration
            .wrapped_legacy_marks()
            .map_or(wrapped.len(), |marks| marks.values().filter(|marked| **marked).count());
        let unmarked = wrapped.len().saturating_sub(marked);
        let rebuilt_hint = "for legacy items left from before a rebuild, follow the legacy_keychain_items line (`locket doctor --prune-legacy-keychain --include-unrelated --old-store <old dir>`)";
        let detail = if unmarked == 0 {
            format!(
                "{} wrapped project key(s) under root:local-v1; preview with `locket doctor --prune-legacy-keychain --dry-run` or remove legacy entries with `locket doctor --prune-legacy-keychain`",
                wrapped.len()
            )
        } else if marked == 0 {
            format!(
                "{} wrapped project key(s) under root:local-v1, none marked as migrated from a legacy item, so `locket doctor --prune-legacy-keychain` removes no legacy item; {rebuilt_hint}",
                wrapped.len()
            )
        } else {
            format!(
                "{} wrapped project key(s) under root:local-v1; `locket doctor --prune-legacy-keychain` (preview with --dry-run) removes the legacy items of the {marked} marked as migrated from them, not of the other {unmarked}; {rebuilt_hint}",
                wrapped.len()
            )
        };
        DiagnosticCheck::pass("master_key_wrapping", detail)
    };
    vec![wrapping, check_legacy_only(context, &wrapped)]
}

/// Counts the legacy `master:<project_id>` items in the OS Keychain against
/// the current store: all of them, those matching a current vault, those
/// provenance prune keeps (`kept_unrelated`, by the wrapped file's mark),
/// and orphans in neither the store nor its wrapped file. From a
/// side-by-side home it also counts the items whose vault the default home
/// still has (`used_by_default_home`), which are not orphans. Lists account
/// names only, so it reads no item and raises no dialog. Skipped where the
/// items cannot be listed (Linux, Windows).
fn check_legacy_keychain_items(
    context: &RuntimeContext,
    scope: DetailScope,
) -> Option<DiagnosticCheck> {
    use crate::commands::{default_home, legacy_items};
    const NAME: &str = "legacy_keychain_items";
    let migration = context.key_store.legacy_migration()?;
    let inventory = match migration.legacy_keychain_inventory() {
        Ok(inventory) => inventory,
        Err(locket_platform::PlatformError::KeychainEnumerationUnsupported) => {
            return Some(DiagnosticCheck::skip(
                NAME,
                "listing legacy Keychain items is supported only on macOS, with the OS Keychain store installed",
            ));
        }
        Err(error) => return Some(DiagnosticCheck::warn(NAME, error.to_string())),
    };
    let current = match legacy_items::current_store_view(context, migration) {
        Ok(current) => current,
        Err(error) => return Some(DiagnosticCheck::warn(NAME, error.to_string())),
    };
    let default_home = match default_home::default_home_view(context).transpose() {
        Ok(default_home) => default_home,
        Err(error) => {
            return Some(DiagnosticCheck::warn(
                NAME,
                format!(
                    "could not read the default home, so legacy items it uses cannot be told from orphans: {error}"
                ),
            ));
        }
    };
    let rows = legacy_items::classify(
        &inventory,
        &current,
        None,
        default_home.as_ref().map(|home| &home.view),
    );
    let counts = legacy_items::counts(&rows);
    let used = if default_home.is_some() {
        format!(" used_by_default_home={}", counts.used_by_default_home)
    } else {
        String::new()
    };
    let detail = format!(
        "legacy={} matching_current_vault={}{used} kept_unrelated={} orphans={} root_present={} (kept_unrelated uses the unverified migrated_from_legacy mark)",
        counts.legacy,
        counts.matching_current_vault,
        counts.kept_unrelated,
        counts.orphans,
        if inventory.root_present { "yes" } else { "no" },
    );
    if counts.legacy == 0 {
        return Some(DiagnosticCheck::pass(NAME, detail));
    }
    if !default_home::is_side_by_side(context) {
        // Kept items that match a current vault whose wrapped key is not
        // marked as migrated: the vault was rebuilt, and the item belongs to
        // the store from before the rebuild.
        let rebuilt =
            rows.iter().filter(|row| row.current_vault && row.is_kept_unrelated()).count();
        let pre_rebuild = match rebuilt {
            0 => String::new(),
            1 => "; 1 legacy item is from the pre-rebuild store and is kept until cleanup with --include-unrelated --old-store <old dir>".to_owned(),
            count => format!(
                "; {count} legacy items are from the pre-rebuild store and are kept until cleanup with --include-unrelated --old-store <old dir>"
            ),
        };
        return Some(DiagnosticCheck::pass(
            NAME,
            format!(
                "{detail}{pre_rebuild}; list or remove them with `locket doctor --prune-legacy-keychain --include-unrelated --dry-run`"
            ),
        ));
    }
    let used_by = match (&default_home, scope) {
        (Some(home), DetailScope::Local) => format!(
            "; {} used by the default home ({})",
            counts.used_by_default_home,
            home.dir.display()
        ),
        (Some(_), DetailScope::Shareable) => {
            format!("; {} used by the default home", counts.used_by_default_home)
        }
        (None, _) => String::new(),
    };
    Some(DiagnosticCheck::pass(
        NAME,
        format!(
            "{detail}{used_by}; list them with `locket doctor --prune-legacy-keychain --include-unrelated --dry-run`. This side-by-side home deletes none: after the swap, clean them up from the default home with `--old-store <old dir>`"
        ),
    ))
}

/// From a side-by-side home: one check summarising the projects whose active
/// local device (id and fingerprint, from each home's `devices` table)
/// differs between this home and the default home, or exists in only one of
/// them. A rebuild always changes them, so it is `info` unless either home
/// has Team Sync configured, where other members see the new device and it
/// is a warning. Per-project ids go to `doctor --json` only (`items`), never
/// to a shareable bundle. Metadata only; no private key is read.
fn check_device_identity(context: &RuntimeContext, scope: DetailScope) -> Vec<DiagnosticCheck> {
    use crate::commands::default_home;
    const NAME: &str = "device_identity";
    let comparison = match default_home::compare_device_identities(context) {
        None => return Vec::new(),
        Some(Ok(comparison)) => comparison,
        Some(Err(error)) => {
            return vec![DiagnosticCheck::warn(
                NAME,
                format!("could not compare device identities with the default home: {error}"),
            )];
        }
    };
    if comparison.differences.is_empty() {
        return vec![DiagnosticCheck::pass(
            NAME,
            format!(
                "{} project device(s) match the default home (id and fingerprint)",
                comparison.compared
            ),
        )];
    }
    let differing = comparison.differences.len();
    let summary = if comparison.team_sync_configured {
        format!(
            "{differing} of {} project device identities differ from the default home; Team Sync is configured, so add the rebuilt devices to their teams (per-project ids in `locket doctor --json`)",
            comparison.compared
        )
    } else {
        format!(
            "{differing} of {} project device identities differ from the default home, as expected after a side-by-side rebuild; no Team Sync is configured (per-project ids in `locket doctor --json`)",
            comparison.compared
        )
    };
    let mut check = if comparison.team_sync_configured {
        DiagnosticCheck::warn(NAME, summary)
    } else {
        DiagnosticCheck::info(NAME, summary)
    };
    if scope == DetailScope::Local {
        check.items = comparison
            .differences
            .iter()
            .map(|(project_id, difference)| {
                default_home::device_difference_detail(project_id, difference)
            })
            .collect();
    }
    vec![check]
}

/// When `LOCKET_HOME` selects this store: names the home, store, wrapped
/// key file and agent socket, and warns when the home did not exist or is
/// the default data directory. A shareable bundle gets hashes, not paths.
fn check_locket_home(context: &RuntimeContext, scope: DetailScope) -> Option<DiagnosticCheck> {
    const NAME: &str = "locket_home";
    let report = crate::runtime::locket_home::LocketHomeReport::for_context(context)?;
    let detail = match scope {
        DetailScope::Local => report.detail(),
        DetailScope::Shareable => format!(
            "home_hash={} side_by_side={}",
            path_hash(&report.home),
            if report.side_by_side { "yes" } else { "no" }
        ),
    };
    let warnings = report.warnings();
    Some(if warnings.is_empty() {
        DiagnosticCheck::pass(NAME, detail)
    } else if scope == DetailScope::Local {
        DiagnosticCheck::warn(NAME, format!("{detail}; {}", warnings.join("; ")))
    } else {
        DiagnosticCheck::warn(NAME, detail)
    })
}

/// Reports the one-time Windows move of `master-keys.v1.json` from Local to
/// Roaming app data: a notice after the move, a warning while an old copy is
/// still in place. `None` when there is nothing to say.
fn wrapped_keys_location_check(
    status: &locket_platform::WrappedKeysLocationStatus,
) -> Option<DiagnosticCheck> {
    const NAME: &str = "wrapped_keys_location";
    let (old, current) = (status.old.display(), status.current.display());
    if status.old_present && status.current_present {
        return Some(DiagnosticCheck::warn(
            NAME,
            format!(
                "stale wrapped key file at {old}; Locket uses {current}. Remove the old copy once unlocks work"
            ),
        ));
    }
    if status.old_present {
        return Some(DiagnosticCheck::warn(
            NAME,
            format!(
                "wrapped key file is still at {old} and was not moved to {current} (it does not parse, or LOCKET_HOME points elsewhere)"
            ),
        ));
    }
    status.moved_backup.as_ref().map(|backup| {
        DiagnosticCheck::pass(
            NAME,
            format!(
                "moved wrapped keys from Local to Roaming app data ({current}); the old copy is kept at {}",
                backup.display()
            ),
        )
    })
}

fn check_legacy_only(
    context: &RuntimeContext,
    wrapped: &std::collections::BTreeSet<String>,
) -> DiagnosticCheck {
    let projects = match crate::commands::discovery::read_metadata_store(context) {
        Ok(Some(store)) => match store.list_projects() {
            Ok(projects) => projects,
            Err(error) => return DiagnosticCheck::warn("legacy_only", error.to_string()),
        },
        Ok(None) => Vec::new(),
        Err(error) => return DiagnosticCheck::warn("legacy_only", error.to_string()),
    };
    // Passphrase-only vaults have no Keychain item to migrate; a file check
    // keeps them out without reading the Keychain.
    let legacy_only = projects
        .iter()
        .filter(|project| !wrapped.contains(&project.id))
        .filter(|project| !context.passphrase_store.contains_project(&project.id).unwrap_or(false))
        .count();
    if legacy_only == 0 {
        DiagnosticCheck::pass("legacy_only", "0 (every vault key is wrapped under root:local-v1)")
    } else if context.key_store.side_by_side_home().is_some() {
        DiagnosticCheck::warn(
            "legacy_only",
            format!(
                "{legacy_only} vault(s) have no wrapped key in this side-by-side home, which reads no legacy item; run `locket init` in each project folder (with this LOCKET_HOME set) and re-import its .env files"
            ),
        )
    } else {
        DiagnosticCheck::warn(
            "legacy_only",
            format!(
                "{legacy_only} vault(s) not yet wrapped under root:local-v1; run `locket keychain migrate` once so later unlocks need 1 Keychain dialog, or rebuild side by side under `LOCKET_HOME` (see docs/specs/storage.md)"
            ),
        )
    }
}

fn check_legacy_keychain_prune(
    migration: &dyn locket_platform::LegacyKeychainMigration,
    dry_run: bool,
) -> DiagnosticCheck {
    // Legacy items of records that were not migrated from them (a vault
    // rebuilt under the same project id) are kept and listed.
    let kept = |report: &locket_platform::LegacyKeyPruneReport| {
        format!(
            "kept_unrelated_legacy={} kept_projects=[{}]",
            report.kept_unrelated_legacy,
            report.kept_project_ids.join(", ")
        )
    };
    match migration.prune_verified_legacy_keys(dry_run) {
        Ok(report) if report.dry_run && report.failed == 0 => DiagnosticCheck::pass(
            "master_key_wrapping",
            format!(
                "dry_run=yes verified={} would_prune_projects=[{}] {}",
                report.verified_wrapped,
                report.verified_project_ids.join(", "),
                kept(&report)
            ),
        ),
        Ok(report) if report.dry_run => DiagnosticCheck::warn(
            "master_key_wrapping",
            format!(
                "dry_run=yes verified={} failed={} would_prune_projects=[{}] {} (failed entries would be kept)",
                report.verified_wrapped,
                report.failed,
                report.verified_project_ids.join(", "),
                kept(&report)
            ),
        ),
        Ok(report) if report.failed == 0 => DiagnosticCheck::pass(
            "master_key_wrapping",
            format!(
                "verified={} pruned_legacy={} already_absent={} {}",
                report.verified_wrapped,
                report.pruned_legacy,
                report.already_absent,
                kept(&report)
            ),
        ),
        Ok(report) => DiagnosticCheck::warn(
            "master_key_wrapping",
            format!(
                "verified={} pruned_legacy={} already_absent={} failed={} {} (unverified legacy entries were kept)",
                report.verified_wrapped,
                report.pruned_legacy,
                report.already_absent,
                report.failed,
                kept(&report)
            ),
        ),
        Err(locket_platform::PlatformError::KeyringInteractionRequired) => {
            let command = if dry_run {
                "locket doctor --prune-legacy-keychain --dry-run"
            } else {
                "locket doctor --prune-legacy-keychain"
            };
            DiagnosticCheck::fail(
                "master_key_wrapping",
                false,
                format!(
                    "verifying wrapped keys reads the root:local-v1 OS Keychain item, which needs approval in an interactive terminal (LOCKET_NO_PROMPT is set or the dialog was blocked); run `{command}` from an interactive desktop terminal"
                ),
            )
        }
        Err(error) => DiagnosticCheck::fail("master_key_wrapping", false, error.to_string()),
    }
}

/// Checks the size and line count of the out-of-band degraded-audit log
/// at `${LOCKET_HOME}/audit-degraded.log`.
///
/// - `pass` when the file is absent or empty.
/// - `warn` when the file exists and is non-empty (reports bytes + line
///   count; the operator should run `locket audit verify` and rotate
///   the log once the underlying refusals have been investigated).
/// - `fail` when the file exists but cannot be read.
fn check_degraded_audit_log(context: &RuntimeContext) -> DiagnosticCheck {
    let Some(home) = context.store_path.parent() else {
        return DiagnosticCheck::pass("degraded_audit_log", "absent (locket-home unresolved)");
    };
    let log_path = home.join(locket_platform::DEGRADED_AUDIT_LOG_FILENAME);
    match fs::metadata(&log_path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            DiagnosticCheck::pass("degraded_audit_log", "absent")
        }
        Err(error) => DiagnosticCheck::fail("degraded_audit_log", false, error.to_string()),
        Ok(metadata) => {
            let bytes = metadata.len();
            if bytes == 0 {
                return DiagnosticCheck::pass("degraded_audit_log", "empty");
            }
            match fs::read_to_string(&log_path) {
                Ok(body) => {
                    let lines = body.lines().count();
                    DiagnosticCheck::warn(
                        "degraded_audit_log",
                        format!("bytes={bytes} lines={lines}"),
                    )
                }
                Err(error) => DiagnosticCheck::fail("degraded_audit_log", false, error.to_string()),
            }
        }
    }
}

/// Reports `RUN_POLICY` rows spooled because no writer could append them and
/// still waiting after doctor tried to record the current project's rows.
fn check_pending_run_audits(context: &RuntimeContext) -> DiagnosticCheck {
    const NAME: &str = "run_audit_pending";
    let pending = locket_store::list_pending_run_audits(&context.store_path);
    if pending.is_empty() {
        return DiagnosticCheck::pass(NAME, "none");
    }
    let unreadable = pending.iter().filter(|(_, row)| row.is_none()).count();
    let projects = pending
        .iter()
        .filter_map(|(_, row)| row.as_ref().map(|row| row.project_id.as_str()))
        .collect::<std::collections::BTreeSet<_>>();
    DiagnosticCheck::warn(
        NAME,
        format!(
            "{} RUN_POLICY row(s) waiting for an audit key (projects={}, unreadable={unreadable}); \
             a `locket run` or `locket doctor` in the project with its vault unlocked records them",
            pending.len(),
            projects.into_iter().collect::<Vec<_>>().join(",")
        ),
    )
}

fn check_locket_toml(path: &Path) -> DiagnosticCheck {
    match read_project_config(path) {
        Ok(config) if config.schema_version == PROJECT_CONFIG_SCHEMA_VERSION => {
            DiagnosticCheck::pass("locket_toml_parseability", "schema_version=1")
        }
        Ok(config) => DiagnosticCheck::fail(
            "locket_toml_parseability",
            true,
            format!(
                "schema_version={} supported={PROJECT_CONFIG_SCHEMA_VERSION}",
                config.schema_version
            ),
        ),
        Err(error) => DiagnosticCheck::fail("locket_toml_parseability", true, error.to_string()),
    }
}

fn check_bundle_conflict_index(store: &locket_store::Store) -> DiagnosticCheck {
    let mut statement = match store
        .connection()
        .prepare("SELECT name FROM pragma_index_info('secrets_bundle_conflict_idx') ORDER BY seqno")
    {
        Ok(statement) => statement,
        Err(error) => {
            return DiagnosticCheck::fail("bundle_conflict_index", false, error.to_string());
        }
    };
    let columns = match statement.query_map([], |row| row.get::<_, String>(0)) {
        Ok(rows) => rows.collect::<Result<Vec<_>, _>>(),
        Err(error) => {
            return DiagnosticCheck::fail("bundle_conflict_index", false, error.to_string());
        }
    };
    match columns {
        Ok(columns)
            if columns
                == ["project_id", "profile_id", "name", "source", "state", "current_version"] =>
        {
            DiagnosticCheck::pass(
                "bundle_conflict_index",
                "secrets_bundle_conflict_idx covers project/profile/name/source/state/current_version",
            )
        }
        Ok(columns) if columns.is_empty() => DiagnosticCheck::fail(
            "bundle_conflict_index",
            true,
            "missing secrets_bundle_conflict_idx",
        ),
        Ok(columns) => DiagnosticCheck::fail(
            "bundle_conflict_index",
            true,
            format!("unexpected secrets_bundle_conflict_idx columns={}", columns.join(",")),
        ),
        Err(error) => DiagnosticCheck::fail("bundle_conflict_index", false, error.to_string()),
    }
}

/// Lists dotenv archives that stopped after their `PENDING` row while the
/// copy they recorded still exists: Locket stopped (or could not put the
/// source back) between the move and its `SUCCESS` row, so the source may be
/// missing from the project.
///
/// `DetailScope::Local` names the copies; a shareable debug bundle gets only
/// their count.
fn check_stranded_env_archives(
    store: &locket_store::Store,
    project_id: &str,
    scope: DetailScope,
) -> DiagnosticCheck {
    const NAME: &str = "stranded_env_archives";
    let stranded = (|| {
        let mut statement = store.connection().prepare(
            "SELECT MAX(json_extract(metadata_json, '$.archive_path')) FROM audit_log \
             WHERE project_id = ?1 AND action = 'ENV_ARCHIVE' \
             GROUP BY json_extract(metadata_json, '$.operation_id') \
             HAVING COUNT(*) = 1 AND MAX(status) = 'PENDING'",
        )?;
        let paths = statement
            .query_map([project_id], |row| row.get::<_, Option<String>>(0))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok::<_, rusqlite::Error>(
            paths
                .into_iter()
                .flatten()
                .filter(|path| Path::new(path).is_file())
                .collect::<Vec<_>>(),
        )
    })();
    match stranded {
        Ok(paths) if paths.is_empty() => DiagnosticCheck::pass(NAME, "none"),
        Ok(paths) => {
            let count = format!(
                "{} dotenv archive(s) stopped after the copy and before the SUCCESS row",
                paths.len()
            );
            DiagnosticCheck::warn(
                NAME,
                if scope == DetailScope::Local {
                    format!(
                        "{count}; if the source is missing from the project, move it back from: {}",
                        paths.join(", ")
                    )
                } else {
                    format!("{count}; run `locket doctor` for their paths")
                },
            )
        }
        Err(error) => DiagnosticCheck::fail(NAME, false, error.to_string()),
    }
}

fn check_trusted_roots(
    store: &locket_store::Store,
    root: &Path,
    project_id: &str,
) -> DiagnosticCheck {
    match root_hash(root).and_then(|hash| {
        store
            .project_root_is_trusted(project_id, &hash)
            .map(|trusted| (hash, trusted))
            .map_err(CliError::from)
    }) {
        Ok((hash, true)) => DiagnosticCheck::pass(
            "trusted_roots",
            format!("current_root_trusted=yes root_hash={}", format_hex(&hash)),
        ),
        Ok((hash, false)) => DiagnosticCheck::fail(
            "trusted_roots",
            true,
            format!("current_root_trusted=no root_hash={}", format_hex(&hash)),
        ),
        Err(error) => DiagnosticCheck::fail("trusted_roots", true, error.to_string()),
    }
}

fn check_runtime_session_secret_name_retention(
    context: &RuntimeContext,
    store: &locket_store::Store,
    project_id: &str,
    prune_runtime_session_secret_names: bool,
) -> DiagnosticCheck {
    let retention = match runtime_session_secret_name_retention(context) {
        Ok(retention) => retention,
        Err(detail) => {
            return DiagnosticCheck::fail("runtime_session_secret_name_retention", false, detail);
        }
    };
    let (cutoff, retention_label) = match runtime_session_secret_name_cutoff(retention) {
        Ok(cutoff) => cutoff,
        Err(detail) => {
            return DiagnosticCheck::fail("runtime_session_secret_name_retention", false, detail);
        }
    };

    let expired_count =
        match store.list_runtime_sessions_with_expired_secret_names(project_id, cutoff) {
            Ok(rows) => rows.len(),
            Err(error) => {
                return DiagnosticCheck::fail(
                    "runtime_session_secret_name_retention",
                    false,
                    error.to_string(),
                );
            }
        };

    if expired_count == 0 {
        return DiagnosticCheck::pass(
            "runtime_session_secret_name_retention",
            format!("expired_secret_name_rows=0 retention={retention_label}"),
        );
    }

    if !prune_runtime_session_secret_names {
        return DiagnosticCheck::warn(
            "runtime_session_secret_name_retention",
            format!(
                "expired_secret_name_rows={expired_count} retention={retention_label} prune_with=locket doctor --prune-runtime-session-secret-names"
            ),
        );
    }

    match store.prune_runtime_session_secret_names(project_id, cutoff) {
        Ok(pruned_count) => DiagnosticCheck::pass(
            "runtime_session_secret_name_retention",
            format!(
                "expired_secret_name_rows={expired_count} pruned_secret_name_rows={pruned_count} retention={retention_label}"
            ),
        ),
        Err(error) => {
            DiagnosticCheck::fail("runtime_session_secret_name_retention", false, error.to_string())
        }
    }
}

fn runtime_session_secret_name_retention(
    context: &RuntimeContext,
) -> Result<RuntimeSessionSecretNameRetention, String> {
    let config = read_user_config(context).map_err(|error| error.to_string())?;
    let Some(value) = config_get_value(&config, "runtime.session_secret_name_retention") else {
        return Ok(RuntimeSessionSecretNameRetention::default());
    };
    let Some(value) = value.as_str() else {
        return Err("runtime.session_secret_name_retention must be a duration or off".to_owned());
    };
    RuntimeSessionSecretNameRetention::from_str(value).map_err(|error| error.to_string())
}

fn runtime_session_secret_name_cutoff(
    retention: RuntimeSessionSecretNameRetention,
) -> Result<(i64, String), String> {
    match retention {
        RuntimeSessionSecretNameRetention::Off => Ok((i64::MAX, "off".to_owned())),
        RuntimeSessionSecretNameRetention::RetainFor(duration) => {
            let now = now_unix_nanos().map_err(|error| error.to_string())?;
            let retention_nanos = duration
                .as_secs()
                .checked_mul(1_000_000_000)
                .and_then(|nanos| i64::try_from(nanos).ok())
                .ok_or_else(|| {
                    "runtime.session_secret_name_retention duration is too large".to_owned()
                })?;
            Ok((now.saturating_sub(retention_nanos), duration.to_string()))
        }
    }
}

fn check_legacy_automation_clients(context: &RuntimeContext, fix: bool) -> Option<DiagnosticCheck> {
    const NAME: &str = "legacy_automation_clients";
    if fix {
        use super::legacy_automation_clients::{delete_key, purge, store_allows_keychain_delete};

        let allow_keychain =
            !crate::commands::default_home::is_side_by_side(context)
                && store_allows_keychain_delete(&context.store_path);
        return match purge(&context.store_path, |path, reference| {
            delete_key(path, reference, allow_keychain)
        }) {
            Ok(counts) if counts.records == 0 && counts.keys == 0 => None,
            Ok(counts) => Some(DiagnosticCheck::pass(
                NAME,
                format!(
                    "removed {} legacy automation client record(s) and {} stored key(s)",
                    counts.records, counts.keys,
                ),
            )),
            Err(error) => Some(DiagnosticCheck::fail(NAME, true, error.to_string())),
        };
    }
    let store = super::discovery::read_metadata_store(context).ok()??;
    match store.count_legacy_automation_clients() {
        Ok(0) => None,
        Ok(count) => Some(DiagnosticCheck::info(
            NAME,
            format!(
                "{count} automation client records remain from before 0.4; they no longer grant access (run `locket doctor --fix` to remove them)"
            ),
        )),
        Err(error) => Some(DiagnosticCheck::fail(NAME, false, error.to_string())),
    }
}

fn check_gitignore(root: &Path) -> DiagnosticCheck {
    let path = root.join(GITIGNORE_FILE);
    let local_exists = match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_file() => true,
        Ok(_) => {
            return DiagnosticCheck::fail(".gitignore", false, "gitignore must be a regular file");
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return DiagnosticCheck::fail(".gitignore", false, error.to_string()),
    };
    let missing = match locket_platform::missing_secret_file_ignores(root) {
        Ok(missing) => missing,
        Err(error) => return DiagnosticCheck::fail(".gitignore", false, error.to_string()),
    };
    if missing.is_empty() {
        let detail = if local_exists {
            "required entries present"
        } else {
            "required entries inherited from tracked repository .gitignore"
        };
        DiagnosticCheck::pass(".gitignore", detail)
    } else if !local_exists {
        DiagnosticCheck::warn(".gitignore", "missing")
    } else {
        DiagnosticCheck::warn(".gitignore", format!("missing entries: {}", missing.join(",")))
    }
}

fn check_pre_commit_hook(root: &Path) -> DiagnosticCheck {
    let git_dir = match git_dir_for_worktree(root) {
        Ok(git_dir) => git_dir,
        Err(error) => return DiagnosticCheck::warn("pre_commit_hook", error.to_string()),
    };
    let hook_path = git_dir.join("hooks").join("pre-commit");
    match fs::read_to_string(&hook_path) {
        Ok(content) if content.contains(HOOK_BEGIN) => {
            DiagnosticCheck::pass("pre_commit_hook", "locket managed block present")
        }
        Ok(_) => {
            DiagnosticCheck::warn("pre_commit_hook", "pre-commit hook exists without locket block")
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            DiagnosticCheck::warn("pre_commit_hook", "missing")
        }
        Err(error) => DiagnosticCheck::fail("pre_commit_hook", false, error.to_string()),
    }
}

fn check_agent_placeholder(context: &RuntimeContext) -> DiagnosticCheck {
    let pid = fs::read_to_string(agent_pid_path(context)).ok();
    let status = if pid.as_deref().is_some_and(|pid| !pid.trim().is_empty()) {
        "unavailable last_known_pid=yes"
    } else {
        "unavailable last_known_pid=no"
    };
    DiagnosticCheck::pass("agent_placeholder", status)
}

fn diagnostic_agent_snapshot(context: &RuntimeContext) -> Option<Value> {
    #[cfg(all(test, windows))]
    if context.agent_data_dir.is_none() {
        return None;
    }
    request_status_snapshot(&agent_socket_path(context)).ok()
}

fn check_agent_version_match(snapshot: Option<&Value>) -> DiagnosticCheck {
    const NAME: &str = "agent_version_match";
    match snapshot.map(agent_snapshot_version) {
        Some(env!("CARGO_PKG_VERSION")) => {
            DiagnosticCheck::pass(NAME, "running agent matches the CLI version")
        }
        Some(_) => {
            DiagnosticCheck::warn(NAME, "run `locket agent restart` to update the running agent")
        }
        None => DiagnosticCheck::skip(NAME, "agent is not running"),
    }
}

/// Confirms the agent socket path follows the platform-specific spec
/// described in `docs/specs/agent.md:18-21`:
///
/// - Linux: `$XDG_RUNTIME_DIR/locket/agent.sock` (or `~/.locket/agent.sock`).
/// - macOS: `~/Library/Application Support/locket/agent.sock`.
/// - Windows: `\\.\pipe\locket-agent-<sid>` with a protected
///   current-user-only DACL SDDL available for startup.
///
/// The development instance uses `locket-dev`, `.locket-dev`, and
/// `locket-dev-agent-<sid>` instead.
///
/// Tests build a `RuntimeContext` with `agent_data_dir = None` and a
/// tempdir-local `store_path`; the check is reported as `skipped` in
/// that case so legacy fixtures continue to pass without forcing every
/// test to point at the user's real `XDG_RUNTIME_DIR`.
fn check_agent_socket_path_matches_spec(context: &RuntimeContext) -> DiagnosticCheck {
    const NAME: &str = "agent_socket_path_spec";
    #[cfg(target_os = "windows")]
    {
        let actual_socket = agent_socket_path(context);
        let pipe_name = match locket_platform::default_agent_pipe_name() {
            Ok(pipe_name) => pipe_name,
            Err(error) => return DiagnosticCheck::fail(NAME, false, error.to_string()),
        };
        let sid = match locket_platform::current_user_sid_string() {
            Ok(sid) => sid,
            Err(error) => return DiagnosticCheck::fail(NAME, false, error.to_string()),
        };
        if let Err(error) = locket_platform::agent_pipe_dacl_sddl_for_sid(&sid) {
            return DiagnosticCheck::fail(NAME, false, error.to_string());
        }
        if actual_socket != Path::new(&pipe_name) {
            return DiagnosticCheck::fail(
                NAME,
                false,
                format!(
                    "agent pipe path drifted from current-user SID: actual_hash={} expected_hash={}",
                    path_hash(&actual_socket),
                    path_hash(Path::new(&pipe_name)),
                ),
            );
        }
        DiagnosticCheck::pass(
            NAME,
            "windows named pipe path verified and current-user DACL available",
        )
    }

    #[cfg(not(target_os = "windows"))]
    {
        let Some(configured) = context.agent_data_dir.as_ref() else {
            return DiagnosticCheck::skip(
                NAME,
                "agent_data_dir override not set (test/runtime context)",
            );
        };
        let configured_socket = configured.join("agent.sock");
        let actual_socket = agent_socket_path(context);
        if configured_socket != actual_socket {
            return DiagnosticCheck::fail(
                NAME,
                false,
                format!(
                    "agent socket path drifted from configured agent_data_dir: actual_hash={} configured_hash={}",
                    path_hash(&actual_socket),
                    path_hash(&configured_socket),
                ),
            );
        }

        let Some(home) = std::env::var_os("HOME").map(PathBuf::from) else {
            return DiagnosticCheck::warn(NAME, "HOME unset; cannot validate spec path");
        };
        let instance = locket_platform::LocketInstance::current();
        let mut expected_candidates = vec![instance.agent_data_dir(
            std::env::consts::OS,
            &home,
            std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
        )];
        if std::env::consts::OS == "linux" {
            expected_candidates.push(instance.agent_data_dir("linux", &home, None));
        }

        if expected_candidates.iter().any(|candidate| candidate == configured) {
            DiagnosticCheck::pass(
                NAME,
                format!("platform={} dir_hash={}", std::env::consts::OS, path_hash(configured)),
            )
        } else {
            DiagnosticCheck::warn(
                NAME,
                format!(
                    "agent_data_dir does not match spec candidates: dir_hash={} expected_hashes={}",
                    path_hash(configured),
                    expected_candidates
                        .iter()
                        .map(|path| path_hash(path))
                        .collect::<Vec<_>>()
                        .join(", "),
                ),
            )
        }
    }
}

fn check_device_private_key_storage(
    context: &RuntimeContext,
    store: &locket_store::Store,
    project_id: &str,
) -> DiagnosticCheck {
    use crate::commands::team::device::device_private_key_storage_with_key;
    use locket_platform::LocalDevicePrivateKeyStorage;

    const NAME: &str = "device_private_key_storage";

    let device = match store.get_active_local_device(project_id) {
        Ok(Some(device)) => device,
        Ok(None) => {
            return DiagnosticCheck::pass(NAME, "no active local device");
        }
        Err(error) => {
            return DiagnosticCheck::fail(NAME, false, error.to_string());
        }
    };

    // Never a Keychain dialog, passphrase prompt, or legacy read from doctor.
    let key = match doctor_master_key(context, project_id) {
        ProbeKey::Key(key) => key,
        ProbeKey::Skip(detail) => return DiagnosticCheck::skip(NAME, detail),
        ProbeKey::Fail(error) => return DiagnosticCheck::fail(NAME, false, error),
    };
    let storage = match device_private_key_storage_with_key(context, project_id, key) {
        Ok(storage) => storage,
        Err(error) => {
            return DiagnosticCheck::fail(NAME, false, error.to_string());
        }
    };
    let envelope_path = match storage.envelope_path(&device.id) {
        Ok(path) => path,
        Err(error) => {
            return DiagnosticCheck::fail(NAME, false, error.to_string());
        }
    };

    let metadata = match fs::metadata(&envelope_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return DiagnosticCheck::warn(
                NAME,
                format!("envelope_missing device_id={}", device.id),
            );
        }
        Err(error) => {
            return DiagnosticCheck::fail(NAME, false, error.to_string());
        }
    };

    #[cfg(unix)]
    {
        let mode = metadata.permissions().mode() & 0o777;
        if mode & 0o077 != 0 {
            return DiagnosticCheck::fail(
                NAME,
                false,
                format!("envelope_permissions_too_wide mode={mode:#o} device_id={}", device.id),
            );
        }
    }
    #[cfg(not(unix))]
    {
        let _ = &metadata;
    }

    // Integrity probe: load+unwrap. Surfaces master-key mismatch and corrupt
    // envelopes as fail without leaking key material (the unwrapped key is
    // dropped immediately).
    match storage.load(&device.id) {
        Ok(_key) => DiagnosticCheck::pass(
            NAME,
            format!("storage=wrapped-local-file device_id={}", device.id),
        ),
        Err(error) => DiagnosticCheck::fail(
            NAME,
            false,
            format!("envelope_integrity_failure device_id={} error={error}", device.id),
        ),
    }
}

/// The master key `doctor` may use for its device key probe and audit rows.
enum ProbeKey {
    Key(zeroize::Zeroizing<locket_crypto::KeyBytes>),
    Skip(&'static str),
    Fail(String),
}

/// Skip detail when the vault key would need a Keychain dialog or passphrase.
const DEVICE_PROBE_NEEDS_APPROVAL: &str =
    "locked-safe metadata-only invocation (the vault key needs approval; run `locket unlock`)";
/// Skip detail when only a legacy Keychain item holds the vault key.
const DEVICE_PROBE_LEGACY_ONLY: &str = "locked-safe metadata-only invocation (the vault key is not wrapped under root:local-v1 yet; run `locket keychain migrate`)";

/// [`load_master_key_without_dialog`] as a probe outcome.
fn doctor_master_key(context: &RuntimeContext, project_id: &str) -> ProbeKey {
    use crate::runtime::key_access::{DialogFreeKey, load_master_key_without_dialog};
    match load_master_key_without_dialog(context, project_id) {
        DialogFreeKey::Key(key) => ProbeKey::Key(key),
        DialogFreeKey::NeedsApproval => ProbeKey::Skip(DEVICE_PROBE_NEEDS_APPROVAL),
        DialogFreeKey::LegacyOnly => ProbeKey::Skip(DEVICE_PROBE_LEGACY_ONLY),
        DialogFreeKey::Failed(error) => ProbeKey::Fail(error),
    }
}

/// The project audit key, from [`doctor_master_key`] only.
fn doctor_audit_key(
    context: &RuntimeContext,
    store: &locket_store::Store,
    project_id: &str,
) -> Option<zeroize::Zeroizing<locket_crypto::KeyBytes>> {
    let ProbeKey::Key(master_key) = doctor_master_key(context, project_id) else { return None };
    crate::runtime::key_access::load_project_key_with_master(
        store,
        project_id,
        KeyPurpose::Audit,
        &master_key,
    )
    .ok()
}

fn check_degraded_audit_log_perms(context: &RuntimeContext) -> DiagnosticCheck {
    const NAME: &str = "degraded_audit_log_perms";

    let Some(locket_home) = context.store_path.parent() else {
        return DiagnosticCheck::fail(
            NAME,
            false,
            "could not resolve locket home for degraded-audit log",
        );
    };
    let logger = locket_platform::LockedVaultAuditLogger::new(locket_home);

    let mode = match logger.permission_mode() {
        Ok(Some(mode)) => mode,
        Ok(None) => return DiagnosticCheck::pass(NAME, "log_absent=yes"),
        Err(error) => return DiagnosticCheck::fail(NAME, false, error.to_string()),
    };

    // Pass: only owner has any access (no group/other bits set).
    // Fail: anything looser than 0600 surfaces the actual octal mode so
    // operators can see exactly what drifted.
    #[cfg(unix)]
    {
        if mode.trailing_zeros() >= 6 {
            DiagnosticCheck::pass(NAME, format!("mode={mode:#o}"))
        } else {
            DiagnosticCheck::fail(NAME, false, format!("mode={mode:#o} expected=0o600_or_stricter"))
        }
    }
    #[cfg(not(unix))]
    {
        // On Windows we rely on ACLs that limit access to the current user;
        // the helper synthesizes mode 0o600 in that case. Pass when we have
        // no signal that the file is more permissive.
        let _ = mode;
        DiagnosticCheck::pass(NAME, "platform=non-unix acl_restricted_to_current_user=assumed")
    }
}

fn check_hardening(agent_snapshot: Option<&Value>) -> DiagnosticCheck {
    let core_dumps = locket_platform::core_dump_hardening_state();
    let daemon_core_dumps =
        agent_snapshot.and_then(|snapshot| snapshot["core_dump_hardening"].as_str());
    let memory_lock = locket_platform::memory_lock_hardening_state();
    let detail = daemon_core_dumps.map_or_else(
        || format!("core_dumps={core_dumps} memory_lock={memory_lock}"),
        |daemon| {
            format!("core_dumps={core_dumps} daemon_core_dumps={daemon} memory_lock={memory_lock}")
        },
    );
    let core_active = matches!(
        core_dumps,
        locket_platform::CoreDumpHardening::Active | locket_platform::CoreDumpHardening::Suppressed
    );
    let daemon_degraded = daemon_core_dumps == Some("degraded");
    let memory_active = matches!(memory_lock, locket_platform::MemoryLockHardening::Active);
    if core_active && !daemon_degraded && memory_active {
        DiagnosticCheck::pass("hardening", detail)
    } else {
        DiagnosticCheck::warn("hardening", detail)
    }
}

/// Records `RUN_POLICY` rows earlier runs of this project spooled, when the
/// audit key loads without a keychain dialog. Best effort, before the checks,
/// so `run_audit_pending` reports only what is still waiting.
fn flush_pending_run_audits_if_available(context: &RuntimeContext) {
    if locket_store::list_pending_run_audits(&context.store_path).is_empty() {
        return;
    }
    let Ok(Some(project)) = resolve_project(&context.cwd) else { return };
    let Ok(mut store) = open_store(context) else { return };
    let project_id = project.config.project_id.as_str();
    if !matches!(store.get_project(project_id), Ok(Some(_))) {
        return;
    }
    let Some(audit_key) = doctor_audit_key(context, &store, project_id) else { return };
    crate::commands::exec::run_audit::flush_pending_run_audits(
        context,
        &mut store,
        project_id,
        audit_key.as_ref(),
    );
}

fn write_doctor_audit_if_available(
    context: &RuntimeContext,
    report: &DiagnosticReport,
) -> Result<(), CliError> {
    let Some(project) = resolve_project(&context.cwd)? else {
        return Ok(());
    };
    let mut store = open_store(context)?;
    if store.get_project(project.config.project_id.as_str())?.is_none() {
        return Ok(());
    }
    // `locket doctor` is a metadata-only diagnostic: the DOCTOR row is best
    // effort, and a key that needs a Keychain dialog, the passphrase, or a
    // legacy item skips it instead of failing doctor or prompting.
    let Some(audit_key) = doctor_audit_key(context, &store, project.config.project_id.as_str())
    else {
        return Ok(());
    };
    let metadata = report.audit_metadata();
    let status = if report.counts.fail == 0 { "SUCCESS" } else { "FAILED" };
    let audit = AuditWrite {
        project_id: project.config.project_id.as_str(),
        profile_id: None,
        action: "DOCTOR",
        status,
        secret_name: None,
        command: Some("doctor"),
        metadata_json: &metadata,
        timestamp: now_unix_nanos()?,
    };
    store.append_audit(audit_key.as_ref(), &audit)?;
    Ok(())
}

fn write_doctor_report(output: &mut impl Write, report: &DiagnosticReport) -> Result<(), CliError> {
    writeln!(output, "locket doctor")?;
    for check in &report.checks {
        writeln!(output, "{} {}: {}", status_label(check.status), check.name, check.detail)?;
    }
    writeln!(
        output,
        "summary: pass={} warn={} fail={} skip={} critical_fail={} info={}",
        report.counts.pass,
        report.counts.warn,
        report.counts.fail,
        report.counts.skip,
        report.counts.critical_fail,
        report.counts.info
    )?;
    Ok(())
}

fn default_debug_bundle_path(context: &RuntimeContext) -> Result<PathBuf, CliError> {
    let parent = context
        .store_path
        .parent()
        .ok_or_else(|| corrupt_db_error("could not resolve diagnostics directory"))?;
    let directory = parent.join("diagnostics");
    fs::create_dir_all(&directory)?;
    set_user_only_dir_permissions(&directory)?;
    Ok(directory.join(format!("locket-debug-{}.tar.gz", now_unix_nanos()?)))
}

fn write_debug_bundle_file(path: &Path, text: &str) -> Result<(), CliError> {
    if let Some(parent) = path.parent().filter(|path| !path.as_os_str().is_empty()) {
        fs::create_dir_all(parent)?;
    }
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    set_user_only_file_options(&mut options);
    let file = options.open(path).map_err(|error| {
        if error.kind() == io::ErrorKind::AlreadyExists {
            invalid_reference_error("debug bundle output already exists")
        } else {
            CliError::Io(error)
        }
    })?;
    set_user_only_file_permissions(&file)?;
    write_debug_bundle_archive(file, text)
}

fn write_debug_bundle_archive(file: fs::File, text: &str) -> Result<(), CliError> {
    let encoder = GzEncoder::new(file, Compression::default());
    let mut archive = tar::Builder::new(encoder);
    let bytes = format!("{text}\n").into_bytes();
    let mut header = tar::Header::new_gnu();
    header.set_size(u64::try_from(bytes.len()).map_err(|_| CliError::Time)?);
    header.set_mode(0o600);
    header.set_mtime(u64::try_from(now_unix_nanos()? / 1_000_000_000).map_err(|_| CliError::Time)?);
    header.set_cksum();
    archive.append_data(&mut header, "bundle.json", bytes.as_slice())?;
    let encoder = archive.into_inner()?;
    encoder.finish()?;
    Ok(())
}

#[cfg(unix)]
fn set_user_only_file_options(options: &mut fs::OpenOptions) {
    options.mode(0o600);
}

#[cfg(not(unix))]
const fn set_user_only_file_options(_options: &mut fs::OpenOptions) {}

#[cfg(unix)]
fn set_user_only_file_permissions(file: &fs::File) -> Result<(), CliError> {
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)] // Retain the shared fallible interface; Windows inherits ACLs.
const fn set_user_only_file_permissions(_file: &fs::File) -> Result<(), CliError> {
    Ok(())
}

#[cfg(unix)]
fn set_user_only_dir_permissions(path: &Path) -> Result<(), CliError> {
    fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

#[cfg(not(unix))]
#[allow(clippy::unnecessary_wraps)] // Retain the shared fallible interface; Windows inherits ACLs.
const fn set_user_only_dir_permissions(_path: &Path) -> Result<(), CliError> {
    Ok(())
}

const fn status_label(status: CheckStatus) -> &'static str {
    match status {
        CheckStatus::Pass => "pass",
        CheckStatus::Warn => "warn",
        CheckStatus::Fail => "fail",
        CheckStatus::Skip => "skip",
        CheckStatus::Info => "info",
    }
}

fn config_key_is_set(config: &toml::Table, key: &str) -> bool {
    let Some((section, name)) = key.split_once('.') else {
        return false;
    };
    config.get(section).and_then(toml::Value::as_table).and_then(|table| table.get(name)).is_some()
}

fn agent_metadata(context: &RuntimeContext) -> Value {
    json!({
        "status": "unavailable",
        "socket_path_hash": path_hash(&agent_socket_path(context)),
        "pid_path_hash": path_hash(&agent_pid_path(context)),
        "log_path_hash": path_hash(&agent_log_path(context)),
    })
}

fn path_hash(path: &Path) -> String {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(path.to_string_lossy().as_bytes());
    format_hex(&digest)
}

#[cfg(test)]
mod wrapped_keys_location_tests {
    use super::*;

    fn check(dir: &Path) -> Option<DiagnosticCheck> {
        let old = dir.join("Local").join(locket_platform::WRAPPED_MASTER_KEYS_FILE);
        let current = dir.join("Roaming").join(locket_platform::WRAPPED_MASTER_KEYS_FILE);
        wrapped_keys_location_check(&locket_platform::wrapped_keys_location_status(&old, &current))
    }

    #[test]
    fn doctor_notes_a_move_once_and_warns_about_a_stale_old_copy()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let old = directory.path().join("Local").join(locket_platform::WRAPPED_MASTER_KEYS_FILE);
        let current =
            directory.path().join("Roaming").join(locket_platform::WRAPPED_MASTER_KEYS_FILE);
        assert!(check(directory.path()).is_none(), "nothing to report without an old file");

        fs::create_dir_all(directory.path().join("Local"))?;
        fs::write(&old, r#"{"schema_version":1,"entries":{}}"#)?;
        let pending = check(directory.path()).ok_or("missing pending warning")?;
        assert_eq!(pending.status, CheckStatus::Warn);

        locket_platform::relocate_wrapped_keys_file(&old, &current, 42)?;
        let moved = check(directory.path()).ok_or("missing move notice")?;
        assert_eq!(moved.status, CheckStatus::Pass);
        assert!(moved.detail.contains("master-keys.v1.json.moved-42"), "{}", moved.detail);
        assert!(!moved.detail.contains('\n'));

        fs::write(&old, r#"{"schema_version":1,"entries":{}}"#)?;
        let stale = check(directory.path()).ok_or("missing stale warning")?;
        assert_eq!(stale.status, CheckStatus::Warn);
        assert!(stale.detail.starts_with("stale wrapped key file"), "{}", stale.detail);
        Ok(())
    }
}
