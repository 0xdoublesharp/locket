use clap::{Args, Subcommand};
use locket_agent::PolicyApprovalOperation;
use locket_core::{
    CommandPolicy, CommandSpec, LkReferenceUri, LocketError, PolicyDocument, SecretName,
};
use locket_crypto::KeyPurpose;
use locket_scan::EntropyRule;
use locket_store::{AuditContext, AuditWrite, Store};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::process::Command as ProcessCommand;

use crate::commands::config::spec::{
    config_get_value, read_user_config, validate_config_key, validate_stored_config_value,
};
use crate::commands::exec::run::agent_invoke;
use crate::commands::policy_approval::{PolicyIndexWriter, request_approval_grants};
use crate::commands::project::detect::{
    PolicyCommandTarget, detect_policy_commands, suggest_project_keys,
};
use crate::commands::scan::scanner::{ScanPolicy, read_scan_policy};
use crate::runtime::error::{tty_required_error, typed_cli_error};
use crate::{
    CliError, LOCKET_TOML, ResolvedProject, RuntimeContext, confirmation_failed_error,
    default_profile, invalid_policy_error, invalid_reference_error, invalid_secret_name_error,
    load_project_key, metadata_invalid_error, now_unix_nanos, open_store, policy_not_found_error,
    require_project, secret_already_exists_error, set_user_only_file_options,
    set_user_only_file_permissions,
};

#[derive(Debug, Subcommand)]
#[command(after_help = "Command policies live under [commands.<name>] in locket.toml.\n\
                        Path-scoped env sets live under [paths.\"relative/path\"] and are merged\n\
                        into the selected command policy only when execution starts from that subtree.")]
pub enum PolicyCommand {
    /// Apply one explicitly approved desktop editor mutation from stdin.
    #[command(hide = true)]
    Apply,
    /// Add an argv command policy.
    Add(PolicyAddArgs),
    /// Find runnable commands in project manifests.
    Detect {
        /// Emit JSON for agents and automation.
        #[arg(long)]
        json: bool,
        /// Statically scan each command's scope to suggest optional secret keys (metadata-only).
        #[arg(long)]
        suggest_keys: bool,
        /// Restrict --suggest-keys to a single policy name (configured or detected).
        #[arg(long, value_name = "NAME", requires = "suggest_keys")]
        policy: Option<String>,
    },
    /// Append optional secret names to a policy.
    Allow(PolicySecretsArgs),
    /// Append required secret names to a policy.
    Require(PolicySecretsArgs),
    /// Remove secret names from a policy (required, optional, and shared).
    #[command(visible_alias = "revoke")]
    Remove(PolicyRemoveSecretsArgs),
    /// Delete a command policy.
    Delete(PolicyDeleteArgs),
    /// Edit a command policy in the configured editor.
    Edit(PolicyEditArgs),
    /// Review and approve the current policy source for execution.
    Refresh(PolicyRefreshArgs),
    /// Propose, review, and approve first policies across the fleet (`--fleet`).
    Setup(crate::commands::fleet::setup::PolicySetupArgs),
    /// Validate policy metadata in locket.toml.
    Doctor,
}

#[derive(Debug, Args)]
pub struct PolicyAddArgs {
    /// Command policy name.
    name: String,
    /// Allow extra trailing arguments to be appended when running this argv policy.
    #[arg(long)]
    allow_extra_args: bool,
    /// Command and arguments after `--`.
    #[arg(last = true, required = true)]
    command: Vec<String>,
}

#[derive(Debug, Args)]
pub struct PolicySecretsArgs {
    /// Command policy name.
    name: String,
    /// Secret names to add.
    #[arg(required = true)]
    keys: Vec<String>,
}

#[derive(Debug, Args)]
pub struct PolicyRemoveSecretsArgs {
    /// Command policy name.
    name: String,
    /// Secret names to remove.
    #[arg(required = true)]
    keys: Vec<String>,
}

#[derive(Debug, Args)]
pub struct PolicyDeleteArgs {
    /// Command policy name.
    name: String,
}

#[derive(Debug, Args)]
pub struct PolicyEditArgs {
    /// Command policy name.
    name: String,
}

#[derive(Debug, Args)]
pub struct PolicyRefreshArgs {
    /// Command policy name (omit when using --all).
    #[arg(required_unless_present = "all", conflicts_with = "all")]
    name: Option<String>,
    /// Review and approve all unapproved or changed policies in one interactive confirmation.
    #[arg(long)]
    all: bool,
    /// Select projects by name, id, or trusted root (repeatable; requires --all).
    #[arg(long = "project", value_name = "PROJECT", requires = "all")]
    projects: Vec<String>,
    /// Review every trusted project with pending policies, not only the
    /// current one (requires --all).
    #[arg(long, requires = "all", conflicts_with = "projects")]
    fleet: bool,
}

pub fn command(
    context: &RuntimeContext,
    output: &mut impl Write,
    command: PolicyCommand,
) -> Result<(), CliError> {
    match command {
        PolicyCommand::Apply => apply_editor_command(context, output),
        PolicyCommand::Add(args) => add(context, output, args),
        PolicyCommand::Detect { json, suggest_keys, policy } => {
            detect(context, output, json, suggest_keys, policy.as_deref())
        }
        PolicyCommand::Allow(args) => allow(context, output, args),
        PolicyCommand::Require(args) => require(context, output, args),
        PolicyCommand::Remove(args) => remove(context, output, args),
        PolicyCommand::Delete(args) => delete(context, output, args),
        PolicyCommand::Edit(args) => edit(context, output, &args),
        PolicyCommand::Refresh(args) => refresh(context, output, &args),
        PolicyCommand::Setup(args) => {
            crate::commands::fleet::setup::policy_setup_command(context, output, &args)
        }
        PolicyCommand::Doctor => doctor(context, output),
    }
}

pub fn collect_vault_key_metadata(
    context: &RuntimeContext,
    root: &Path,
) -> (BTreeSet<String>, std::collections::BTreeMap<String, Vec<String>>, Option<String>) {
    let mut keys = BTreeSet::new();
    let mut key_profiles: std::collections::BTreeMap<String, Vec<String>> =
        std::collections::BTreeMap::new();
    let config_path = root.join(LOCKET_TOML);
    let Ok(config) = crate::read_project_config(&config_path) else {
        return (keys, key_profiles, None);
    };
    let default_profile = Some(config.default_profile.as_str().to_owned());
    let Ok(store) = Store::open_read_only(&context.store_path) else {
        return (keys, key_profiles, default_profile);
    };
    let project_id = config.project_id.as_str();
    let Ok(profiles) = store.list_profiles(project_id) else {
        return (keys, key_profiles, default_profile);
    };
    for profile in profiles {
        if let Ok(rows) = store.list_active_secret_metadata_by_profile(project_id, &profile.id) {
            for row in rows {
                keys.insert(row.name.clone());
                let list = key_profiles.entry(row.name).or_default();
                if !list.contains(&profile.name) {
                    list.push(profile.name.clone());
                }
            }
        }
        if let Ok(links) = store.list_active_secret_links_by_profile(project_id, &profile.id) {
            for link in links {
                keys.insert(link.link.local_name.clone());
                let list = key_profiles.entry(link.link.local_name).or_default();
                if !list.contains(&profile.name) {
                    list.push(profile.name.clone());
                }
            }
        }
    }
    (keys, key_profiles, default_profile)
}

fn collect_policy_command_targets(
    root: &Path,
    detected: &[crate::commands::project::detect::PolicyDetection],
    filter_policy: Option<&str>,
) -> Vec<PolicyCommandTarget> {
    let mut targets = Vec::new();
    let mut seen = BTreeSet::new();

    if let Ok(text) = fs::read_to_string(root.join(LOCKET_TOML))
        && let Ok(doc) = PolicyDocument::from_toml_str(&text)
    {
        for (name, policy) in doc.commands {
            if filter_policy.is_some_and(|want| want != name) {
                continue;
            }
            let (argv, shell) = match policy.command {
                CommandSpec::Argv(argv) => (argv, None),
                CommandSpec::Shell(shell) => (Vec::new(), Some(shell)),
            };
            seen.insert(name.clone());
            targets.push(PolicyCommandTarget { name, argv, shell });
        }
    }

    for row in detected {
        if filter_policy.is_some_and(|want| want != row.name) || !seen.insert(row.name.clone()) {
            continue;
        }
        targets.push(PolicyCommandTarget {
            name: row.name.clone(),
            argv: row.argv.clone(),
            shell: None,
        });
    }
    targets
}

fn detect(
    context: &RuntimeContext,
    output: &mut impl Write,
    json_output: bool,
    suggest_keys: bool,
    policy_filter: Option<&str>,
) -> Result<(), CliError> {
    let cwd = context.cwd.canonicalize()?;
    let config_root = cwd.ancestors().find(|root| root.join(LOCKET_TOML).is_file());
    let scan_root = config_root.unwrap_or(&cwd);
    let detected = detect_policy_commands(scan_root, true)?;
    let suggestions = suggest_keys.then(|| {
        let (vault_keys, key_profiles, default_profile) =
            collect_vault_key_metadata(context, scan_root);
        let targets = collect_policy_command_targets(scan_root, &detected, policy_filter);
        suggest_project_keys(
            scan_root,
            &vault_keys,
            &key_profiles,
            default_profile.as_deref(),
            &targets,
        )
    });

    if json_output {
        if let Some(suggestions) = suggestions {
            let payload = json!({
                "commands": detected,
                "key_suggestions": suggestions,
            });
            serde_json::to_writer_pretty(&mut *output, &payload)?;
        } else {
            serde_json::to_writer_pretty(&mut *output, &detected)?;
        }
        writeln!(output)?;
    } else {
        write_detected_commands_text(output, &detected)?;
        if let Some(suggestions) = suggestions {
            write_key_suggestions_text(output, &suggestions)?;
        }
    }
    Ok(())
}

fn write_detected_commands_text(
    output: &mut impl Write,
    detected: &[crate::commands::project::detect::PolicyDetection],
) -> Result<(), CliError> {
    if detected.is_empty() {
        writeln!(output, "No runnable commands detected.")?;
        return Ok(());
    }
    for row in detected {
        writeln!(
            output,
            "{}: {} (source_file={}, already_configured={})",
            row.name, row.command_preview, row.source_file, row.already_configured
        )?;
        if !row.already_configured {
            writeln!(output, "  add: {}", row.suggested_command)?;
        }
    }
    if detected.iter().any(|row| !row.already_configured) {
        writeln!(
            output,
            "next: grant required secrets explicitly with `locket policy require <name> <KEY>...`"
        )?;
        writeln!(
            output,
            "tip: use finite, offline check commands that do not install packages \
             (such as test, typecheck, build, or `pnpm --offline ...`) \
             with `locket import --verify-policy <name>`"
        )?;
    }
    Ok(())
}

fn write_key_suggestions_text(
    output: &mut impl Write,
    suggestions: &crate::commands::project::detect::KeySuggestions,
) -> Result<(), CliError> {
    writeln!(
        output,
        "key_suggestions (metadata_only=yes, scanned_files={}):",
        suggestions.scanned_files
    )?;
    for entry in &suggestions.policies {
        writeln!(output, "  policy {} [scope={}]:", entry.policy, entry.scope)?;
        if entry.referenced_keys.is_empty() {
            writeln!(output, "    referenced_keys: (none)")?;
        } else {
            writeln!(
                output,
                "    referenced_keys ({}): {}",
                entry.referenced_keys.len(),
                entry.referenced_keys.join(" ")
            )?;
            for key in &entry.referenced_keys {
                if let Some(paths) = entry.key_locations.get(key) {
                    writeln!(output, "      {key}: {}", paths.join(", "))?;
                }
            }
        }
        if !entry.could_also_read_keys.is_empty() {
            writeln!(
                output,
                "    could_also_read_keys ({}): {} (referenced in wrapper script without sourcing .env; not auto-suggested)",
                entry.could_also_read_keys.len(),
                entry.could_also_read_keys.join(" ")
            )?;
        }
        if !entry.excluded_sensitive_keys.is_empty() {
            writeln!(
                output,
                "    excluded_sensitive_keys ({}): {} (not auto-suggested for non-runtime policy)",
                entry.excluded_sensitive_keys.len(),
                entry.excluded_sensitive_keys.join(" ")
            )?;
        }
        if !entry.keys_missing_from_default_profile.is_empty() {
            let default_label = suggestions.default_profile.as_deref().unwrap_or("default");
            let items: Vec<String> = entry
                .keys_missing_from_default_profile
                .iter()
                .map(|(key, profiles)| format!("{key} (in: {})", profiles.join(", ")))
                .collect();
            writeln!(output, "    not_in_default_profile ({default_label}): {}", items.join(", "))?;
        }
        if let Some(cmd) = &entry.suggested_allow_command {
            writeln!(output, "    suggest: {cmd}")?;
        }
    }
    if !suggestions.unreferenced_keys.is_empty() {
        writeln!(
            output,
            "  unreferenced_keys ({}): {}",
            suggestions.unreferenced_keys.len(),
            suggestions.unreferenced_keys.join(" ")
        )?;
    }
    if !suggestions.code_only_keys.is_empty() {
        writeln!(
            output,
            "  code_only_keys ({}): {}",
            suggestions.code_only_keys.len(),
            suggestions.code_only_keys.join(" ")
        )?;
    }
    if suggestions.scan_truncated {
        writeln!(
            output,
            "  note: scan stopped early at size/depth limit; review locket.toml if keys were missed"
        )?;
    }
    Ok(())
}

pub fn allows_immediate_policy_approval(context: &RuntimeContext) -> bool {
    !crate::runtime::prompts::prompts_disabled() && context.confirmation_reader.is_interactive()
}

fn finish_policy_mutation(
    context: &RuntimeContext,
    output: &mut impl Write,
    project_id: &str,
    document: &toml::Value,
    policy_document: &PolicyDocument,
    name: &str,
    operation: &str,
) -> Result<(), CliError> {
    if matches!(operation, "allow" | "require")
        && let Ok(Some(resolved)) = crate::resolve_project(&context.cwd)
    {
        let _ = write_nested_project_overlap_warnings(
            context,
            output,
            &resolved,
            policy_document,
            Some(name),
        );
    }
    if allows_immediate_policy_approval(context) {
        write_policy_index_update_if_available(
            context,
            project_id,
            document,
            policy_document,
            name,
            mutation_approval_operation(operation)?,
        )?;
        pump_policies_to_agent(context, project_id, policy_document);
        write_policy_update(output, name, operation, true)
    } else {
        write_policy_update(output, name, operation, false)
    }
}

/// The audit operation of an approving `policy` subcommand.
fn mutation_approval_operation(operation: &str) -> Result<PolicyApprovalOperation, CliError> {
    Ok(match operation {
        "add" => PolicyApprovalOperation::Add,
        "allow" => PolicyApprovalOperation::Allow,
        "require" => PolicyApprovalOperation::Require,
        "remove" => PolicyApprovalOperation::Remove,
        "edit" => PolicyApprovalOperation::Edit,
        _ => return Err(metadata_invalid_error(format!("unknown policy operation: {operation}"))),
    })
}

fn add(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: PolicyAddArgs,
) -> Result<(), CliError> {
    validate_policy_name(&args.name)?;
    let resolved = require_project(context)?;
    let path = resolved.root.join(LOCKET_TOML);
    let mut document = read_locket_toml(&path)?;
    let commands = commands_table_mut(&mut document)?;
    if commands.contains_key(&args.name) {
        return Err(secret_already_exists_error(format!(
            "command policy already exists: {}",
            args.name
        )));
    }

    let mut policy = toml::map::Map::new();
    policy.insert("argv".to_owned(), string_array(args.command));
    if args.allow_extra_args {
        policy.insert("allow_extra_args".to_owned(), toml::Value::Boolean(true));
    }
    commands.insert(args.name.clone(), toml::Value::Table(policy));
    let policy_document = write_validated_locket_toml(&path, &document)?;
    finish_policy_mutation(
        context,
        output,
        resolved.config.project_id.as_str(),
        &document,
        &policy_document,
        &args.name,
        "add",
    )
}

fn allow(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: PolicySecretsArgs,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let path = resolved.root.join(LOCKET_TOML);
    let mut document = read_locket_toml(&path)?;
    let policy = policy_table_mut(&mut document, &args.name)?;
    let keys = validate_secret_names(args.keys)?;
    append_without_duplicates(policy, "optional_secrets", &keys)?;
    let policy_document = write_validated_locket_toml(&path, &document)?;
    finish_policy_mutation(
        context,
        output,
        resolved.config.project_id.as_str(),
        &document,
        &policy_document,
        &args.name,
        "allow",
    )
}

fn require(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: PolicySecretsArgs,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let path = resolved.root.join(LOCKET_TOML);
    let mut document = read_locket_toml(&path)?;
    let policy = policy_table_mut(&mut document, &args.name)?;
    let keys = validate_secret_names(args.keys)?;
    append_without_duplicates(policy, "required_secrets", &keys)?;
    remove_values(policy, "optional_secrets", &keys)?;
    let policy_document = write_validated_locket_toml(&path, &document)?;
    finish_policy_mutation(
        context,
        output,
        resolved.config.project_id.as_str(),
        &document,
        &policy_document,
        &args.name,
        "require",
    )
}

fn remove(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: PolicyRemoveSecretsArgs,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let path = resolved.root.join(LOCKET_TOML);
    let mut document = read_locket_toml(&path)?;
    let policy = policy_table_mut(&mut document, &args.name)?;
    let keys = validate_secret_names(args.keys)?;
    remove_values(policy, "required_secrets", &keys)?;
    remove_values(policy, "optional_secrets", &keys)?;
    remove_values(policy, "shared_secrets", &keys)?;
    let policy_document = write_validated_locket_toml(&path, &document)?;
    finish_policy_mutation(
        context,
        output,
        resolved.config.project_id.as_str(),
        &document,
        &policy_document,
        &args.name,
        "remove",
    )
}

fn delete(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: PolicyDeleteArgs,
) -> Result<(), CliError> {
    let PolicyDeleteArgs { name } = args;
    let resolved = require_project(context)?;
    let path = resolved.root.join(LOCKET_TOML);
    let mut document = read_locket_toml(&path)?;
    let commands = commands_table_mut(&mut document)?;
    if !commands.contains_key(&name) {
        return Err(policy_not_found_error(format!("command policy not found: {name}")));
    }
    write_policy_delete_confirmation(output, &name)?;
    let confirmation = context.confirmation_reader.read_confirmation("policy delete")?;
    if confirmation.trim_end_matches(['\r', '\n']) != name {
        return Err(confirmation_failed_error("confirmation did not match policy name"));
    }
    commands.remove(&name);
    let policy_document = write_validated_locket_toml(&path, &document)?;
    write_policy_index_delete_if_available(context, resolved.config.project_id.as_str(), &name)?;
    pump_policies_to_agent(context, resolved.config.project_id.as_str(), &policy_document);
    write_policy_update(output, &name, "delete", true)
}

fn edit(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &PolicyEditArgs,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let path = resolved.root.join(LOCKET_TOML);
    let mut document = read_locket_toml(&path)?;
    ensure_policy_exists(&document, &args.name)?;
    let editor = configured_editor(context)?;
    let edit_path = write_edit_copy(&path, &document)?;
    let edit_result = run_policy_editor(&editor, &edit_path)
        .and_then(|()| apply_edited_policy(&mut document, &edit_path, &args.name));
    let cleanup_result = fs::remove_file(&edit_path);
    if let Err(error) = cleanup_result
        && error.kind() != io::ErrorKind::NotFound
        && edit_result.is_ok()
    {
        return Err(error.into());
    }
    let policy_document = edit_result?;
    finish_policy_mutation(
        context,
        output,
        resolved.config.project_id.as_str(),
        &document,
        &policy_document,
        &args.name,
        "edit",
    )
}

fn refresh(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &PolicyRefreshArgs,
) -> Result<(), CliError> {
    if args.all {
        let scope = if args.fleet {
            RefreshScope::Fleet
        } else if args.projects.is_empty() {
            RefreshScope::Current
        } else {
            RefreshScope::Selected(&args.projects)
        };
        return refresh_all(context, output, scope);
    }
    let name = args
        .name
        .as_deref()
        .ok_or_else(|| invalid_reference_error("policy name is required unless --all is set"))?;
    refresh_one(context, output, name)
}

pub fn refresh_one(
    context: &RuntimeContext,
    output: &mut impl Write,
    name: &str,
) -> Result<(), CliError> {
    validate_policy_name(name)?;
    let resolved = require_project(context)?;
    let store = open_store(context)?;
    crate::ensure_trusted_project_root(&store, &resolved)?;
    let path = resolved.root.join(LOCKET_TOML);
    let source = read_locket_toml(&path)?;
    let parsed = PolicyDocument::from_toml_value(&source)
        .map_err(|_| metadata_invalid_error("Invalid policy configuration. Check locket.toml."))?;
    let policy = parsed
        .commands
        .get(name)
        .ok_or_else(|| policy_not_found_error(format!("command policy not found: {name}")))?;
    let status = if let Some(index) =
        store.get_command_policy_index(resolved.config.project_id.as_str(), name)?
    {
        let digest = locket_core::policy::policy_source_digest(&source, name)?;
        if policy_index_matches_source(&index, &resolved, &source, name, &digest)? {
            "already approved"
        } else {
            "changed since last approval"
        }
    } else {
        "new approval"
    };
    drop(store);
    writeln!(output, "policy_refresh: {name}")?;
    writeln!(output, "status: {status}")?;
    writeln!(output, "review_source: {:?}", path.display().to_string())?;
    write_refresh_review(output, policy, &parsed, &source)?;
    writeln!(output, "review the command, path scopes, and secret ACLs in this file")?;
    confirm_refresh_name(context, output, name)?;
    let current = read_locket_toml(&path)?;
    if *current != *source {
        return Err(metadata_invalid_error(
            "command configuration changed during approval; retry policy refresh",
        ));
    }
    write_policy_index_update_for_root(
        context,
        &resolved,
        &source,
        &parsed,
        name,
        PolicyApprovalOperation::Refresh,
    )?;
    pump_policies_to_agent(context, resolved.config.project_id.as_str(), &parsed);
    write_policy_update(output, name, "refresh", true)
}

pub fn confirm_refresh_name(
    context: &RuntimeContext,
    output: &mut impl Write,
    name: &str,
) -> Result<(), CliError> {
    writeln!(output, "type '{}' to confirm policy refresh", name.escape_debug())?;
    output.flush()?;
    let confirmation = context.confirmation_reader.read_confirmation("policy refresh")?;
    if confirmation.trim_end_matches(['\r', '\n']) != name {
        return Err(confirmation_failed_error("confirmation did not match policy name"));
    }
    Ok(())
}

struct PendingRefreshProject {
    resolved: ResolvedProject,
    path: PathBuf,
    source: locket_platform::PolicyFileDocument,
    parsed: PolicyDocument,
    pending: Vec<(String, &'static str)>,
}

/// Which projects `policy refresh --all` reviews.
#[derive(Clone, Copy)]
enum RefreshScope<'a> {
    /// The project of the current directory.
    Current,
    /// Projects named with `--project`.
    Selected(&'a [String]),
    /// Every trusted project (`--fleet`).
    Fleet,
}

/// The trusted projects `scope` selects. In fleet mode a project whose root
/// cannot be trusted is added to `skipped` with the reason instead.
fn refresh_targets(
    context: &RuntimeContext,
    store: &Store,
    scope: RefreshScope<'_>,
    skipped: &mut Vec<(String, String)>,
) -> Result<Vec<ResolvedProject>, CliError> {
    let mut targets = Vec::new();
    let mut seen_project_ids = BTreeSet::new();

    match scope {
        RefreshScope::Current => {
            let resolved = require_project(context)?;
            crate::ensure_trusted_project_root(store, &resolved)?;
            seen_project_ids.insert(resolved.config.project_id.as_str().to_owned());
            targets.push(resolved);
        }
        RefreshScope::Selected(selectors) => {
            for selector in selectors {
                let project =
                    crate::commands::discovery::select_project(store, &context.cwd, selector)?;
                if !seen_project_ids.insert(project.id.clone()) {
                    continue;
                }
                let resolved =
                    crate::commands::discovery::trusted_project_config(store, &project.id)?
                        .ok_or_else(|| {
                            typed_cli_error(
                                LocketError::ProjectRootUntrusted,
                                format!(
                                    "project {} has no trusted root containing locket.toml",
                                    project.name
                                ),
                            )
                        })?;
                crate::ensure_trusted_project_root(store, &resolved)?;
                targets.push(resolved);
            }
        }
        RefreshScope::Fleet => {
            for project in store.list_projects()? {
                if project.id.starts_with(crate::commands::discovery::SHARED_PROJECT_PREFIX) {
                    continue;
                }
                let trusted =
                    crate::commands::discovery::trusted_project_config(store, &project.id)
                        .and_then(|resolved| {
                            resolved
                                .map(|resolved| {
                                    crate::ensure_trusted_project_root(store, &resolved)
                                        .map(|()| resolved)
                                })
                                .transpose()
                        });
                match trusted {
                    Ok(Some(resolved)) => targets.push(resolved),
                    Ok(None) => skipped
                        .push((project.name, "no trusted root containing locket.toml".to_owned())),
                    Err(error) => skipped.push((project.name, error.to_string())),
                }
            }
        }
    }
    Ok(targets)
}

/// What `policy refresh --all` found to review.
struct PendingRefreshScan {
    projects: Vec<PendingRefreshProject>,
    /// Pending policies across `projects`.
    total: usize,
    /// In fleet mode, projects left out with the reason (no trusted root,
    /// invalid `locket.toml`).
    skipped: Vec<(String, String)>,
}

/// The projects with pending policies in `scope`.
fn collect_pending_refresh_projects(
    context: &RuntimeContext,
    scope: RefreshScope<'_>,
) -> Result<PendingRefreshScan, CliError> {
    let store = open_store(context)?;
    let mut skipped = Vec::new();
    let targets = refresh_targets(context, &store, scope, &mut skipped)?;
    let fleet = matches!(scope, RefreshScope::Fleet);

    let mut pending_projects = Vec::new();
    let mut total_pending = 0_usize;
    for resolved in targets {
        let path = resolved.root.join(LOCKET_TOML);
        let loaded = read_locket_toml(&path).and_then(|source| {
            let parsed = PolicyDocument::from_toml_value(&source).map_err(|_| {
                metadata_invalid_error(format!(
                    "Invalid policy configuration in {}. Check locket.toml.",
                    path.display()
                ))
            })?;
            Ok((source, parsed))
        });
        let (source, parsed) = match loaded {
            Ok(loaded) => loaded,
            // One broken project does not stop a fleet-wide review.
            Err(error) if fleet => {
                skipped.push((resolved.config.name.clone(), error.to_string()));
                continue;
            }
            Err(error) => return Err(error),
        };
        let mut pending = Vec::new();
        for name in parsed.commands.keys() {
            let status = if let Some(index) =
                store.get_command_policy_index(resolved.config.project_id.as_str(), name)?
            {
                let digest = locket_core::policy::policy_source_digest(&source, name)?;
                if policy_index_matches_source(&index, &resolved, &source, name, &digest)? {
                    continue;
                }
                "changed since last approval"
            } else {
                "new approval"
            };
            pending.push((name.clone(), status));
        }
        total_pending += pending.len();
        if !pending.is_empty() {
            pending_projects.push(PendingRefreshProject {
                resolved,
                path,
                source,
                parsed,
                pending,
            });
        }
    }
    Ok(PendingRefreshScan { projects: pending_projects, total: total_pending, skipped })
}

fn refresh_all(
    context: &RuntimeContext,
    output: &mut impl Write,
    scope: RefreshScope<'_>,
) -> Result<(), CliError> {
    if !allows_immediate_policy_approval(context) {
        return Err(tty_required_error("policy refresh --all requires interactive confirmation"));
    }
    let PendingRefreshScan { projects: pending_projects, total: total_pending, skipped } =
        collect_pending_refresh_projects(context, scope)?;
    for (project, reason) in &skipped {
        writeln!(output, "skipped: {project} ({reason})")?;
    }

    if total_pending == 0 {
        writeln!(output, "policy_refresh_all: up_to_date")?;
        writeln!(output, "pending: 0")?;
        writeln!(output, "metadata_only: yes")?;
        return Ok(());
    }

    writeln!(
        output,
        "policy_refresh_all: {total_pending} pending across {} project(s)",
        pending_projects.len()
    )?;
    for project in &pending_projects {
        for (name, status) in &project.pending {
            let policy = project.parsed.commands.get(name).ok_or_else(|| {
                policy_not_found_error(format!("command policy not found: {name}"))
            })?;
            writeln!(
                output,
                "project: {} ({})",
                project.resolved.config.name, project.resolved.config.project_id
            )?;
            writeln!(output, "policy_refresh: {name}")?;
            writeln!(output, "status: {status}")?;
            writeln!(output, "review_source: {:?}", project.path.display().to_string())?;
            write_refresh_review(output, policy, &project.parsed, &project.source)?;
        }
    }

    let expected = if total_pending == 1 {
        "approve 1 policy".to_owned()
    } else {
        format!("approve {total_pending} policies")
    };
    writeln!(output, "review every command, path scope, and secret ACL above")?;
    writeln!(output, "type '{expected}' to confirm batch policy refresh")?;
    output.flush()?;
    let max_confirm_attempts: usize = 3;
    let mut confirmed = false;
    for attempt in 1..=max_confirm_attempts {
        let confirmation = context.confirmation_reader.read_confirmation("policy refresh --all")?;
        if confirmation.trim_end_matches(['\r', '\n']) == expected {
            confirmed = true;
            break;
        }
        if attempt < max_confirm_attempts {
            writeln!(
                output,
                "confirmation did not match; type '{expected}' (attempt {}/{max_confirm_attempts}, Ctrl-C to cancel)",
                attempt + 1
            )?;
            output.flush()?;
        }
    }
    if !confirmed {
        return Err(confirmation_failed_error(
            "confirmation did not match expected approval phrase",
        ));
    }

    // Verify no locket.toml changed while waiting for confirmation before writing any approval.
    for project in &pending_projects {
        let current = read_locket_toml(&project.path)?;
        if *current != *project.source {
            return Err(metadata_invalid_error(format!(
                "command configuration changed during approval in {}; retry policy refresh --all",
                project.path.display()
            )));
        }
    }

    // One user verification covers every project the agent holds unlocked.
    let _grants =
        request_approval_grants(context, pending_projects.iter().map(|project| &project.resolved))?;
    locket_platform::with_cached_root_kek(|| -> Result<(), CliError> {
        for project in &pending_projects {
            let names = project.pending.iter().map(|(name, _)| name.clone()).collect::<Vec<_>>();
            if let Some(mut index) = PolicyIndexWriter::open(context, &project.resolved)? {
                index.approve(
                    &project.resolved,
                    &project.source,
                    &project.parsed,
                    &names,
                    PolicyApprovalOperation::Refresh,
                )?;
            }
            pump_policies_to_agent(
                context,
                project.resolved.config.project_id.as_str(),
                &project.parsed,
            );
        }
        Ok(())
    })?;

    writeln!(output, "approved_policies: {total_pending}")?;
    writeln!(output, "projects: {}", pending_projects.len())?;
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

/// A detected command proposed as a new argv policy with optional names.
pub struct NewArgvPolicy {
    pub name: String,
    pub argv: Vec<String>,
    pub optional_secrets: Vec<String>,
}

/// Adds `policies` to `document` in memory, as `policy add` followed by
/// `policy allow` would, and validates the result without writing it.
pub fn stage_new_policies(
    document: &mut toml::Value,
    policies: &[NewArgvPolicy],
) -> Result<PolicyDocument, CliError> {
    for new in policies {
        validate_policy_name(&new.name)?;
        let keys = validate_secret_names(new.optional_secrets.clone())?;
        let commands = commands_table_mut(document)?;
        if commands.contains_key(&new.name) {
            return Err(secret_already_exists_error(format!(
                "command policy already exists: {}",
                new.name
            )));
        }
        let mut policy = toml::map::Map::new();
        policy.insert("argv".to_owned(), string_array(new.argv.clone()));
        if !keys.is_empty() {
            append_without_duplicates(&mut policy, "optional_secrets", &keys)?;
        }
        commands.insert(new.name.clone(), toml::Value::Table(policy));
    }
    PolicyDocument::from_toml_value(document)
        .map_err(|_| metadata_invalid_error("proposed policy configuration is invalid"))
}

/// Saves a staged `locket.toml` (refusing concurrent edits) and approves each
/// named policy exactly as an interactive `policy add` does.
pub fn save_and_approve_policies(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    document: &locket_platform::PolicyFileDocument,
    names: &[String],
) -> Result<(), CliError> {
    let path = resolved.root.join(LOCKET_TOML);
    // Get approval access before writing the proposed policies.
    let mut index = PolicyIndexWriter::open(context, resolved)?;
    let parsed = write_validated_locket_toml(&path, document)?;
    if let Some(index) = index.as_mut() {
        index.approve(resolved, document, &parsed, names, PolicyApprovalOperation::Add)?;
    }
    pump_policies_to_agent(context, resolved.config.project_id.as_str(), &parsed);
    Ok(())
}

/// Publishes the reviewed setup source and commits all approval rows together.
pub fn save_and_approve_setup(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    document: &locket_platform::PolicyFileDocument,
    names: &[String],
    operation: PolicyApprovalOperation,
    script_hashes: &BTreeMap<String, String>,
    recheck: impl FnOnce() -> Result<(), CliError>,
) -> Result<(), CliError> {
    let path = resolved.root.join(LOCKET_TOML);
    // Key access may show a dialog. Recheck the reviewed inputs after it.
    let mut index =
        if names.is_empty() { None } else { PolicyIndexWriter::open(context, resolved)? };
    recheck()?;
    document.require_current_source().map_err(|error| metadata_invalid_error(error.to_string()))?;
    let rendered =
        document.rendered_source().map_err(|error| metadata_invalid_error(error.to_string()))?;
    let parsed = write_validated_locket_toml(&path, document)?;
    if let Some(index) = index.as_mut()
        && let Err(error) =
            index.approve_reviewed(resolved, document, &parsed, names, operation, script_hashes)
    {
        document.restore_if_current(&rendered).map_err(|restore_error| {
            metadata_invalid_error(format!("{error}; restoring locket.toml: {restore_error}"))
        })?;
        return Err(error);
    }
    pump_policies_to_agent(context, resolved.config.project_id.as_str(), &parsed);
    Ok(())
}

/// Approves `names` against the unchanged `source`, as `policy refresh` does,
/// without rewriting `locket.toml`.
pub fn reapprove_policies(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    source: &toml::Value,
    parsed: &PolicyDocument,
    names: &[String],
) -> Result<(), CliError> {
    if let Some(mut index) = PolicyIndexWriter::open(context, resolved)? {
        index.approve(resolved, source, parsed, names, PolicyApprovalOperation::Refresh)?;
    }
    pump_policies_to_agent(context, resolved.config.project_id.as_str(), parsed);
    Ok(())
}

/// Prints the approved metadata of `policy`: its command, secret names,
/// `default_profile` (the profile it runs under outside a bound path scope),
/// path scopes and gates. `source` is the raw `locket.toml` it was parsed from.
pub fn write_refresh_review(
    output: &mut impl Write,
    policy: &CommandPolicy,
    document: &PolicyDocument,
    source: &toml::Value,
) -> Result<(), CliError> {
    // Show configured command metadata without resolving references or retrieving vault values.
    let (kind, preview) = match &policy.command {
        CommandSpec::Argv(argv) => {
            let preview =
                argv.iter().map(|arg| locket_scan::redact_text(arg).text).collect::<Vec<_>>();
            ("argv", json!(preview))
        }
        CommandSpec::Shell(shell) => ("shell", json!(locket_scan::redact_text(shell).text)),
    };
    writeln!(output, "{kind}: {preview}")?;
    for (label, names) in [
        ("required_secret_names", &policy.required_secrets),
        ("optional_secret_names", &policy.optional_secrets),
        ("allowed_secret_names", &policy.allowed_secrets),
        ("shared_secret_names", &policy.shared_secrets),
    ] {
        writeln!(output, "{label}: {}", secret_name_strings(names).join(" "))?;
    }
    writeln!(output, "env_mode: {}", policy.env_mode)?;
    writeln!(output, "override: {}", policy.override_behavior)?;
    writeln!(
        output,
        "default_profile: {}",
        source.get("default_profile").and_then(toml::Value::as_str).unwrap_or("(none)")
    )?;
    writeln!(output, "path_scopes:")?;
    if document.path_scopes.is_empty() {
        writeln!(output, "  (none)")?;
    }
    for (path, scope) in &document.path_scopes {
        writeln!(
            output,
            "  {}",
            json!({
                "path": path,
                "profile": scope.profile.as_ref().map(locket_core::ProfileName::as_str),
                "required_secret_names": secret_name_strings(&scope.required_secrets),
                "optional_secret_names": secret_name_strings(&scope.optional_secrets),
            })
        )?;
    }
    writeln!(output, "confirm: {}", policy.confirm)?;
    writeln!(output, "require_user_verification: {}", policy.require_user_verification)?;
    writeln!(output, "require_agent: {}", policy.require_agent)?;
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

fn doctor(context: &RuntimeContext, output: &mut impl Write) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let path = resolved.root.join(LOCKET_TOML);
    let policy_text = fs::read_to_string(&path)?;
    let raw: toml::Value = toml::from_str(&policy_text)
        .map_err(|_| metadata_invalid_error("invalid project configuration"))?;
    let document = PolicyDocument::from_toml_value(&raw)
        .map_err(|error| metadata_invalid_error(error.to_string()))?;
    let refreshes = policy_indexes_needing_refresh(context, &resolved, &raw, &document)?;

    let has_lk_references = policy_text.contains("lk://");
    let validation = if document.commands.is_empty() {
        DoctorValidation::default()
    } else {
        validate_policies_via_agent(context, &resolved, &document, &refreshes)
    };

    let header_status = if !refreshes.is_empty()
        || validation.has_failures()
        || (validation.fatal_error.is_some() && has_lk_references)
    {
        "incomplete"
    } else {
        "ok"
    };
    writeln!(output, "policy_doctor: {header_status}")?;
    writeln!(output, "policies: {}", document.commands.len())?;
    writeln!(output, "metadata_only: yes")?;
    writeln!(output, "minimal_env_allowlist: {}", locket_exec::DEFAULT_SAFE_ALLOWLIST.join(" "))?;
    write_doctor_scanner_warnings(output, &path)?;
    for policy in document.commands.values().filter(|policy| !policy.override_explicit()) {
        writeln!(
            output,
            "warning: policy {} uses implicit override=locket; set override explicitly",
            policy.name
        )?;
    }
    write_nested_project_overlap_warnings(context, output, &resolved, &document, None)?;

    for report in &validation.reports {
        write_policy_doctor_report(output, report)?;
    }
    for name in &refreshes {
        writeln!(output, "warning: policy {name} needs local approval of its current source")?;
        writeln!(output, "next_step: review locket.toml, then run `locket policy refresh {name}`")?;
    }

    write_doctor_audit_if_available(context, &resolved, &validation)?;

    if matches!(validation.fatal_error.as_ref(), Some(FatalDoctorError::AgentUnavailable)) {
        writeln!(
            output,
            "next_step: run `locket agent start`, `locket unlock`, then `locket policy doctor`"
        )?;
        if has_lk_references {
            writeln!(output, "warning: lk:// validation skipped because agent is unavailable")?;
            writeln!(output, "unvalidated_lk_references: present")?;
            return Err(typed_cli_error(
                LocketError::AgentUnavailable,
                "AgentUnavailable: policy doctor could not validate lk:// references",
            ));
        }
        // No agent and no lk:// references → keep the legacy "ok"
        // outcome so projects that have not yet started the agent can
        // still run `policy doctor` for the scanner checks.
        if refreshes.is_empty() {
            return Ok(());
        }
    }
    if matches!(validation.fatal_error.as_ref(), Some(FatalDoctorError::UnlockRequired)) {
        let unlock = if validation
            .exit_error
            .as_ref()
            .is_some_and(|error| error.to_string().contains("Global Vault"))
        {
            "locket unlock --shared"
        } else {
            "locket unlock"
        };
        writeln!(output, "next_step: run `{unlock}`, then `locket policy doctor`")?;
    }
    if !refreshes.is_empty() {
        return Err(typed_cli_error(
            LocketError::PolicyValidationIncomplete,
            "policy indexes need approval; review locket.toml and run the listed policy refresh commands",
        ));
    }

    if let Some(error) = validation.exit_error {
        return Err(error);
    }
    Ok(())
}

struct NestedProjectInfo {
    rel_path: String,
    project_id: String,
    default_profile: String,
    policy_keys: BTreeSet<String>,
}

enum OverlapValueComparison {
    Differ,
    Match,
    Unchecked,
}

fn is_vault_unlocked_no_prompt(context: &RuntimeContext, project_id: &str) -> bool {
    #[cfg(test)]
    if context.agent_data_dir.is_none() {
        return context.key_store.load_master_key(project_id).is_ok();
    }
    crate::commands::agent::request_project_status_snapshot(
        &crate::agent_socket_path(context),
        project_id,
    )
    .is_ok_and(|snapshot| {
        snapshot["project_id"].as_str() == Some(project_id)
            && snapshot["lock_state"].as_str() == Some("unlocked")
    })
}

fn constant_time_eq(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut diff = 0_u8;
    for (&lhs, &rhs) in left.iter().zip(right) {
        diff |= std::hint::black_box(lhs ^ rhs);
    }
    diff == 0
}

fn compare_overlap_key(
    context: &RuntimeContext,
    store: &Store,
    root_profile: &locket_store::ProfileRecord,
    nested_profile: &locket_store::ProfileRecord,
    key: &str,
) -> OverlapValueComparison {
    let Ok(secret_name) = SecretName::new(key) else {
        return OverlapValueComparison::Unchecked;
    };
    let Ok(root_secret) = crate::support::secret_helpers::resolve_active_secret_in_profile(
        store,
        root_profile,
        &secret_name,
    ) else {
        return OverlapValueComparison::Unchecked;
    };
    let Ok(nested_secret) = crate::support::secret_helpers::resolve_active_secret_in_profile(
        store,
        nested_profile,
        &secret_name,
    ) else {
        return OverlapValueComparison::Unchecked;
    };
    if root_secret.id == nested_secret.id
        && root_secret.current_version == nested_secret.current_version
    {
        return OverlapValueComparison::Match;
    }
    if root_secret.project_id != root_profile.project_id
        && !is_vault_unlocked_no_prompt(context, &root_secret.project_id)
    {
        return OverlapValueComparison::Unchecked;
    }
    if nested_secret.project_id != nested_profile.project_id
        && !is_vault_unlocked_no_prompt(context, &nested_secret.project_id)
    {
        return OverlapValueComparison::Unchecked;
    }
    let Ok(root_value) = crate::support::secret_helpers::decrypt_secret_version(
        context,
        store,
        &root_secret.project_id,
        &root_secret.profile_id,
        &root_secret,
        root_secret.current_version,
    ) else {
        return OverlapValueComparison::Unchecked;
    };
    let Ok(nested_value) = crate::support::secret_helpers::decrypt_secret_version(
        context,
        store,
        &nested_secret.project_id,
        &nested_secret.profile_id,
        &nested_secret,
        nested_secret.current_version,
    ) else {
        return OverlapValueComparison::Unchecked;
    };
    if constant_time_eq(root_value.as_bytes(), nested_value.as_bytes()) {
        OverlapValueComparison::Match
    } else {
        OverlapValueComparison::Differ
    }
}

fn format_key_list(keys: &[&str], limit: usize) -> String {
    let shown = keys.iter().take(limit).copied().collect::<Vec<_>>().join(", ");
    if keys.len() > limit { format!("{shown} (+{} more)", keys.len() - limit) } else { shown }
}

fn write_policy_overlap_warning(
    context: &RuntimeContext,
    output: &mut impl Write,
    policy_name: &str,
    nested_rel: &str,
    overlap: &[&str],
    comparison_context: Option<(
        &Store,
        &locket_store::ProfileRecord,
        &locket_store::ProfileRecord,
    )>,
) -> Result<(), CliError> {
    use std::fmt::Write as _;

    const MAX_KEYS_DISPLAY: usize = 8;
    if let Some((store, root_prof, nested_prof)) = comparison_context {
        let (differing, matching, unchecked) =
            locket_platform::without_keyring_user_interaction(|| {
                let mut differing = Vec::new();
                let mut matching = Vec::new();
                let mut unchecked = Vec::new();
                for &key in overlap {
                    match compare_overlap_key(context, store, root_prof, nested_prof, key) {
                        OverlapValueComparison::Differ => differing.push(key),
                        OverlapValueComparison::Match => matching.push(key),
                        OverlapValueComparison::Unchecked => unchecked.push(key),
                    }
                }
                (differing, matching, unchecked)
            });
        if !differing.is_empty() {
            let diff_summary = format_key_list(&differing, MAX_KEYS_DISPLAY);
            let mut details = format!("{} differ: {diff_summary}", differing.len());
            if !matching.is_empty() {
                let _ = write!(details, "; {} match", matching.len());
            }
            if !unchecked.is_empty() {
                let _ = write!(details, "; {} unchecked", unchecked.len());
            }
            writeln!(
                output,
                "warning: policy {policy_name} grants {} keys overlapping nested Locket project {nested_rel} ({details}); running it from the root may override the nested project's environment",
                overlap.len()
            )?;
            return Ok(());
        }
        if !matching.is_empty() && unchecked.is_empty() {
            writeln!(
                output,
                "warning: policy {policy_name} grants {} keys overlapping nested Locket project {nested_rel} (all {} values currently match)",
                overlap.len(),
                matching.len()
            )?;
            return Ok(());
        }
    }
    let summary = format_key_list(overlap, MAX_KEYS_DISPLAY);
    writeln!(
        output,
        "warning: policy {policy_name} grants keys overlapping nested Locket project {nested_rel} ({summary}); running it from the root may override the nested project's environment (unlock both vaults to see which values differ)"
    )?;
    Ok(())
}

fn write_nested_project_overlap_warnings(
    context: &RuntimeContext,
    output: &mut impl Write,
    resolved: &ResolvedProject,
    document: &PolicyDocument,
    only_policy: Option<&str>,
) -> Result<(), CliError> {
    if document.commands.is_empty() {
        return Ok(());
    }
    let nested = find_nested_locket_projects(&resolved.root, resolved.config.project_id.as_str());
    if nested.is_empty() {
        return Ok(());
    }
    let store = Store::open_read_only(&context.store_path).ok();
    let root_id = resolved.config.project_id.as_str();
    let root_unlocked = store.is_some() && is_vault_unlocked_no_prompt(context, root_id);
    let root_profile = store.as_ref().and_then(|s| default_profile(s, &resolved.config).ok());

    for info in nested {
        let mut nested_keys = info.policy_keys;
        if let Some(store) = store.as_ref()
            && let Ok(profiles) = store.list_profiles(&info.project_id)
        {
            for profile in profiles {
                if let Ok(rows) =
                    store.list_active_secret_metadata_by_profile(&info.project_id, &profile.id)
                {
                    for row in rows {
                        nested_keys.insert(row.name);
                    }
                }
                if let Ok(links) =
                    store.list_active_secret_links_by_profile(&info.project_id, &profile.id)
                {
                    for link in links {
                        nested_keys.insert(link.link.local_name);
                    }
                }
            }
        }
        if nested_keys.is_empty() {
            continue;
        }
        let nested_profile = store.as_ref().and_then(|s| {
            s.get_profile_by_name(&info.project_id, resolved.config.default_profile.as_str())
                .ok()
                .flatten()
                .or_else(|| {
                    s.get_profile_by_name(&info.project_id, &info.default_profile).ok().flatten()
                })
        });
        let comparison_context =
            if root_unlocked && is_vault_unlocked_no_prompt(context, &info.project_id) {
                match (store.as_ref(), root_profile.as_ref(), nested_profile.as_ref()) {
                    (Some(s), Some(rp), Some(np)) => Some((s, rp, np)),
                    _ => None,
                }
            } else {
                None
            };

        for policy in document.commands.values() {
            if only_policy.is_some_and(|target| target != policy.name) {
                continue;
            }
            let overlap: Vec<&str> = policy
                .required_secrets
                .iter()
                .chain(&policy.optional_secrets)
                .chain(&policy.allowed_secrets)
                .map(locket_core::SecretName::as_str)
                .collect::<BTreeSet<_>>()
                .into_iter()
                .filter(|key| nested_keys.contains(*key))
                .collect();
            if overlap.is_empty() {
                continue;
            }
            write_policy_overlap_warning(
                context,
                output,
                &policy.name,
                &info.rel_path,
                &overlap,
                comparison_context,
            )?;
        }
    }
    Ok(())
}

fn find_nested_locket_projects(root: &Path, parent_project_id: &str) -> Vec<NestedProjectInfo> {
    const MAX_DEPTH: usize = 3;
    const MAX_DIRS: usize = 64;
    const SKIP: &[&str] = &[
        ".git",
        "node_modules",
        "target",
        "dist",
        "build",
        ".next",
        ".nuxt",
        ".venv",
        "venv",
        "__pycache__",
        ".turbo",
        ".cache",
        "vendor",
    ];
    let mut found = Vec::new();
    let mut stack = vec![(root.to_path_buf(), 0_usize)];
    let mut visited = 0_usize;
    while let Some((dir, depth)) = stack.pop() {
        if depth >= MAX_DEPTH || visited >= MAX_DIRS {
            continue;
        }
        let Ok(entries) = fs::read_dir(&dir) else { continue };
        let mut children: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .filter(|entry| {
                entry.file_type().is_ok_and(|kind| kind.is_dir())
                    && entry
                        .file_name()
                        .to_str()
                        .is_some_and(|name| !name.starts_with('.') && !SKIP.contains(&name))
            })
            .map(|entry| entry.path())
            .collect();
        children.sort_unstable();
        for child in children.into_iter().rev() {
            if visited >= MAX_DIRS {
                break;
            }
            visited += 1;
            let config_path = child.join(LOCKET_TOML);
            if config_path.is_file()
                && let Ok(text) = fs::read_to_string(&config_path)
                && let Ok(raw) = toml::from_str::<toml::Value>(&text)
                && let Some(project_id) = raw.get("project_id").and_then(toml::Value::as_str)
                && project_id != parent_project_id
            {
                let default_profile = raw
                    .get("default_profile")
                    .and_then(toml::Value::as_str)
                    .unwrap_or("dev")
                    .to_owned();
                let mut policy_keys = BTreeSet::new();
                if let Ok(doc) = PolicyDocument::from_toml_value(&raw) {
                    for policy in doc.commands.values() {
                        policy_keys.extend(
                            policy
                                .required_secrets
                                .iter()
                                .chain(&policy.optional_secrets)
                                .chain(&policy.allowed_secrets)
                                .map(|name| name.as_str().to_owned()),
                        );
                    }
                }
                let rel = child
                    .strip_prefix(root)
                    .map_or_else(|_| child.display().to_string(), |p| p.display().to_string());
                found.push(NestedProjectInfo {
                    rel_path: rel,
                    project_id: project_id.to_owned(),
                    default_profile,
                    policy_keys,
                });
            } else {
                stack.push((child, depth + 1));
            }
        }
    }
    found.sort_by(|left, right| left.rel_path.cmp(&right.rel_path));
    found
}

fn write_doctor_scanner_warnings(output: &mut impl Write, path: &Path) -> Result<(), CliError> {
    let scan_policy = read_scan_policy(path)?;
    let entropy_rule = scan_policy.entropy_rule;
    if entropy_rule != EntropyRule::default() {
        writeln!(
            output,
            "warning: non-default scanner thresholds high_entropy min_length={} entropy_threshold={}",
            entropy_rule.min_len, entropy_rule.threshold
        )?;
    }
    let default_scan_policy = ScanPolicy::default();
    if scan_policy.provider_token_severity() != default_scan_policy.provider_token_severity()
        || scan_policy.env_file_severity() != default_scan_policy.env_file_severity()
    {
        writeln!(
            output,
            "warning: non-default scanner severity provider_token={} env_file={}",
            scan_policy.provider_token_severity().as_str(),
            scan_policy.env_file_severity().as_str()
        )?;
    }
    Ok(())
}

pub fn policy_indexes_needing_refresh(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    source: &toml::Value,
    parsed: &PolicyDocument,
) -> Result<Vec<String>, CliError> {
    let store = open_store(context)?;
    let mut names = Vec::new();
    for name in parsed.commands.keys() {
        let digest = locket_core::policy::policy_source_digest(source, name)?;
        if let Some(index) =
            store.get_command_policy_index(resolved.config.project_id.as_str(), name)?
            && policy_index_matches_source(&index, resolved, source, name, &digest)?
        {
            continue;
        }
        names.push(name.clone());
    }
    Ok(names)
}

pub fn policy_index_matches_source(
    index: &locket_store::CommandPolicyIndexRecord,
    resolved: &ResolvedProject,
    source: &toml::Value,
    name: &str,
    digest: &str,
) -> Result<bool, CliError> {
    Ok(index.normalized_json.get("source_path") == Some(&json!(resolved.root.join(LOCKET_TOML)))
        && index.normalized_json.get("source_digest").and_then(serde_json::Value::as_str)
            == Some(digest)
        && index.policy_json == policy_json(source, name)?)
}

/// Outcome of an agent-driven validation pass over the project's
/// command policies.
#[derive(Default)]
struct DoctorValidation {
    reports: Vec<PolicyDoctorReport>,
    fatal_error: Option<FatalDoctorError>,
    exit_error: Option<CliError>,
    pass_count: usize,
    fail_count: usize,
}

impl DoctorValidation {
    const fn has_failures(&self) -> bool {
        self.fail_count > 0
    }
}

/// Sticky errors that suppress per-policy reports because the agent is
/// not in a shape that can answer further validation calls.
enum FatalDoctorError {
    AgentUnavailable,
    UnlockRequired,
}

struct PolicyDoctorReport {
    name: String,
    status: PolicyDoctorStatus,
    allowed_env_names_count: usize,
    ttl_seconds: u32,
    references_ok_count: usize,
    references_failed: Vec<String>,
    env_mode_passthrough: Vec<String>,
    env_mode_resolve: Vec<String>,
    env_mode_denied: Vec<String>,
    error_kind: Option<String>,
    error_message: Option<String>,
}

#[derive(Clone, Copy)]
enum PolicyDoctorStatus {
    Pass,
    Fail,
    Skipped,
}

fn validate_policies_via_agent(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    document: &PolicyDocument,
    needs_approval: &[String],
) -> DoctorValidation {
    let mut validation = DoctorValidation::default();

    let mut store = match open_store(context) {
        Ok(store) => store,
        Err(error) => {
            validation.exit_error = Some(error);
            return validation;
        }
    };
    let profile = match default_profile(&store, &resolved.config) {
        Ok(profile) => profile,
        Err(error) => {
            validation.exit_error = Some(error);
            return validation;
        }
    };
    // The profile lookup also implicitly verifies the store is
    // reachable; we then drop our exclusive write borrow so the agent
    // can do its own writes during validation.
    let _ = &mut store;

    let binding = match locket_platform::current_process_binding() {
        Ok(binding) => locket_agent::GrantBinding::new(binding.pid, binding.process_start_time),
        Err(error) => {
            validation.exit_error = Some(error.into());
            return validation;
        }
    };

    let policies: Vec<&CommandPolicy> = document
        .commands
        .values()
        .filter(|policy| !needs_approval.contains(&policy.name))
        .collect();
    for policy in &policies {
        let report =
            validate_one_policy(context, resolved, &profile, policy, &binding, &mut validation);
        match report.status {
            PolicyDoctorStatus::Pass => validation.pass_count += 1,
            PolicyDoctorStatus::Fail => validation.fail_count += 1,
            PolicyDoctorStatus::Skipped => {}
        }
        validation.reports.push(report);
        if validation.fatal_error.is_some() {
            break;
        }
    }

    if validation.fatal_error.is_none() && validation.fail_count > 0 {
        validation.exit_error = Some(typed_cli_error(
            LocketError::PolicyValidationIncomplete,
            format!(
                "PolicyValidationIncomplete: {} of {} policies failed validation",
                validation.fail_count,
                policies.len()
            ),
        ));
    }

    validation
}

fn validate_one_policy(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &locket_store::ProfileRecord,
    policy: &CommandPolicy,
    binding: &locket_agent::GrantBinding,
    validation: &mut DoctorValidation,
) -> PolicyDoctorReport {
    // Step 1: PrepareExec. This double-duties as our reachability
    // probe for the agent. AgentUnavailable / UnlockRequired escalate
    // to fatal_error so subsequent policies skip the call.
    let prepare_request = locket_agent::PrepareExecRequest {
        policy_name: policy.name.clone(),
        profile_id: profile.id.clone(),
        project_id: resolved.config.project_id.to_string(),
        confirm_dangerous: false,
        binding: Some(binding.clone()),
    };
    let prepare = match agent_invoke::<_, locket_agent::PrepareExecResponse>(
        context,
        locket_agent::AgentMethod::PrepareExec,
        &prepare_request,
        "prepare exec for doctor",
    ) {
        Ok(response) => response,
        Err(error) => {
            return record_fatal_or_failed(validation, policy, &error);
        }
    };

    // Step 2: ResolveReference for each lk:// reference embedded in the
    // policy command. We classify references not on the policy
    // allow-list as `denied`, references whose value resolves as
    // `resolve`, and required/optional secret names that are not
    // referenced as `passthrough`.
    let allowed_env_names: BTreeSet<String> = prepare.allowed_env_names.iter().cloned().collect();
    let references = collect_command_lk_references(policy);
    let mut references_failed = Vec::new();
    let mut env_mode_resolve = BTreeSet::new();
    let mut env_mode_denied = BTreeSet::new();
    let mut references_ok = 0_usize;

    let needs_grant = !references.is_empty();
    // Reference resolution reuses the live PrepareExec grant.
    let resolve_grant =
        needs_grant.then(|| locket_agent::GrantIdPayload { grant_id: prepare.grant_id.clone() });

    classify_references(
        context,
        resolved,
        profile,
        policy,
        binding,
        &references,
        &allowed_env_names,
        resolve_grant.as_ref(),
        &mut references_ok,
        &mut references_failed,
        &mut env_mode_resolve,
        &mut env_mode_denied,
    );

    // Required + optional secret names that are not embedded as
    // lk:// references are pass-through candidates: their value comes
    // from the parent or external env at run time, but PrepareExec
    // confirms the policy is willing to authorize them.
    let referenced_keys: BTreeSet<String> = references
        .iter()
        .filter_map(|reference| LkReferenceUri::parse(reference).ok())
        .map(|parsed| parsed.key().as_str().to_owned())
        .collect();
    let mut env_mode_passthrough: Vec<String> = policy
        .required_secrets
        .iter()
        .chain(policy.optional_secrets.iter())
        .map(|name| name.as_str().to_owned())
        .filter(|name| allowed_env_names.contains(name) && !referenced_keys.contains(name))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    env_mode_passthrough.sort();

    let status = if references_failed.is_empty() {
        PolicyDoctorStatus::Pass
    } else {
        PolicyDoctorStatus::Fail
    };

    PolicyDoctorReport {
        name: policy.name.clone(),
        status,
        allowed_env_names_count: prepare.allowed_env_names.len(),
        ttl_seconds: prepare.ttl_seconds,
        references_ok_count: references_ok,
        references_failed,
        env_mode_passthrough,
        env_mode_resolve: env_mode_resolve.into_iter().collect(),
        env_mode_denied: env_mode_denied.into_iter().collect(),
        error_kind: None,
        error_message: None,
    }
}

#[allow(clippy::too_many_arguments)]
fn classify_references(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    profile: &locket_store::ProfileRecord,
    policy: &CommandPolicy,
    binding: &locket_agent::GrantBinding,
    references: &[String],
    allowed_env_names: &BTreeSet<String>,
    resolve_grant: Option<&locket_agent::GrantIdPayload>,
    references_ok: &mut usize,
    references_failed: &mut Vec<String>,
    env_mode_resolve: &mut BTreeSet<String>,
    env_mode_denied: &mut BTreeSet<String>,
) {
    for reference in references {
        let Ok(parsed) = LkReferenceUri::parse(reference) else {
            references_failed.push(reference.clone());
            continue;
        };
        let key_str = parsed.key().as_str().to_owned();
        if !allowed_env_names.contains(&key_str) {
            env_mode_denied.insert(key_str.clone());
            references_failed.push(reference.clone());
            continue;
        }
        let request = locket_agent::ResolveRequest {
            reference: reference.clone(),
            project_id: Some(resolved.config.project_id.to_string()),
            profile_id: Some(profile.id.clone()),
            policy_name: Some(policy.name.clone()),
            store_path: Some(context.store_path.display().to_string()),
            grant_id: resolve_grant.map(|grant| grant.grant_id.clone()),
            binding: Some(binding.clone()),
        };
        if agent_invoke::<_, locket_agent::ResolveResponse>(
            context,
            locket_agent::AgentMethod::ResolveReference,
            &request,
            "resolve reference for doctor",
        )
        .is_ok()
        {
            *references_ok += 1;
            env_mode_resolve.insert(key_str);
        } else {
            references_failed.push(reference.clone());
        }
    }
}

fn record_fatal_or_failed(
    validation: &mut DoctorValidation,
    policy: &CommandPolicy,
    error: &CliError,
) -> PolicyDoctorReport {
    let kind = error.locket_kind();
    let message = error.to_string();
    if matches!(kind, Some(LocketError::AgentUnavailable)) {
        validation.fatal_error = Some(FatalDoctorError::AgentUnavailable);
    } else if matches!(kind, Some(LocketError::UnlockRequired)) {
        validation.fatal_error = Some(FatalDoctorError::UnlockRequired);
        validation.exit_error = Some(typed_cli_error(LocketError::UnlockRequired, message.clone()));
    }
    PolicyDoctorReport {
        name: policy.name.clone(),
        status: PolicyDoctorStatus::Skipped,
        allowed_env_names_count: 0,
        ttl_seconds: 0,
        references_ok_count: 0,
        references_failed: Vec::new(),
        env_mode_passthrough: Vec::new(),
        env_mode_resolve: Vec::new(),
        env_mode_denied: Vec::new(),
        error_kind: kind.map(|kind| format!("{kind:?}")),
        error_message: Some(message),
    }
}

fn collect_command_lk_references(policy: &CommandPolicy) -> Vec<String> {
    let mut out = Vec::new();
    let scan = |text: &str, into: &mut Vec<String>| {
        let mut rest = text;
        while let Some(idx) = rest.find("lk://") {
            let after = &rest[idx..];
            // Capture up to the next whitespace or quote — argv
            // entries are already separated, but shell scripts can
            // embed the reference inside a larger token.
            let end = after
                .find(|c: char| c.is_whitespace() || c == '"' || c == '\'' || c == '`')
                .unwrap_or(after.len());
            let candidate = after[..end].to_owned();
            if !candidate.is_empty() {
                into.push(candidate);
            }
            rest = &after[end..];
        }
    };
    match &policy.command {
        CommandSpec::Argv(args) => {
            for arg in args {
                if arg.contains("lk://") {
                    scan(arg, &mut out);
                }
            }
        }
        CommandSpec::Shell(script) => scan(script, &mut out),
    }
    out
}

fn write_policy_doctor_report(
    output: &mut impl Write,
    report: &PolicyDoctorReport,
) -> Result<(), CliError> {
    writeln!(output, "policy: {}", report.name)?;
    if let (Some(kind), Some(message)) =
        (report.error_kind.as_deref(), report.error_message.as_deref())
    {
        writeln!(output, "  status: skipped ({kind})")?;
        writeln!(output, "  detail: {message}")?;
        return Ok(());
    }
    writeln!(output, "  allowed_env_names: {}", report.allowed_env_names_count)?;
    writeln!(output, "  ttl_seconds: {}", report.ttl_seconds)?;
    writeln!(output, "  references_ok: {}", report.references_ok_count)?;
    if report.references_failed.is_empty() {
        writeln!(output, "  references_failed: none")?;
    } else {
        writeln!(output, "  references_failed: {}", report.references_failed.join(","))?;
    }
    writeln!(
        output,
        "  env_mode_expansion: passthrough=[{}] resolve=[{}] denied=[{}]",
        report.env_mode_passthrough.join(","),
        report.env_mode_resolve.join(","),
        report.env_mode_denied.join(","),
    )?;
    Ok(())
}

fn write_doctor_audit_if_available(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    validation: &DoctorValidation,
) -> Result<(), CliError> {
    if validation.reports.is_empty() || validation.fatal_error.is_some() {
        return Ok(());
    }
    let mut store = open_store(context)?;
    if store.get_project(resolved.config.project_id.as_str())?.is_none() {
        return Ok(());
    }
    // `policy doctor` is a metadata-only diagnostic: never block on OS keychain
    // UI dialogs or fail the command when the local keychain requires interaction.
    let audit_key = match locket_platform::without_keyring_user_interaction(|| {
        load_project_key(context, &store, resolved.config.project_id.as_str(), KeyPurpose::Audit)
    }) {
        Ok(key) => key,
        Err(CliError::Platform(_)) => return Ok(()),
        Err(error) => return Err(error),
    };
    let timestamp = now_unix_nanos()?;
    let check_names: Vec<String> =
        validation.reports.iter().map(|report| format!("policy.{}", report.name)).collect();
    let metadata = json!({
        "schema_version": 1,
        "action": "DOCTOR",
        "status": if validation.fail_count == 0 { "SUCCESS" } else { "FAILED" },
        "command": "policy doctor",
        "check_names": check_names,
        "pass_count": validation.pass_count,
        "fail_count": validation.fail_count,
        "skip_count": validation.reports.iter().filter(|report| {
            matches!(report.status, PolicyDoctorStatus::Skipped)
        }).count(),
        "warn_count": 0,
        "critical_fail_count": validation.fail_count,
    });
    let status = if validation.fail_count == 0 { "SUCCESS" } else { "FAILED" };
    let audit = AuditWrite {
        project_id: resolved.config.project_id.as_str(),
        profile_id: None,
        action: "DOCTOR",
        status,
        secret_name: None,
        command: Some("policy doctor"),
        metadata_json: &metadata,
        timestamp,
    };
    store.append_audit(audit_key.as_ref(), &audit)?;
    Ok(())
}

pub fn read_locket_toml(path: &Path) -> Result<locket_platform::PolicyFileDocument, CliError> {
    locket_platform::PolicyFileDocument::read(path)
        .map_err(|error| metadata_invalid_error(error.to_string()))
}

fn write_validated_locket_toml(
    _path: &Path,
    document: &locket_platform::PolicyFileDocument,
) -> Result<PolicyDocument, CliError> {
    document.save().map_err(|error| metadata_invalid_error(error.to_string()))
}

fn ensure_policy_exists(document: &toml::Value, name: &str) -> Result<(), CliError> {
    let exists = document
        .get("commands")
        .and_then(toml::Value::as_table)
        .and_then(|commands| commands.get(name))
        .and_then(toml::Value::as_table)
        .is_some();
    if exists {
        Ok(())
    } else {
        Err(policy_not_found_error(format!("command policy not found: {name}")))
    }
}

fn configured_editor(context: &RuntimeContext) -> Result<String, CliError> {
    let config = read_user_config(context)?;
    let spec = validate_config_key("editor.default")?;
    if let Some(value) = config_get_value(&config, "editor.default") {
        validate_stored_config_value(spec, value)?;
        let Some(editor) = value.as_str() else {
            return Err(metadata_invalid_error("invalid stored config value for editor.default"));
        };
        return Ok(editor.to_owned());
    }
    std::env::var("VISUAL")
        .or_else(|_| std::env::var("EDITOR"))
        .map_err(|_| {
            metadata_invalid_error("policy edit requires editor.default, VISUAL, or EDITOR")
        })
        .and_then(|editor| validate_editor_command(&editor).map(|()| editor))
}

fn validate_editor_command(editor: &str) -> Result<(), CliError> {
    if editor.is_empty()
        || editor.chars().any(char::is_control)
        || editor.chars().any(char::is_whitespace)
    {
        return Err(metadata_invalid_error(
            "policy editor must be a command name or absolute path without arguments",
        ));
    }
    if editor.starts_with('~') || editor.contains('$') || editor.contains('`') {
        return Err(metadata_invalid_error("policy editor must not use shell expansion"));
    }
    Ok(())
}

fn write_edit_copy(path: &Path, document: &toml::Value) -> Result<PathBuf, CliError> {
    let edit_path = path.with_file_name(format!(
        ".locket-policy-edit-{}-{}.toml",
        std::process::id(),
        now_unix_nanos()?
    ));
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    set_user_only_file_options(&mut options);
    let mut file = options.open(&edit_path)?;
    file.write_all(toml::to_string_pretty(document)?.as_bytes())?;
    set_user_only_file_permissions(&edit_path)?;
    Ok(edit_path)
}

fn run_policy_editor(editor: &str, edit_path: &Path) -> Result<(), CliError> {
    let status = ProcessCommand::new(editor).arg(edit_path).status().map_err(CliError::from)?;
    if status.success() {
        Ok(())
    } else {
        Err(invalid_policy_error("policy editor exited unsuccessfully"))
    }
}

fn apply_edited_policy(
    document: &mut locket_platform::PolicyFileDocument,
    edit_path: &Path,
    name: &str,
) -> Result<PolicyDocument, CliError> {
    let edited_text = fs::read_to_string(edit_path)?;
    let edited = toml::from_str::<toml::Value>(&edited_text)
        .map_err(|error| invalid_policy_error(format!("invalid edited policy TOML: {error}")))?;
    ensure_policy_exists(&edited, name)?;
    PolicyDocument::from_toml_value(&edited)
        .map_err(|error| invalid_policy_error(format!("invalid edited policy: {error}")))?;
    **document = edited;
    document.save().map_err(|error| metadata_invalid_error(error.to_string()))
}

fn commands_table_mut(
    document: &mut toml::Value,
) -> Result<&mut toml::map::Map<String, toml::Value>, CliError> {
    let Some(root) = document.as_table_mut() else {
        return Err(metadata_invalid_error("locket.toml root must be a table"));
    };
    let commands = root
        .entry("commands".to_owned())
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()));
    commands.as_table_mut().ok_or_else(|| metadata_invalid_error("commands must be a table"))
}

fn policy_table_mut<'a>(
    document: &'a mut toml::Value,
    name: &str,
) -> Result<&'a mut toml::map::Map<String, toml::Value>, CliError> {
    let commands = commands_table_mut(document)?;
    commands
        .get_mut(name)
        .and_then(toml::Value::as_table_mut)
        .ok_or_else(|| policy_not_found_error(format!("command policy not found: {name}")))
}

fn validate_policy_name(name: &str) -> Result<(), CliError> {
    if name.is_empty() {
        return Err(invalid_reference_error("policy name must not be empty"));
    }
    Ok(())
}

fn validate_secret_names(keys: Vec<String>) -> Result<Vec<String>, CliError> {
    keys.into_iter()
        .map(|key| {
            if SecretName::new(key.clone()).is_err() {
                return Err(invalid_secret_name_error(format!("invalid secret name: {key}")));
            }
            Ok(key)
        })
        .collect()
}

fn append_without_duplicates(
    policy: &mut toml::map::Map<String, toml::Value>,
    field: &str,
    keys: &[String],
) -> Result<(), CliError> {
    let array = string_array_mut(policy, field)?;
    for key in keys {
        if !array.iter().any(|value| value.as_str() == Some(key.as_str())) {
            array.push(toml::Value::String(key.clone()));
        }
    }
    Ok(())
}

fn remove_values(
    policy: &mut toml::map::Map<String, toml::Value>,
    field: &str,
    keys: &[String],
) -> Result<(), CliError> {
    let Some(value) = policy.get_mut(field) else {
        return Ok(());
    };
    let Some(array) = value.as_array_mut() else {
        return Err(metadata_invalid_error(format!("{field} must be an array")));
    };
    array.retain(|value| !value.as_str().is_some_and(|name| keys.iter().any(|key| key == name)));
    Ok(())
}

fn string_array_mut<'a>(
    policy: &'a mut toml::map::Map<String, toml::Value>,
    field: &str,
) -> Result<&'a mut Vec<toml::Value>, CliError> {
    let value = policy.entry(field.to_owned()).or_insert_with(|| toml::Value::Array(Vec::new()));
    value.as_array_mut().ok_or_else(|| metadata_invalid_error(format!("{field} must be an array")))
}

fn string_array(values: Vec<String>) -> toml::Value {
    toml::Value::Array(values.into_iter().map(toml::Value::String).collect())
}

fn write_policy_update(
    output: &mut impl Write,
    name: &str,
    operation: &str,
    approved: bool,
) -> Result<(), CliError> {
    writeln!(output, "policy: {name}")?;
    writeln!(output, "operation: {operation}")?;
    if !approved {
        writeln!(output, "approval: pending")?;
        writeln!(
            output,
            "next: run `locket policy refresh {name}` from an interactive terminal or approve in Locket Desktop"
        )?;
    }
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

fn write_policy_delete_confirmation(output: &mut impl Write, name: &str) -> Result<(), CliError> {
    writeln!(output, "policy_delete: {name}")?;
    writeln!(output, "metadata_only: yes")?;
    writeln!(output, "affected_tray_actions: policy shortcuts removed")?;
    writeln!(output, "affected_vscode_tasks: policy tasks removed")?;
    writeln!(output, "type '{name}' to confirm policy delete")?;
    Ok(())
}

fn write_policy_index_update_if_available(
    context: &RuntimeContext,
    project_id: &str,
    raw_document: &toml::Value,
    policy_document: &PolicyDocument,
    policy_name: &str,
    operation: PolicyApprovalOperation,
) -> Result<(), CliError> {
    let source = require_project(context)?;
    if source.config.project_id.as_str() != project_id {
        return Err(metadata_invalid_error("command source project changed before index refresh"));
    }
    write_policy_index_update_for_root(
        context,
        &source,
        raw_document,
        policy_document,
        policy_name,
        operation,
    )
}

fn write_policy_index_update_for_root(
    context: &RuntimeContext,
    source: &ResolvedProject,
    raw_document: &toml::Value,
    policy_document: &PolicyDocument,
    policy_name: &str,
    operation: PolicyApprovalOperation,
) -> Result<(), CliError> {
    PolicyIndexWriter::open(context, source)?.map_or(Ok(()), |mut index| {
        index.approve(source, raw_document, policy_document, &[policy_name.to_owned()], operation)
    })
}

fn write_policy_index_delete_if_available(
    context: &RuntimeContext,
    project_id: &str,
    policy_name: &str,
) -> Result<(), CliError> {
    let mut store = open_store(context)?;
    if store.get_project(project_id)?.is_none() {
        return Ok(());
    }
    let audit_key = load_project_key(context, &store, project_id, KeyPurpose::Audit)?;
    let timestamp = now_unix_nanos()?;
    let metadata = policy_update_metadata("delete", policy_name);
    let audit = AuditWrite {
        project_id,
        profile_id: None,
        action: "POLICY_UPDATE",
        status: "SUCCESS",
        secret_name: None,
        command: Some("policy"),
        metadata_json: &metadata,
        timestamp,
    };
    store.delete_command_policy_index(
        project_id,
        policy_name,
        Some(AuditContext { key: audit_key.as_ref(), write: &audit }),
    )?;
    Ok(())
}

pub fn policy_update_metadata(operation: &str, policy: &str) -> serde_json::Value {
    json!({
        "schema_version": 1,
        "action": "POLICY_UPDATE",
        "status": "SUCCESS",
        "command": "policy",
        "operation": operation,
        "policy": policy,
        "policy_name": policy,
        "change_kind": operation,
        "metadata_only": true,
    })
}

pub fn policy_json(
    document: &toml::Value,
    policy_name: &str,
) -> Result<serde_json::Value, CliError> {
    let policy = document
        .get("commands")
        .and_then(toml::Value::as_table)
        .and_then(|commands| commands.get(policy_name))
        .ok_or_else(|| metadata_invalid_error(format!("command policy missing: {policy_name}")))?;
    serde_json::to_value(policy).map_err(CliError::from)
}

fn secret_name_strings(names: &[SecretName]) -> Vec<&str> {
    names.iter().map(SecretName::as_str).collect()
}

/// Best-effort: pump the post-write policy snapshot to the running agent so
/// `policy doctor` and `locket run` resolve the new policy set without
/// requiring a desktop client to push the snapshot. The agent is fire-and-
/// forget: when it is unreachable, locked, or otherwise rejects the call,
/// the user-facing CLI command must still succeed. Failures are logged to
/// stderr at debug level so operators have a breadcrumb without polluting
/// scripted output.
pub fn pump_policies_to_agent(
    context: &RuntimeContext,
    project_id: &str,
    policy_document: &PolicyDocument,
) {
    #[cfg(any(unix, windows))]
    {
        let snapshots = build_snapshots(project_id, policy_document);
        let payload = json!({
            "project_id": project_id,
            "policies": snapshots,
            "store_path": context.store_path,
            "audit_profile_id": serde_json::Value::Null,
        });
        if let Err(error) = pump_policies_endpoint(context, payload)
            && std::env::var_os("LOCKET_DEBUG").is_some()
        {
            let mut stderr = io::stderr();
            let _ignored = writeln!(
                stderr,
                "locket: debug: agent RegisterCommandPolicies pump failed: {error}",
            );
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = (context, project_id, policy_document);
    }
}

fn build_snapshots(
    project_id: &str,
    document: &PolicyDocument,
) -> Vec<locket_agent::CommandPolicySnapshot> {
    let updated_at = now_unix_nanos().unwrap_or(0);
    document
        .commands
        .values()
        .map(|policy| {
            locket_agent::CommandPolicySnapshot::from_policy(project_id, policy, updated_at)
        })
        .collect()
}

#[cfg(any(unix, windows))]
fn pump_policies_endpoint(
    context: &RuntimeContext,
    payload: serde_json::Value,
) -> Result<(), io::Error> {
    use locket_agent::{AgentMethod, RequestEnvelope, ResponseEnvelope};

    let socket_path = crate::agent_socket_path(context);
    #[cfg(unix)]
    if !socket_path.exists() {
        return Err(io::Error::new(
            io::ErrorKind::NotFound,
            format!("agent socket missing at {}", socket_path.display()),
        ));
    }

    let request =
        RequestEnvelope::new("cli-pump-policies", AgentMethod::RegisterCommandPolicies, payload);
    match crate::commands::agent::exchange_agent_request(
        &socket_path,
        request,
        Some(std::time::Duration::from_secs(15)),
    )? {
        ResponseEnvelope::Success(_) => Ok(()),
        ResponseEnvelope::Error(error) => {
            Err(io::Error::other(format!("agent error {}: {}", error.error, error.message)))
        }
    }
}

#[cfg(all(test, unix))]
mod framing_tests {
    #![allow(clippy::panic)]

    use crate::commands::agent::framing_tests::{
        CANARY, fragmented_success, invalid_frame, with_open_peer,
    };
    use serde_json::json;

    fn rejects_frame(kind: &str) {
        let result = with_open_peer(vec![invalid_frame(kind)], |context| {
            super::pump_policies_endpoint(context, json!({}))
        });
        let Err(error) = result else {
            panic!("permanent frame error expected");
        };
        assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
        assert!(error.to_string().contains("invalid agent response frame"));
        assert!(!error.to_string().contains(CANARY));
    }

    #[test]
    fn policy_reader_rejects_oversized_frame_while_peer_stays_open() {
        rejects_frame("oversized");
    }

    #[test]
    fn policy_reader_rejects_malformed_frame_while_peer_stays_open() {
        rejects_frame("malformed");
    }

    #[test]
    fn policy_reader_rejects_version_frame_while_peer_stays_open() {
        rejects_frame("version");
    }

    #[test]
    fn policy_reader_accepts_fragmented_frame_while_peer_stays_open() {
        let result = with_open_peer(fragmented_success(), |context| {
            super::pump_policies_endpoint(context, json!({}))
        });
        assert!(result.is_ok());
    }
}

/// The approved policy document used to prepare one execution.
#[derive(Debug)]
pub struct ApprovedPolicySource {
    pub document: PolicyDocument,
    digest: String,
}

impl ApprovedPolicySource {
    /// Check that the prepared execution still uses the current approved source.
    pub fn require_current(
        &self,
        store: &Store,
        resolved: &ResolvedProject,
        name: &str,
    ) -> Result<(), CliError> {
        verify_policy_source(store, resolved, name, Some(&self.digest))?;
        Ok(())
    }

    /// Approved revision (`source_digest`) of the policy.
    #[must_use]
    pub fn digest(&self) -> &str {
        &self.digest
    }
}

pub fn require_approved_policy_source(
    store: &Store,
    resolved: &ResolvedProject,
    name: &str,
) -> Result<ApprovedPolicySource, CliError> {
    let (source, digest) = verify_policy_source(store, resolved, name, None)?;
    let document = PolicyDocument::from_toml_value(&source)
        .map_err(|error| invalid_policy_error(error.to_string()))?;
    Ok(ApprovedPolicySource { document, digest })
}

fn verify_policy_source(
    store: &Store,
    resolved: &ResolvedProject,
    name: &str,
    expected_digest: Option<&str>,
) -> Result<(locket_platform::PolicyFileDocument, String), CliError> {
    crate::ensure_trusted_project_root(store, resolved)?;
    let source = read_locket_toml(&resolved.root.join(LOCKET_TOML))?;
    ensure_policy_exists(&source, name)?;
    let project_id = resolved.config.project_id.as_str();
    let digest = locket_core::policy::policy_source_digest(&source, name)?;
    if source.get("project_id").and_then(toml::Value::as_str) == Some(project_id)
        && source.get("default_profile").and_then(toml::Value::as_str)
            == Some(resolved.config.default_profile.as_str())
        && expected_digest.is_none_or(|expected| expected == digest)
        && let Some(index) = store.get_command_policy_index(project_id, name)?
        && policy_index_matches_source(&index, resolved, &source, name, &digest)?
    {
        return Ok((source, digest));
    }
    Err(crate::access_denied_error(format!(
        "command policy {name} needs local approval of its current source; review locket.toml and run `locket policy refresh {name}`"
    )))
}

/// Saves an explicitly approved command in the source reviewed before prompting.
pub fn persist_command_policy(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    policy: &CommandPolicy,
    mut document: locket_platform::PolicyFileDocument,
) -> Result<(), CliError> {
    validate_policy_name(&policy.name)?;
    let store = open_store(context)?;
    crate::ensure_trusted_project_root(&store, resolved)?;
    commands_table_mut(&mut document)?
        .insert(policy.name.clone(), locket_core::policy::command_policy_value(policy));
    let parsed = document.save().map_err(|error| metadata_invalid_error(error.to_string()))?;
    write_policy_index_update_if_available(
        context,
        resolved.config.project_id.as_str(),
        &document,
        &parsed,
        &policy.name,
        PolicyApprovalOperation::Approve,
    )?;
    pump_policies_to_agent(context, resolved.config.project_id.as_str(), &parsed);
    Ok(())
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct EditorPolicyMutation {
    project_id: String,
    mode: String,
    original_name: String,
    policy: locket_agent::CommandPolicySnapshot,
    confirmation: Option<String>,
}

fn apply_editor_command(context: &RuntimeContext, output: &mut impl Write) -> Result<(), CliError> {
    use std::io::Read as _;
    const MAX_REQUEST_BYTES: u64 = 65_536;
    let mut input = Vec::new();
    io::stdin().take(MAX_REQUEST_BYTES + 1).read_to_end(&mut input)?;
    if input.len() > usize::try_from(MAX_REQUEST_BYTES).unwrap_or(65_536) {
        return Err(metadata_invalid_error("policy editor request exceeds 64 KiB"));
    }
    let request: EditorPolicyMutation = serde_json::from_slice(&input)
        .map_err(|_| metadata_invalid_error("invalid policy editor request"))?;
    apply_editor_policy(context, output, &request)
}

fn apply_editor_policy(
    context: &RuntimeContext,
    output: &mut impl Write,
    request: &EditorPolicyMutation,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let store = open_store(context)?;
    let project_id = resolved.config.project_id.as_str();
    let profile = default_profile(&store, &resolved.config)?;
    let (master, _) = crate::runtime::key_access::load_master_key_verified_by_project_key(
        context,
        &store,
        project_id,
        KeyPurpose::Audit,
    )?;
    let mutation = locket_agent::ApplyPolicyRequest {
        scope: locket_agent::MutationScope {
            store_path: context.store_path.clone(),
            project_root: resolved.root.clone(),
            project_id: request.project_id.clone(),
            profile_id: profile.id,
            grant_id: None,
            binding: None,
            allow_explicit_profile: false,
        },
        mode: request.mode.clone(),
        original_name: request.original_name.clone(),
        policy: request.policy.clone(),
        confirmation: request.confirmation.clone(),
    };
    locket_agent::apply_policy_with_master(&mutation, &master, now_unix_nanos()?).map_err(
        |error| match error.code {
            "ConfirmationFailed" => confirmation_failed_error(error.message),
            "SecretAlreadyExists" => secret_already_exists_error(error.message),
            "PolicyNotFound" => policy_not_found_error(error.message),
            _ => metadata_invalid_error(error.message),
        },
    )?;
    let saved = fs::read_to_string(resolved.root.join(LOCKET_TOML))?;
    let parsed = PolicyDocument::from_toml_str(&saved)
        .map_err(|_| metadata_invalid_error("saved policy could not be read"))?;
    pump_policies_to_agent(context, project_id, &parsed);
    write_policy_update(output, &request.policy.name, &request.mode, true)
}

#[cfg(test)]
mod persistence_tests {
    use clap::Parser;

    #[test]
    fn policy_cli_preserves_project_comments() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let context = crate::tests::test_context(&directory);
        crate::run_with_context(
            crate::Cli::try_parse_from([
                "locket",
                "init",
                "--no-device",
                "--no-passkey",
                "--name",
                "comments",
            ])?,
            &context,
            &mut Vec::new(),
        )?;
        let path = directory.path().join("locket.toml");
        let source = std::fs::read_to_string(&path)?;
        std::fs::write(&path, format!("# Keep our team notes\n{source}"))?;
        crate::run_with_context(
            crate::Cli::try_parse_from([
                "locket", "policy", "add", "dev", "--", "npm", "run", "dev",
            ])?,
            &context,
            &mut Vec::new(),
        )?;
        let saved = std::fs::read_to_string(path)?;
        assert!(saved.contains("# Keep our team notes"));
        Ok(())
    }
    #[test]
    fn editor_policy_edit_persists_authorization_without_losing_argv_or_gates()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let context = crate::tests::test_context(&directory);
        crate::run_with_context(
            crate::Cli::try_parse_from([
                "locket",
                "init",
                "--no-device",
                "--no-passkey",
                "--name",
                "editor",
            ])?,
            &context,
            &mut Vec::new(),
        )?;
        let resolved = crate::require_project(&context)?;
        let path = directory.path().join("locket.toml");
        let mut source = std::fs::read_to_string(&path)?;
        source.push_str(
            r#"
# Keep command annotations
[commands.dev]
argv = ["node", "a b.js"]
require_agent = true
inherit_env = ["PATH", "HOME"]
external_env_sources = ["ide"]
"#,
        );
        std::fs::write(&path, &source)?;
        let parsed = locket_core::PolicyDocument::from_toml_str(&source)?;
        let mut snapshot = locket_agent::CommandPolicySnapshot::from_policy(
            resolved.config.project_id.as_str(),
            &parsed.commands["dev"],
            1,
        );
        snapshot.required_secrets = vec!["DATABASE_URL".into()];
        snapshot.allowed_secrets = snapshot.required_secrets.clone();
        let request = super::EditorPolicyMutation {
            project_id: resolved.config.project_id.to_string(),
            mode: "edit".into(),
            original_name: "dev".into(),
            policy: snapshot,
            confirmation: None,
        };
        super::apply_editor_policy(&context, &mut Vec::new(), &request)?;
        let saved = std::fs::read_to_string(&path)?;
        assert!(saved.contains("# Keep command annotations"));
        let raw: toml::Value = toml::from_str(&saved)?;
        assert_eq!(raw["commands"]["dev"]["argv"][1].as_str(), Some("a b.js"));
        let policy = locket_core::PolicyDocument::from_toml_str(&saved)?;
        assert!(policy.commands["dev"].require_agent);
        assert_eq!(policy.commands["dev"].inherit_env, ["PATH", "HOME"]);
        let index = crate::open_store(&context)?
            .get_command_policy_index(resolved.config.project_id.as_str(), "dev")?
            .ok_or("policy index")?;
        assert_eq!(index.normalized_json["allowed_secrets"], serde_json::json!(["DATABASE_URL"]));
        Ok(())
    }
}
