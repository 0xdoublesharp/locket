//! Profile command implementations.

use std::io::{self, Write};

use locket_core::{ProfileId, ProfileName};
use locket_crypto::KeyPurpose;
use locket_platform::PolicyFileDocument;
use locket_store::{AuditWrite, ProfileRecord, Store};
use serde_json::{Value, json};

use crate::commands::agent::AgentVaultState;
use crate::runtime::user_verification::{UserVerificationAudit, configured_user_verification};
use crate::{
    CliError, LOCKET_TOML, ProfileCommand, ProfileCreateArgs, ProfileNameArgs, RuntimeContext,
    confirmation_failed_error, format_hex, initialize_profile_keys_with_master,
    invalid_profile_name_error, load_master_key_verified_by_project_key, load_project_key,
    metadata_invalid_error, now_unix_nanos, open_store, profile_not_found_error, require_project,
    root_hash, secret_already_exists_error, team_role_denied_error,
};

pub fn profile_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    command: ProfileCommand,
) -> Result<(), CliError> {
    match command {
        ProfileCommand::List { project } => list_profiles(context, output, project.as_deref()),
        ProfileCommand::Create(args) => create_profile(context, output, args),
        ProfileCommand::MarkDangerous(args) => set_profile_dangerous(context, output, args, true),
        ProfileCommand::ClearDangerous(args) => set_profile_dangerous(context, output, args, false),
    }
}

fn list_profiles(
    context: &RuntimeContext,
    output: &mut impl Write,
    project_selector: Option<&str>,
) -> Result<(), CliError> {
    let store = open_store(context)?;
    let (project_id, default_profile_name) = if let Some(selector) = project_selector {
        let project = crate::commands::discovery::select_project(&store, &context.cwd, selector)?;
        let default_name = crate::commands::discovery::trusted_project_config(&store, &project.id)?
            .map_or_else(
                || "dev".to_owned(),
                |resolved| resolved.config.default_profile.to_string(),
            );
        (project.id, default_name)
    } else {
        let resolved = require_project(context)?;
        (
            resolved.config.project_id.as_str().to_owned(),
            resolved.config.default_profile.as_str().to_owned(),
        )
    };
    let profiles = store.list_profiles(&project_id)?;

    if profiles.is_empty() {
        writeln!(output, "no profiles")?;
        return Ok(());
    }

    for profile in profiles {
        let marker = if profile.name == default_profile_name { "*" } else { " " };
        let dangerous = if profile.dangerous { " dangerous" } else { "" };
        let has_secret_key = store
            .get_key_by_scope(&project_id, Some(&profile.id), KeyPurpose::ProfileSecret.as_str())?
            .is_some();
        let has_fp_key = store
            .get_key_by_scope(
                &project_id,
                Some(&profile.id),
                KeyPurpose::ProfileFingerprint.as_str(),
            )?
            .is_some();
        let repair_hint = if !has_secret_key || !has_fp_key {
            if let Some(selector) = project_selector {
                format!(
                    " [missing keys; run `locket profile create {} --project {selector}` to repair]",
                    profile.name
                )
            } else {
                format!(" [missing keys; run `locket profile create {}` to repair]", profile.name)
            }
        } else {
            String::new()
        };
        writeln!(output, "{marker} {} ({}){dangerous}{repair_hint}", profile.name, profile.id)?;
    }

    Ok(())
}

#[allow(clippy::too_many_lines)]
fn create_profile(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: ProfileCreateArgs,
) -> Result<(), CliError> {
    let profile_name = ProfileName::new(args.profile)
        .map_err(|_| invalid_profile_name_error("invalid profile name"))?;
    let mut store = open_store(context)?;
    let (project_id, project_config) = if let Some(selector) = args.project.as_deref() {
        let project = crate::commands::discovery::select_project(&store, &context.cwd, selector)?;
        let config = locket_core::ProjectConfig::new(
            locket_core::ProjectId::new(project.id.clone())
                .map_err(|_| crate::metadata_invalid_error("invalid stored project id"))?,
            project.name,
            ProfileName::new("dev")
                .map_err(|_| invalid_profile_name_error("invalid profile name"))?,
        );
        (project.id, config)
    } else {
        let resolved = require_project(context)?;
        (resolved.config.project_id.as_str().to_owned(), resolved.config)
    };
    let project_id = project_id.as_str();

    let existing = store.get_profile_by_name(project_id, profile_name.as_str())?;
    let repair_profile_id = if let Some(existing) = existing {
        let has_secret_key = store
            .get_key_by_scope(project_id, Some(&existing.id), KeyPurpose::ProfileSecret.as_str())?
            .is_some();
        let has_fp_key = store
            .get_key_by_scope(
                project_id,
                Some(&existing.id),
                KeyPurpose::ProfileFingerprint.as_str(),
            )?
            .is_some();
        if has_secret_key && has_fp_key {
            return Err(secret_already_exists_error("profile already exists"));
        }
        Some(existing.id)
    } else {
        None
    };

    // Agent first: when the running agent already holds this vault unlocked,
    // create (or repair) the profile there and never read the OS keychain.
    // An agent from another version would create the profile by its own rules.
    let agent_vault =
        crate::commands::agent::probe_current_agent_vault(context, project_id, "create a profile")?;
    if agent_vault == AgentVaultState::Unlocked
        && let Some(created) = try_create_profile_via_unlocked_agent(
            context,
            &store,
            project_id,
            profile_name.as_str(),
        )?
    {
        return write_profile_created(output, &created);
    }

    // Verify vault key access BEFORE writing the profile row to SQLite so a locked
    // or inaccessible keychain never leaves a keyless orphan profile behind.
    let (master_key, _) = match load_master_key_verified_by_project_key(
        context,
        &store,
        project_id,
        KeyPurpose::ProjectMetadata,
    ) {
        Ok(pair) => pair,
        Err(error)
            if error.is_keychain_interaction_required()
                && agent_vault != AgentVaultState::Unlocked
                && crate::commands::agent::probe_current_agent_vault(
                    context,
                    project_id,
                    "create a profile",
                )? == AgentVaultState::Unlocked =>
        {
            // The vault was unlocked in the agent after the first probe.
            let created = try_create_profile_via_unlocked_agent(
                context,
                &store,
                project_id,
                profile_name.as_str(),
            )?
            .ok_or(error)?;
            return write_profile_created(output, &created);
        }
        Err(error) => return Err(error),
    };
    let audit_key = load_project_key(context, &store, project_id, KeyPurpose::Audit)?;

    let timestamp = now_unix_nanos()?;
    let repaired = repair_profile_id.is_some();
    let profile_id = if let Some(existing_id) = repair_profile_id {
        existing_id
    } else {
        let generated = ProfileId::generate().map_err(|_| CliError::Time)?;
        let inserted = store.insert_profile_if_absent(
            generated.as_str(),
            project_id,
            profile_name.as_str(),
            false,
            timestamp,
        )?;
        if !inserted {
            return Err(secret_already_exists_error("profile already exists"));
        }
        generated.to_string()
    };
    initialize_profile_keys_with_master(
        &store,
        &project_config,
        &profile_id,
        &master_key,
        timestamp,
    )?;
    let metadata = profile_create_audit_metadata(project_id, &profile_id, profile_name.as_str());
    let audit = AuditWrite {
        project_id,
        profile_id: Some(profile_id.as_str()),
        action: "PROFILE_CREATE",
        status: "SUCCESS",
        secret_name: None,
        command: None,
        metadata_json: &metadata,
        timestamp,
    };
    store.append_audit(audit_key.as_ref(), &audit)?;

    if repaired {
        writeln!(output, "repaired profile keys for {profile_name} ({profile_id})")?;
    } else {
        writeln!(output, "created profile {profile_name} ({profile_id})")?;
    }
    Ok(())
}

fn write_profile_created(
    output: &mut impl Write,
    created: &locket_agent::CreateProfileResponse,
) -> Result<(), CliError> {
    let verb = if created.created { "created profile" } else { "repaired profile keys for" };
    writeln!(output, "{verb} {} ({})", created.profile_name, created.profile_id)?;
    Ok(())
}

/// Creates or repairs `profile_name` through an agent that holds the vault unlocked.
///
/// Callers check the agent lock state first. Returns `None` when the project has
/// no trusted folder or anchor profile the agent can scope the grant to.
fn try_create_profile_via_unlocked_agent(
    context: &RuntimeContext,
    store: &Store,
    project_id: &str,
    profile_name: &str,
) -> Result<Option<locket_agent::CreateProfileResponse>, CliError> {
    let Some(resolved) = crate::commands::discovery::trusted_project_config(store, project_id)?
    else {
        return Ok(None);
    };
    let anchor_profile = store
        .get_profile_by_name(project_id, resolved.config.default_profile.as_str())?
        .or_else(|| store.list_profiles(project_id).ok().and_then(|list| list.into_iter().next()));
    let Some(anchor_profile) = anchor_profile else {
        return Ok(None);
    };
    let proc_binding = locket_platform::current_process_binding()?;
    let binding =
        locket_agent::GrantBinding::new(proc_binding.pid, proc_binding.process_start_time);
    let grant_payload = locket_agent::RequestGrantPayload {
        project_id: project_id.to_owned(),
        profile_id: anchor_profile.id.clone(),
        policy_name: None,
        action: locket_agent::GrantAction::CreateProfile,
        confirm_dangerous: anchor_profile.dangerous,
        ttl_seconds: 60,
        binding: binding.clone(),
    };
    let grant: Value = crate::commands::exec::run::agent_invoke(
        context,
        locket_agent::AgentMethod::RequestGrant,
        &grant_payload,
        "request profile create grant",
    )?;
    let Some(grant_id) = grant["grant_id"].as_str() else {
        return Ok(None);
    };
    let payload = json!({
        "store_path": context.store_path,
        "project_root": resolved.root,
        "project_id": project_id,
        "profile_id": anchor_profile.id,
        "grant_id": grant_id,
        "binding": binding,
        "allow_explicit_profile": true,
        "profile_name": profile_name,
    });
    let response: locket_agent::CreateProfileResponse = crate::commands::exec::run::agent_invoke(
        context,
        locket_agent::AgentMethod::CreateProfile,
        &payload,
        "create profile through unlocked agent",
    )?;
    Ok(Some(response))
}

fn set_profile_dangerous(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: ProfileNameArgs,
    dangerous: bool,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let profile_name = ProfileName::new(args.profile)
        .map_err(|_| invalid_profile_name_error("invalid profile name"))?;
    let mut store = open_store(context)?;
    let project_id = resolved.config.project_id.as_str();
    let Some(profile) = store.get_profile_by_name(project_id, profile_name.as_str())? else {
        return Err(profile_not_found_error("profile not found"));
    };
    require_dangerous_profile_owner(&store, project_id)?;

    let prior_dangerous = profile.dangerous;
    let new_state = dangerous_state_label(dangerous);
    let prior_state = dangerous_state_label(prior_dangerous);

    print_profile_dangerous_summary(&store, output, project_id, &profile, dangerous)?;

    if prior_dangerous == dangerous {
        writeln!(
            output,
            "profile {} ({}) dangerous={new_state} unchanged metadata_only=yes",
            profile.name, profile.id
        )?;
        return Ok(());
    }

    confirm_profile_dangerous_change(context, output, &profile, dangerous)?;
    let user_verification = configured_user_verification(
        context,
        "user_verification_required_for.dangerous_profile_switch",
        if dangerous { "profile mark-dangerous" } else { "profile clear-dangerous" },
        format!("change dangerous flag for profile {}", profile.name),
    )?;

    let timestamp = now_unix_nanos()?;
    let metadata =
        profile_dangerous_audit_metadata(&profile, prior_dangerous, dangerous, user_verification);
    let audit_key = load_project_key(context, &store, project_id, KeyPurpose::Audit)?;
    let audit = AuditWrite {
        project_id,
        profile_id: Some(&profile.id),
        action: "PROFILE_CHANGE",
        status: "SUCCESS",
        secret_name: None,
        command: Some(if dangerous { "profile mark-dangerous" } else { "profile clear-dangerous" }),
        metadata_json: &metadata,
        timestamp,
    };
    store.with_atomic_write(|store| {
        require_dangerous_profile_owner(store, project_id)?;
        let current = store
            .get_profile_by_name(project_id, profile_name.as_str())?
            .ok_or_else(|| profile_not_found_error("profile not found"))?;
        if current.id != profile.id || current.dangerous != prior_dangerous {
            return Err(metadata_invalid_error("profile changed; review it before retrying"));
        }
        store.set_profile_dangerous(project_id, profile_name.as_str(), dangerous)?;
        store.append_audit(audit_key.as_ref(), &audit)?;
        Ok(())
    })?;

    writeln!(
        output,
        "profile {} ({}) dangerous={new_state} prior={prior_state} metadata_only=yes",
        profile.name, profile.id
    )?;
    Ok(())
}

fn require_dangerous_profile_owner(store: &Store, project_id: &str) -> Result<(), CliError> {
    if store.can_change_dangerous_profile(project_id)? {
        Ok(())
    } else {
        Err(team_role_denied_error("changing a dangerous-profile marker requires a team owner"))
    }
}

fn print_profile_dangerous_summary(
    store: &Store,
    output: &mut impl Write,
    project_id: &str,
    profile: &ProfileRecord,
    target_dangerous: bool,
) -> Result<(), CliError> {
    let secret_count = store.list_active_secrets_by_profile(project_id, &profile.id)?.len();
    writeln!(output, "profile: {}", profile.name)?;
    writeln!(output, "profile_id: {}", profile.id)?;
    writeln!(output, "current_dangerous: {}", dangerous_state_label(profile.dangerous))?;
    writeln!(output, "target_dangerous: {}", dangerous_state_label(target_dangerous))?;
    writeln!(output, "active_secrets: {secret_count}")?;
    writeln!(output, "directory_grants: 0")?;
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

fn confirm_profile_dangerous_change(
    context: &RuntimeContext,
    output: &mut impl Write,
    profile: &ProfileRecord,
    dangerous: bool,
) -> Result<(), CliError> {
    let (prompt_label, expected) = if dangerous {
        ("mark-dangerous", profile.name.clone())
    } else {
        ("clear-dangerous", format!("clear {}", profile.name))
    };
    writeln!(output, "type '{expected}' to confirm {prompt_label}")?;
    let confirmation =
        context.confirmation_reader.read_confirmation(&format!("profile {prompt_label}"))?;
    if confirmation.trim_end_matches(['\r', '\n']) != expected {
        return Err(confirmation_failed_error("confirmation did not match"));
    }
    Ok(())
}

fn profile_create_audit_metadata(project_id: &str, profile_id: &str, profile_name: &str) -> Value {
    json!({
        "schema_version": 1,
        "action": "PROFILE_CREATE",
        "status": "SUCCESS",
        "project_id": project_id,
        "profile_id": profile_id,
        "profile_name": profile_name,
        "dangerous": false,
        "key_purposes_initialized": ["profile-secret", "profile-fingerprint"],
    })
}

fn profile_dangerous_audit_metadata(
    profile: &ProfileRecord,
    prior: bool,
    new: bool,
    user_verification: UserVerificationAudit,
) -> Value {
    let command = if new { "profile mark-dangerous" } else { "profile clear-dangerous" };
    json!({
        "schema_version": 1,
        "action": "PROFILE_CHANGE",
        "status": "SUCCESS",
        "command": command,
        "operation": "set_dangerous",
        "profile_id": profile.id,
        "profile_name": profile.name,
        "prior_dangerous": prior,
        "new_dangerous": new,
        "user_verification": user_verification,
    })
}

const fn dangerous_state_label(dangerous: bool) -> &'static str {
    if dangerous { "dangerous" } else { "not-dangerous" }
}

pub fn use_profile_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: ProfileNameArgs,
) -> Result<(), CliError> {
    let profile_name = ProfileName::new(args.profile)
        .map_err(|_| invalid_profile_name_error("invalid profile name"))?;
    let resolved = require_project(context)?;
    let mut store = open_store(context)?;
    let project_id = resolved.config.project_id.as_str().to_owned();
    let new_profile = store
        .get_profile_by_name(&project_id, profile_name.as_str())?
        .ok_or_else(|| profile_not_found_error("profile not found"))?;
    let prior_profile_name = resolved.config.default_profile.as_str().to_owned();
    if prior_profile_name == profile_name.as_str() {
        writeln!(output, "active profile: {} ({}) unchanged", new_profile.name, new_profile.id)?;
        return Ok(());
    }
    let prior_profile = store
        .get_profile_by_name(&project_id, &prior_profile_name)?
        .ok_or_else(|| profile_not_found_error("current default profile not found"))?;

    if new_profile.dangerous {
        writeln!(output, "dangerous_profile: {}", new_profile.name)?;
        writeln!(
            output,
            "type '{}' to confirm switching to a dangerous profile",
            new_profile.name
        )?;
        let confirmation =
            context.confirmation_reader.read_confirmation("use dangerous profile")?;
        if confirmation.trim_end_matches(['\r', '\n']) != new_profile.name.as_str() {
            return Err(confirmation_failed_error("confirmation did not match"));
        }
    }
    let user_verification = if new_profile.dangerous {
        configured_user_verification(
            context,
            "user_verification_required_for.dangerous_profile_switch",
            "use dangerous profile",
            format!("switch to dangerous profile {}", new_profile.name),
        )?
    } else {
        UserVerificationAudit::not_required()
    };

    let timestamp = now_unix_nanos()?;
    let root_hash = format_hex(&root_hash(&resolved.root)?);
    let audit_key = load_project_key(context, &store, &project_id, KeyPurpose::Audit)?;
    let metadata = profile_use_audit_metadata(
        &project_id,
        &prior_profile,
        &new_profile,
        root_hash.as_str(),
        user_verification,
    );
    let config_path = resolved.root.join(LOCKET_TOML);
    let mut document = PolicyFileDocument::read(&config_path)
        .map_err(|error| metadata_invalid_error(error.to_string()))?;
    let fields = document
        .as_table_mut()
        .ok_or_else(|| metadata_invalid_error("invalid project configuration"))?;
    if fields.get("project_id").and_then(toml::Value::as_str) != Some(project_id.as_str())
        || fields.get("default_profile").and_then(toml::Value::as_str) != Some(&prior_profile_name)
    {
        return Err(metadata_invalid_error("project profile changed; review it before retrying"));
    }
    fields.insert("default_profile".to_owned(), toml::Value::String(profile_name.to_string()));
    let candidate =
        document.rendered_source().map_err(|error| metadata_invalid_error(error.to_string()))?;

    let audit = AuditWrite {
        project_id: &project_id,
        profile_id: Some(&new_profile.id),
        action: "PROFILE_CHANGE",
        status: "SUCCESS",
        secret_name: None,
        command: Some("use"),
        metadata_json: &metadata,
        timestamp,
    };
    let mut published = false;
    let result = store.with_atomic_write(|store| {
        if store.get_profile_by_name(&project_id, profile_name.as_str())?.as_ref()
            != Some(&new_profile)
        {
            return Err(metadata_invalid_error("profile changed; review it before retrying"));
        }
        store.append_audit(audit_key.as_ref(), &audit)?;
        let saved = document.save();
        published = saved.is_ok()
            || locket_platform::open_regular_file(&config_path)
                .and_then(io::read_to_string)
                .is_ok_and(|text| text == candidate);
        saved.map_err(|error| metadata_invalid_error(error.to_string()))?;
        Ok(())
    });
    if let Err(error) = result {
        if published && document.restore_if_current(&candidate).is_err() {
            return Err(metadata_invalid_error(
                "profile switch has a partial outcome; reload the project before retrying",
            ));
        }
        return Err(error);
    }

    writeln!(output, "active profile: {} ({})", new_profile.name, new_profile.id)?;
    Ok(())
}

fn profile_use_audit_metadata(
    project_id: &str,
    prior_profile: &ProfileRecord,
    new_profile: &ProfileRecord,
    root_hash: &str,
    user_verification: UserVerificationAudit,
) -> Value {
    json!({
        "schema_version": 1,
        "action": "PROFILE_CHANGE",
        "status": "SUCCESS",
        "operation": "use",
        "command": "use",
        "project_id": project_id,
        "prior_profile_id": prior_profile.id,
        "prior_profile_name": prior_profile.name,
        "new_profile_id": new_profile.id,
        "new_profile_name": new_profile.name,
        "new_profile_dangerous": new_profile.dangerous,
        "root_hash": root_hash,
        "user_verification": user_verification,
    })
}
