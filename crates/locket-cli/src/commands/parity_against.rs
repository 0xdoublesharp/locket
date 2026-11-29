//! `locket parity --against <FILE>`: compares a dotenv file's values with the
//! values runtime would serve for one profile. Prints key names only.

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

use locket_core::LocketError;
use locket_core::dotenv::{DotenvOptions, parse_dotenv};
use locket_store::{ProfileRecord, Store};
use serde_json::{Value, json};
use zeroize::{Zeroize, Zeroizing};

use super::ParityArgs;
use crate::commands::agent::{AgentVaultState, probe_current_agent_vault};
use crate::commands::discovery::{require_metadata_store, select_project, trusted_project_config};
use crate::commands::secrets::import::{
    env_file_profile_hint, input_parent, match_custom_env_file_profile, open_scoped_file,
};
use crate::runtime::error::typed_cli_error;
use crate::{
    CliError, RuntimeContext, decrypt_secret_version, metadata_invalid_error,
    profile_not_found_error, require_project,
};

/// What a refused comparison names in the agent restart hint.
pub(super) const PARITY_ACTION: &str = "compare an env file";
const MAX_ENV_BYTES: usize = 1024 * 1024;

/// Runs the comparison and writes its report. Exits `1` when any name in the
/// file differs, is missing, or has expired in the vault.
pub(super) fn against_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &ParityArgs,
    file: &Path,
) -> Result<u8, CliError> {
    let (result, keychain) = crate::runtime::keychain_report::with_keychain_counts(|| {
        against_report(context, args, file)
    });
    let mut report = match result {
        Ok(report) => report,
        Err(error) if args.json => {
            let mut value = crate::commands::discovery::error_json(&error);
            value["keychain"] = keychain.to_json();
            crate::commands::discovery::write_json_result(output, Ok(value))?;
            return Ok(error.exit_code());
        }
        Err(error) => return Err(error),
    };
    let code = u8::from(!report["in_sync"].as_bool().unwrap_or(false));
    if args.json {
        report["keychain"] = keychain.to_json();
        serde_json::to_writer(&mut *output, &report)?;
        writeln!(output)?;
        return Ok(code);
    }
    let names = |key: &str| {
        let list: Vec<&str> =
            report[key].as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if list.is_empty() { "-".to_owned() } else { list.join(", ") }
    };
    writeln!(
        output,
        "parity: {} against profile '{}' ({})",
        report["file"].as_str().unwrap_or_default(),
        report["profile"].as_str().unwrap_or_default(),
        report["route"].as_str().unwrap_or_default(),
    )?;
    writeln!(output, "matching: {}", names("matching"))?;
    writeln!(output, "differs: {}", names("differs"))?;
    writeln!(output, "missing: {}", names("missing"))?;
    writeln!(output, "expired: {}", names("expired"))?;
    writeln!(output, "vault_only: {}", names("vault_only"))?;
    writeln!(output, "in_sync: {}", crate::yes_no(code == 0))?;
    writeln!(output, "metadata_only: yes")?;
    Ok(code)
}

pub(super) struct Target {
    pub(super) project_id: String,
    pub(super) root: Option<PathBuf>,
    default_profile: String,
}

fn against_report(
    context: &RuntimeContext,
    args: &ParityArgs,
    file: &Path,
) -> Result<Value, CliError> {
    if args.profile.len() > 1 {
        return Err(crate::invalid_reference_error("pass at most one --profile with --against"));
    }
    let store = require_metadata_store(context)?;
    let target = resolve_target(context, &store, args.project.as_deref())?;
    let path = crate::absolutize(&context.cwd, file);
    let file_name = path
        .file_name()
        .and_then(OsStr::to_str)
        .ok_or_else(|| metadata_invalid_error("--against must name a file"))?
        .to_owned();
    let profile =
        resolve_profile(&store, &target, args.profile.first().map(String::as_str), &file_name)?;
    let mut entries = read_entries(&path, args.literal)?;
    let file_names: BTreeSet<String> = entries.iter().map(|(name, _)| name.clone()).collect();

    let agent_vault = probe_current_agent_vault(context, &target.project_id, PARITY_ACTION)?;
    // Like import's value check: a running agent that holds the vault locked
    // is unlocked first rather than bypassed through the Keychain.
    if agent_vault == AgentVaultState::Locked {
        return Err(unlock_required_error());
    }
    let agent_root =
        if target.project_id.starts_with(crate::commands::discovery::SHARED_PROJECT_PREFIX) {
            Some(PathBuf::new())
        } else {
            target.root.clone()
        };
    let compared = agent_root.filter(|_| agent_vault == AgentVaultState::Unlocked).map_or_else(
        || {
            let unlock_verified = agent_vault == AgentVaultState::Unlocked;
            compare_locally(context, &store, &profile, &entries, unlock_verified)
                .map(|buckets| (buckets, "local"))
        },
        |project_root| {
            compare_in_agent(context, &target, &profile, project_root, &path, args.literal)
                .map(|buckets| (buckets, "agent"))
        },
    );
    for (_, value) in &mut entries {
        value.zeroize();
    }
    let (buckets, route) = compared?;

    let vault_only: Vec<String> =
        crate::active_profile_secret_names(&store, &target.project_id, &profile.id)?
            .difference(&file_names)
            .cloned()
            .collect();
    let in_sync =
        buckets.differs.is_empty() && buckets.missing.is_empty() && buckets.expired.is_empty();
    let display = path
        .strip_prefix(target.root.as_deref().unwrap_or_else(|| Path::new("")))
        .unwrap_or(&path)
        .display()
        .to_string();
    Ok(json!({
        "project_id": target.project_id,
        "profile": profile.name,
        "file": display,
        "route": route,
        "comparison": "values",
        "matching": buckets.matching,
        "differs": buckets.differs,
        "missing": buckets.missing,
        "expired": buckets.expired,
        "vault_only": vault_only,
        "in_sync": in_sync,
        "metadata_only": true,
    }))
}

pub(super) fn resolve_target(
    context: &RuntimeContext,
    store: &Store,
    selector: Option<&str>,
) -> Result<Target, CliError> {
    if let Some(selector) = selector {
        let project = select_project(store, &context.cwd, selector)?;
        let local = crate::resolve_project(&context.cwd)?.filter(|resolved| {
            resolved.config.project_id.as_str() == project.id
                && crate::ensure_trusted_project_root(store, resolved).is_ok()
        });
        let resolved = match local {
            Some(resolved) => Some(resolved),
            None => trusted_project_config(store, &project.id)?,
        };
        return Ok(Target {
            project_id: project.id,
            default_profile: resolved
                .as_ref()
                .map_or_else(|| "default".to_owned(), |r| r.config.default_profile.to_string()),
            root: resolved.map(|resolved| resolved.root),
        });
    }
    let resolved = require_project(context)?;
    crate::ensure_trusted_project_root(store, &resolved)?;
    Ok(Target {
        project_id: resolved.config.project_id.into_string(),
        default_profile: resolved.config.default_profile.to_string(),
        root: Some(resolved.root),
    })
}

/// Picks the profile the file targets: an explicit `--profile`, else the
/// profile its name implies (`.env.production` → `prod`), else the project's
/// default profile. The fleet view maps files the same way.
fn resolve_profile(
    store: &Store,
    target: &Target,
    explicit: Option<&str>,
    file_name: &str,
) -> Result<ProfileRecord, CliError> {
    let profiles = store.list_profiles(&target.project_id)?;
    let find = |name: &str| profiles.iter().find(|profile| profile.name.eq_ignore_ascii_case(name));
    if let Some(name) = explicit {
        return profiles
            .iter()
            .find(|profile| profile.name == name)
            .cloned()
            .ok_or_else(|| profile_not_found_error("requested parity profile not found"));
    }
    if let Some((canonical, aliases)) = env_file_profile_hint(file_name) {
        return aliases.iter().find_map(|alias| find(alias)).cloned().ok_or_else(|| {
            profile_not_found_error(format!(
                "no profile matches {file_name}; create it with `locket profile create {canonical}` or pass --profile"
            ))
        });
    }
    let name = match_custom_env_file_profile(
        file_name,
        profiles.iter().map(|profile| profile.name.as_str()),
    )
    .unwrap_or_else(|| target.default_profile.clone());
    find(&name).cloned().ok_or_else(|| {
        profile_not_found_error("target profile not found; pass --profile to select a profile")
    })
}

/// Reads and parses the file as import does. Rejects syntax errors before any
/// grant or key is requested.
pub(super) fn read_entries(
    path: &Path,
    literal: bool,
) -> Result<Vec<(String, Zeroizing<String>)>, CliError> {
    let (parent, name) = input_parent(path)?;
    let mut file = open_scoped_file(&parent.canonicalize()?.join(name))?;
    if !file.metadata()?.is_file() {
        return Err(metadata_invalid_error("dotenv input must be a regular file"));
    }
    let mut bytes = Zeroizing::new(Vec::new());
    (&mut file).take(MAX_ENV_BYTES as u64 + 1).read_to_end(&mut bytes)?;
    if bytes.len() > MAX_ENV_BYTES {
        return Err(metadata_invalid_error("dotenv input exceeds 1 MiB"));
    }
    let text = std::str::from_utf8(&bytes)
        .map_err(|_| metadata_invalid_error("dotenv input must be UTF-8"))?;
    let mut document = parse_dotenv(text, DotenvOptions { literal });
    if !document.errors.is_empty() {
        for entry in &mut document.entries {
            entry.value.zeroize();
        }
        return Err(metadata_invalid_error(
            document
                .errors
                .iter()
                .map(|error| format!("line {}: {}", error.line, error.message))
                .collect::<Vec<_>>()
                .join("; "),
        ));
    }
    Ok(document.entries.into_iter().map(|entry| (entry.key, Zeroizing::new(entry.value))).collect())
}

#[derive(Default)]
pub(super) struct Buckets {
    pub(super) matching: Vec<String>,
    pub(super) differs: Vec<String>,
    pub(super) missing: Vec<String>,
    pub(super) expired: Vec<String>,
}

/// The grant one agent comparison of `profile` takes. A batch requests
/// exactly this payload, so each comparison finds its grant in the pool.
pub(super) fn parity_grant_payload(
    project_id: &str,
    profile: &ProfileRecord,
) -> Result<locket_agent::RequestGrantPayload, CliError> {
    let binding = locket_platform::current_process_binding()?;
    Ok(locket_agent::RequestGrantPayload {
        project_id: project_id.to_owned(),
        profile_id: profile.id.clone(),
        policy_name: None,
        action: locket_agent::GrantAction::ImportDotenv,
        // The comparison writes nothing, like an import that never overwrites.
        confirm_dangerous: true,
        ttl_seconds: 60,
        binding: locket_agent::GrantBinding::new(binding.pid, binding.process_start_time),
    })
}

/// Compares inside the agent, which reads keys only from its unlock cache.
pub(super) fn compare_in_agent(
    context: &RuntimeContext,
    target: &Target,
    profile: &ProfileRecord,
    project_root: PathBuf,
    path: &Path,
    literal: bool,
) -> Result<Buckets, CliError> {
    let grant_payload = parity_grant_payload(&target.project_id, profile)?;
    let grant_id = if let Some(grant_id) =
        crate::commands::grant_batch::take_preissued(context, &grant_payload)
    {
        grant_id
    } else {
        let grant: Value = crate::commands::exec::run::agent_invoke(
            context,
            locket_agent::AgentMethod::RequestGrant,
            &grant_payload,
            "request parity grant",
        )?;
        grant["grant_id"]
            .as_str()
            .map(str::to_owned)
            .ok_or_else(|| metadata_invalid_error("agent returned no parity grant"))?
    };
    let request = locket_agent::CompareDotenvRequest {
        scope: locket_agent::MutationScope {
            store_path: context.store_path.clone(),
            project_root,
            project_id: target.project_id.clone(),
            profile_id: profile.id.clone(),
            grant_id: Some(grant_id),
            binding: Some(grant_payload.binding),
            allow_explicit_profile: true,
        },
        env_path: path.to_path_buf(),
        literal,
    };
    // The agent consumes the grant once it validates; revoke it here too
    // when the request fails, in case it never got that far.
    let response: locket_agent::CompareDotenvResponse = crate::commands::exec::run::agent_invoke(
        context,
        locket_agent::AgentMethod::CompareDotenv,
        &request,
        "compare dotenv through unlocked agent",
    )
    .map_err(|error| {
        if let Some(grant_id) = request.scope.grant_id.as_deref() {
            crate::commands::exec::run::revoke_agent_grant(context, grant_id);
        }
        shared_link_unlock_error(error)
    })?;
    Ok(Buckets {
        matching: response.matching,
        differs: response.differs,
        missing: response.missing,
        expired: response.expired,
    })
}

/// Compares in this process with the vault key, which costs the normal unlock.
pub(super) fn compare_locally(
    context: &RuntimeContext,
    store: &Store,
    profile: &ProfileRecord,
    entries: &[(String, Zeroizing<String>)],
    unlock_verified: bool,
) -> Result<Buckets, CliError> {
    let mut buckets = Buckets::default();
    let mut checked_shared_projects = BTreeSet::new();
    for (name, value) in entries {
        let Some(effective) =
            store.resolve_effective_secret(&profile.project_id, &profile.id, name)?
        else {
            buckets.missing.push(name.clone());
            continue;
        };
        let secret = effective.secret;
        // A linked `@shared` value needs the Global Vault unlocked, as import
        // and `locket run` require.
        if secret.project_id != profile.project_id
            && checked_shared_projects.insert(secret.project_id.clone())
        {
            crate::commands::exec::run::require_linked_secret_access(
                context,
                store,
                profile,
                &secret,
                unlock_verified,
            )
            .map_err(unlock_required)?;
        }
        if crate::commands::secrets::expiry::secret_has_expired(store, &secret.id)? {
            buckets.expired.push(name.clone());
            continue;
        }
        let vault_value = decrypt_secret_version(
            context,
            store,
            &secret.project_id,
            &secret.profile_id,
            &secret,
            secret.current_version,
        )
        .map_err(unlock_required)?;
        if equal_value_bytes(value.as_bytes(), vault_value.as_bytes()) {
            buckets.matching.push(name.clone());
        } else {
            buckets.differs.push(name.clone());
        }
    }
    Ok(buckets)
}

fn unlock_required(error: CliError) -> CliError {
    match error {
        CliError::Platform(
            locket_platform::PlatformError::MasterKeyNotFound
            | locket_platform::PlatformError::KeyringInteractionRequired,
        ) => unlock_required_error(),
        _ => error,
    }
}

pub(super) fn unlock_required_error() -> CliError {
    typed_cli_error(
        LocketError::UnlockRequired,
        "unlock the project vault with `locket unlock` before comparing values with the vault",
    )
}

/// Reports the agent's fail-closed linked-value refusal with its exact text.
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

/// Compares equal-length values through an optimization barrier, so the time
/// taken does not depend on where they differ.
fn equal_value_bytes(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0;
    for (&left_byte, &right_byte) in left.iter().zip(right) {
        difference |= std::hint::black_box(left_byte ^ right_byte);
    }
    difference == 0
}
