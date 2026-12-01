//! Lock and unlock command implementations.

use std::io::{self, IsTerminal, Write};
use std::str::FromStr;

use locket_core::LocketError;
use locket_crypto::KeyPurpose;
use locket_platform::{
    KeychainAccessReport, PlatformError, with_keychain_access_report, without_keyring_prompts,
};
use locket_store::{AuditWrite, ProfileRecord, Store};
use serde_json::json;

use crate::commands::agent::request_status_snapshot;
use crate::commands::config::spec::{config_get_value, read_user_config};
use crate::commands::discovery::{
    GLOBAL_VAULT, SHARED_PROJECT_PREFIX, select_project, trusted_project_configs,
};
use crate::commands::exec::run::agent_invoke;
use crate::runtime::error::{
    metadata_invalid_error, profile_not_found_error, project_not_found_error, typed_cli_error,
};
use crate::runtime::prompts::{display_text, prompts_disabled, vault_display_label};
use crate::runtime::user_verification::require_user_verification;
use crate::support::handoff::shell_quote;
use crate::{
    CliError, LockArgs, MasterKeySource, ResolvedProject, RuntimeContext, UnlockArgs,
    default_profile, ensure_project_exists, load_project_key_with_source, now_unix_nanos,
    open_store, resolve_project,
};

const DIRECT_CLI_CLIENT_KIND: &str = "direct-cli";
const LOCK_COMMAND: &str = "lock";
const UNLOCK_COMMAND: &str = "unlock";
const MAX_BATCH_PROJECTS: usize = 8;
const MAX_ALL_PROJECTS: usize = 256;

struct VaultTarget {
    profile: ProfileRecord,
    explicit: bool,
    /// The project's name, or its id when the store has no name for it.
    name: String,
}

impl VaultTarget {
    fn display_label(&self) -> String {
        vault_display_label(&self.profile.project_id, &self.name)
    }
}

/// The name `lock` and `unlock` print for `project_id`: the stored project
/// name, or the id when there is none.
fn vault_name(store: &Store, project_id: &str) -> String {
    store
        .get_project(project_id)
        .ok()
        .flatten()
        .map(|project| project.name)
        .filter(|name| !name.trim().is_empty())
        .unwrap_or_else(|| project_id.to_owned())
}

const fn unlock_method(source: MasterKeySource) -> &'static str {
    match source {
        MasterKeySource::OsKeyStore => "OsKeychain",
        MasterKeySource::PassphraseFallback => "Passphrase",
    }
}

pub fn lock_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &LockArgs,
) -> Result<(), CliError> {
    let current = current_project(context, &args.project)?;
    let mut store = (current.is_some() || !args.project.is_empty() || args.shared)
        .then(|| open_store(context))
        .transpose()?;
    let targets = store
        .as_ref()
        .map(|store| vault_targets(context, store, current.as_ref(), &args.project, args.shared))
        .transpose()?
        .unwrap_or_default();

    if agent_is_available(context)? {
        if targets.is_empty() {
            lock_agent(context, None)?;
        }
        run_vault_batch(output, &targets, LOCK_COMMAND, "locked", |output, target| {
            lock_agent(context, Some(&target.profile.project_id))?;
            writeln!(output, "project: {}", target.name)?;
            writeln!(output, "project_id: {}", target.profile.project_id)?;
            Ok(())
        })?;
        writeln!(output, "agent: locked")?;
        writeln!(output, "cached_keys: cleared")?;
        return Ok(());
    }

    writeln!(output, "lock: no agent-held keys to clear")?;
    writeln!(output, "agent: unavailable")?;
    writeln!(output, "metadata_only: yes")?;
    if let Some(store) = &mut store {
        run_vault_batch(
            output,
            &targets,
            LOCK_COMMAND,
            "locked (metadata only)",
            |output, target| {
                writeln!(output, "project: {}", target.name)?;
                writeln!(output, "project_id: {}", target.profile.project_id)?;
                lock_direct(context, store, &target.profile)
            },
        )?;
    }
    Ok(())
}

fn lock_direct(
    context: &RuntimeContext,
    store: &mut Store,
    profile: &ProfileRecord,
) -> Result<(), CliError> {
    let project_id = &profile.project_id;
    let Ok((audit_key, _)) =
        load_project_key_with_source(context, store, project_id, KeyPurpose::Audit)
    else {
        // Without an agent or an audit key, the lock remains a metadata-only no-op.
        return Ok(());
    };

    let timestamp = now_unix_nanos()?;
    let metadata = json!({
        "schema_version": 1,
        "action": "LOCK",
        "status": "SUCCESS",
        "command": LOCK_COMMAND,
        "client_kind": DIRECT_CLI_CLIENT_KIND,
        "agent_available": false,
        "cached_keys_cleared": 0,
        "live_grants_revoked": 0,
        "grant_actions": [],
        "ttl_seconds": 0,
    });
    let audit = AuditWrite {
        project_id,
        profile_id: Some(&profile.id),
        action: "LOCK",
        status: "SUCCESS",
        secret_name: None,
        command: Some(LOCK_COMMAND),
        metadata_json: &metadata,
        timestamp,
    };
    store.append_audit(audit_key.as_ref(), &audit)?;
    Ok(())
}

fn lock_agent(context: &RuntimeContext, project_id: Option<&str>) -> Result<(), CliError> {
    let _: serde_json::Value = agent_invoke(
        context,
        locket_agent::AgentMethod::Lock,
        &json!({ "project_id": project_id }),
        "lock vault",
    )?;
    Ok(())
}

pub fn unlock_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &UnlockArgs,
) -> Result<(), CliError> {
    // Count this process's Keychain calls separately from the agent's, so the
    // report says which process touched the Keychain.
    let passphrase_tty = io::stdin().is_terminal() && io::stderr().is_terminal();
    let (agent, cli) =
        with_keychain_access_report(|| unlock_vaults(context, output, args, passphrase_tty));
    write_keychain_report(output, &cli, agent?.as_ref())
}

/// Writes `keychain: reads=N (root=R legacy=L) migrated=M cli=C agent=A`, where
/// `cli` and `agent` are the Keychain reads each process made. `agent` is
/// `None` when an agent answered without counts; the totals then cover only
/// this process.
pub fn write_keychain_report(
    output: &mut impl Write,
    cli: &KeychainAccessReport,
    agent: Option<&KeychainAccessReport>,
) -> Result<(), CliError> {
    let total = agent.map_or(*cli, |agent| cli.combined(agent));
    let agent = agent.map_or_else(
        || "unknown (restart the agent to see Keychain counts)".to_owned(),
        |agent| agent.reads().to_string(),
    );
    writeln!(
        output,
        "keychain: reads={} (root={} legacy={}) migrated={} cli={} agent={agent}",
        total.reads(),
        total.root_reads,
        total.legacy_reads,
        total.migrated,
        cli.reads(),
    )?;
    Ok(())
}

/// Adds one agent response's Keychain counts; a response without counts
/// makes the total unknown.
fn merge_agent_report(
    total: Option<KeychainAccessReport>,
    next: Option<KeychainAccessReport>,
) -> Option<KeychainAccessReport> {
    let (mut total, next) = (total?, next?);
    total.merge(&next);
    Some(total)
}

/// Unlocks the selected vaults and returns the Keychain calls the agent
/// reported for them, or `None` when an agent did not report them.
fn unlock_vaults(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &UnlockArgs,
    passphrase_tty: bool,
) -> Result<Option<KeychainAccessReport>, CliError> {
    let reason = args.reason.as_deref();
    if reason.is_some_and(|reason| reason.trim().is_empty()) {
        return Err(metadata_invalid_error("--reason must not be blank"));
    }
    let mut store = open_store(context)?;
    if args.all {
        return unlock_all(context, output, &store, args);
    }
    let current = current_project(context, &args.project)?;
    let targets = vault_targets(context, &store, current.as_ref(), &args.project, args.shared)?;
    if targets.is_empty() {
        return Err(project_not_found_error());
    }
    if reason.is_some() && !passphrase_tty {
        for target in &targets {
            require_os_key_for_noninteractive_unlock(context, &target.profile.project_id, || {
                target.display_label()
            })?;
        }
    }
    if prompts_disabled() {
        return Err(noninteractive_unlock_error(&store, &targets, args));
    }
    if agent_is_available(context)? {
        let ttl = unlock_ttl(context, args.ttl)?;
        let mut agent = Some(KeychainAccessReport::default());
        #[cfg(any(unix, windows))]
        let batch = if targets.len() > 1 {
            unlock_agent_batch(context, &targets, ttl, args.verify_user, false, reason)?
        } else {
            None
        };
        #[cfg(not(any(unix, windows)))]
        let batch: Option<AgentBatchUnlock> = None;
        let unlocked_as_batch = batch.is_some();
        let mut until = UnlockedUntil::new(ttl);
        if let Some(batch) = batch {
            agent = batch.keychain;
            until.note(batch.unlocked_until_unix);
        }
        run_vault_batch(output, &targets, UNLOCK_COMMAND, "unlocked", |output, target| {
            let profile = &target.profile;
            if !unlocked_as_batch {
                let unlocked = unlock_agent(
                    context,
                    profile,
                    ttl,
                    args.verify_user,
                    reason,
                    &target.display_label(),
                )?;
                agent = merge_agent_report(agent.take(), unlocked.keychain);
                until.note(unlocked.unlocked_until_unix);
            }
            writeln!(output, "project: {}", target.name)?;
            writeln!(output, "project_id: {}", profile.project_id)?;
            writeln!(output, "active_profile: {} ({})", profile.name, profile.id)?;
            writeln!(output, "agent: unlocked")?;
            writeln!(output, "cached_keys: yes")?;
            writeln!(output, "ttl_seconds: {ttl}")?;
            Ok(())
        })?;
        until.write(output)?;
        return Ok(agent);
    }

    if targets.iter().any(|target| target.profile.project_id.starts_with(SHARED_PROJECT_PREFIX)) {
        return Err(typed_cli_error(
            LocketError::AgentUnavailable,
            "start the agent with `locket agent start` to unlock the Global Vault",
        ));
    }
    run_vault_batch(
        output,
        &targets,
        UNLOCK_COMMAND,
        "unlocked (metadata only)",
        |output, target| {
            unlock_direct(context, output, &mut store, target, args.verify_user, reason)?;
            writeln!(output, "project: {}", target.name)?;
            Ok(())
        },
    )?;
    Ok(Some(KeychainAccessReport::default()))
}

/// `locket unlock --all`: every vault in the store, in one agent request so
/// the agent reads `root:local-v1` once for the whole set.
fn unlock_all(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &Store,
    args: &UnlockArgs,
) -> Result<Option<KeychainAccessReport>, CliError> {
    let mut targets = Vec::new();
    let mut unresolved = Vec::new();
    for project in store.list_projects()? {
        match project_profile(store, &project.id) {
            Ok(profile) => targets.push(VaultTarget {
                profile,
                explicit: false,
                name: vault_name(store, &project.id),
            }),
            Err(error) => unresolved.push((vault_name(store, &project.id), error.to_string())),
        }
    }
    if targets.is_empty() && unresolved.is_empty() {
        return Err(project_not_found_error());
    }
    if targets.is_empty() {
        for (name, reason) in &unresolved {
            writeln!(output, "vault {name}: skipped ({reason})")?;
        }
        return Err(project_not_found_error());
    }
    if targets.len() > MAX_ALL_PROJECTS {
        return Err(metadata_invalid_error(format!(
            "unlock --all supports up to {MAX_ALL_PROJECTS} vaults; select vaults with --project"
        )));
    }
    if prompts_disabled() {
        return Err(typed_cli_error(
            LocketError::UnlockRequired,
            format!(
                "unlocking all {} vaults requires interactive verification (LOCKET_NO_PROMPT is set). Run `locket unlock --all` from an interactive desktop terminal",
                targets.len()
            ),
        ));
    }
    if !agent_is_available(context)? {
        return Err(typed_cli_error(
            LocketError::AgentUnavailable,
            "start the agent with `locket agent start` to unlock every vault with --all",
        ));
    }
    let ttl = unlock_ttl(context, args.ttl)?;
    warn_about_unwrapped_vaults(context, &targets);
    #[cfg(any(unix, windows))]
    let batch = unlock_agent_batch(context, &targets, ttl, args.verify_user, true, None)?
        .ok_or_else(|| typed_cli_error(LocketError::AgentUnavailable, "the running agent does not support unlock --all; restart it with `locket agent restart`"))?;
    #[cfg(not(any(unix, windows)))]
    let batch: AgentBatchUnlock = {
        let _ = (ttl, &targets);
        return Err(typed_cli_error(
            LocketError::AgentUnavailable,
            "unlock --all requires the local agent",
        ));
    };
    for target in &targets {
        let id = &target.profile.project_id;
        let name = &target.name;
        if let Some((_, reason)) = batch.skipped.iter().find(|(skipped, _)| skipped == id) {
            writeln!(output, "vault {name}: skipped ({reason})")?;
        } else {
            writeln!(output, "vault {name}: unlocked")?;
        }
    }
    for (name, reason) in &unresolved {
        writeln!(output, "vault {name}: skipped ({reason})")?;
    }
    writeln!(output, "unlocked: {}", targets.len() - batch.skipped.len())?;
    writeln!(output, "skipped: {}", batch.skipped.len() + unresolved.len())?;
    writeln!(output, "ttl_seconds: {ttl}")?;
    if targets.len() > batch.skipped.len() {
        let mut until = UnlockedUntil::new(ttl);
        until.note(batch.unlocked_until_unix);
        until.write(output)?;
    }
    Ok(batch.keychain)
}

/// The earliest expiry among the vaults one `unlock` asked the agent to hold.
struct UnlockedUntil {
    ttl: u64,
    earliest: Option<i64>,
    /// An agent answered without its expiry (an older agent).
    unreported: bool,
}

impl UnlockedUntil {
    const fn new(ttl: u64) -> Self {
        Self { ttl, earliest: None, unreported: false }
    }

    fn note(&mut self, unlocked_until_unix: Option<i64>) {
        match unlocked_until_unix {
            Some(until) => {
                self.earliest = Some(self.earliest.map_or(until, |earliest| earliest.min(until)));
            }
            None => self.unreported = true,
        }
    }

    /// Prints `unlocked_until: <local time>`. An agent that did not report
    /// its expiry unlocked at about now, for the requested TTL.
    fn write(&self, output: &mut impl Write) -> Result<(), CliError> {
        let estimate = || {
            now_unix_nanos().ok().map(|now| {
                now.div_euclid(1_000_000_000)
                    .saturating_add(i64::try_from(self.ttl).unwrap_or(i64::MAX))
            })
        };
        let until = match (self.earliest, self.unreported) {
            (Some(earliest), false) => Some(earliest),
            (earliest, true) => {
                estimate().map(|estimate| earliest.map_or(estimate, |e| e.min(estimate)))
            }
            (None, false) => None,
        };
        if let Some(until) = until {
            if let Ok(now) = now_unix_nanos() {
                let remaining = until.saturating_sub(now.div_euclid(1_000_000_000));
                if remaining > 0 && u64::try_from(remaining).is_ok_and(|secs| secs + 60 < self.ttl)
                {
                    writeln!(
                        output,
                        "idle_renewal: yes (locks after inactivity; max {}s)",
                        self.ttl
                    )?;
                }
            }
            writeln!(
                output,
                "unlocked_until: {}",
                crate::commands::agent::local_time_label(until)
            )?;
        }
        Ok(())
    }
}

/// Before an `--all` request, warns on stderr when some vaults still have only
/// a legacy Keychain item: the agent then reads each of them once. Reads only
/// `master-keys.v1.json`.
fn warn_about_unwrapped_vaults(context: &RuntimeContext, targets: &[VaultTarget]) {
    let Some(migration) = context.key_store.legacy_migration() else { return };
    // A side-by-side home reads no legacy item, so there is no dialog to warn about.
    if context.key_store.side_by_side_home().is_some() {
        return;
    }
    let Ok(wrapped) = migration.wrapped_project_ids() else { return };
    let unwrapped = targets
        .iter()
        .filter(|target| !wrapped.contains(&target.profile.project_id))
        .filter(|target| {
            !context.passphrase_store.contains_project(&target.profile.project_id).unwrap_or(false)
        })
        .count();
    if unwrapped > 0 {
        let _ = writeln!(
            io::stderr(),
            "locket: {unwrapped} vault(s) are not wrapped under root:local-v1 yet, so this unlock can show up to {} Keychain dialogs; run `locket keychain migrate` first to need 1",
            unwrapped + 1
        );
    }
}

fn noninteractive_unlock_error(
    store: &Store,
    targets: &[VaultTarget],
    args: &UnlockArgs,
) -> CliError {
    use std::fmt::Write as _;

    let mut command = String::from("locket unlock");
    let mut vaults = Vec::with_capacity(targets.len());
    for target in targets {
        let id = &target.profile.project_id;
        let shared = id.starts_with(SHARED_PROJECT_PREFIX);
        let selector = crate::commands::discovery::preferred_unlock_selector(Some(store), id, None);
        if target.explicit || (targets.len() > 1 && !shared) {
            let _ = write!(command, " --project {}", shell_quote(&selector));
        }
        if shared {
            vaults.push(format!("the Global Vault ({selector})"));
        } else {
            vaults.push(format!("vault {selector}"));
        }
    }
    if args.shared {
        command.push_str(" --shared");
    }
    if let Some(ttl) = args.ttl {
        let _ = write!(command, " --ttl {ttl}");
    }
    if args.verify_user {
        command.push_str(" --verify-user");
    }
    let vaults = vaults.join(", ");
    typed_cli_error(
        LocketError::UnlockRequired,
        format!(
            "unlocking {vaults} requires interactive verification (LOCKET_NO_PROMPT is set). Run `{command}` from an interactive desktop terminal or unlock in Locket Desktop"
        ),
    )
}

fn current_project(
    context: &RuntimeContext,
    selectors: &[String],
) -> Result<Option<ResolvedProject>, CliError> {
    if selectors.is_empty() { resolve_project(&context.cwd) } else { Ok(None) }
}

fn vault_targets(
    context: &RuntimeContext,
    store: &Store,
    current: Option<&ResolvedProject>,
    selectors: &[String],
    shared: bool,
) -> Result<Vec<VaultTarget>, CliError> {
    let mut targets = Vec::new();
    if let Some(current) = current {
        ensure_project_exists(store, current.config.project_id.as_str())?;
        targets.push(VaultTarget {
            profile: default_profile(store, &current.config)?,
            explicit: false,
            name: vault_name(store, current.config.project_id.as_str()),
        });
    }

    let selections = selectors.iter().map(|selector| (selector.as_str(), true));
    for (selector, explicit) in selections.chain(shared.then_some((GLOBAL_VAULT, false))) {
        let project = select_project(store, &context.cwd, selector).map_err(|error| {
            if selector == GLOBAL_VAULT
                && matches!(error, CliError::Typed { kind: LocketError::ProjectNotFound, .. })
            {
                return typed_cli_error(
                    LocketError::ProjectNotFound,
                    "Global Vault (@shared) is not initialized. Run `locket shared init` first.",
                );
            }
            error
        })?;
        if targets.iter().any(|target| target.profile.project_id == project.id) {
            continue;
        }
        if targets.len() == MAX_BATCH_PROJECTS {
            return Err(metadata_invalid_error(format!(
                "lock and unlock have an {MAX_BATCH_PROJECTS}-vault batch limit"
            )));
        }
        let profile = project_profile(store, &project.id)?;
        targets.push(VaultTarget { profile, explicit, name: vault_name(store, &project.id) });
    }
    Ok(targets)
}

fn project_profile(store: &Store, project_id: &str) -> Result<ProfileRecord, CliError> {
    if project_id.starts_with(SHARED_PROJECT_PREFIX) {
        store
            .get_profile_by_name(project_id, "default")?
            .ok_or_else(|| profile_not_found_error("Global Vault default profile is missing"))
    } else if let Some(resolved) = trusted_project_configs(store, project_id)?.first() {
        default_profile(store, &resolved.config)
    } else {
        store
            .list_profiles(project_id)?
            .into_iter()
            .next()
            .ok_or_else(|| profile_not_found_error("project has no profile"))
    }
}

fn run_vault_batch<W: Write>(
    output: &mut W,
    targets: &[VaultTarget],
    command: &str,
    success: &str,
    mut run: impl FnMut(&mut W, &VaultTarget) -> Result<(), CliError>,
) -> Result<(), CliError> {
    let batch = targets.len() > 1;
    for (index, target) in targets.iter().enumerate() {
        let name = &target.name;
        if let Err(error) = run(output, target) {
            if batch {
                let _ = writeln!(output, "vault {name}: {command} failed");
                for skipped in &targets[index + 1..] {
                    let _ = writeln!(output, "vault {}: {command} skipped", skipped.name);
                }
            }
            return Err(error);
        }
        if batch {
            writeln!(output, "vault {name}: {success}")?;
        }
    }
    Ok(())
}

fn agent_is_available(context: &RuntimeContext) -> Result<bool, CliError> {
    #[cfg(test)]
    if context.agent_data_dir.is_none() {
        return Ok(false);
    }
    match request_status_snapshot(&crate::agent_socket_path(context)) {
        Ok(_) => Ok(true),
        Err(error)
            if matches!(
                error.kind(),
                io::ErrorKind::NotFound
                    | io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::Unsupported
            ) =>
        {
            Ok(false)
        }
        Err(error) => Err(typed_cli_error(
            LocketError::AgentUnavailable,
            format!("could not reach the agent: {error}"),
        )),
    }
}

fn unlock_ttl(context: &RuntimeContext, explicit: Option<u64>) -> Result<u64, CliError> {
    if let Some(seconds) = explicit {
        return Ok(seconds);
    }
    let config = read_user_config(context)?;
    let Some(value) = config_get_value(&config, "agent.unlock_max")
        .or_else(|| config_get_value(&config, "agent.unlock_ttl"))
    else {
        return Ok(12 * 60 * 60);
    };
    value
        .as_str()
        .and_then(|value| locket_core::Duration::from_str(value).ok())
        .map(|duration| duration.as_secs())
        .filter(|seconds| (1..=86_400).contains(seconds))
        .ok_or_else(|| metadata_invalid_error("agent.unlock_max must be between 1s and 24h"))
}

#[derive(serde::Serialize)]
struct UnlockAudit<'a> {
    store_path: &'a std::path::Path,
    profile_id: &'a str,
}

#[derive(serde::Serialize)]
struct UnlockRequest<'a> {
    project_id: &'a str,
    passphrase: Option<&'a str>,
    verify_user: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    unlock_reason: Option<&'a str>,
    ttl_seconds: u64,
    audit: UnlockAudit<'a>,
}

impl<'a> UnlockRequest<'a> {
    fn new(
        context: &'a RuntimeContext,
        profile: &'a ProfileRecord,
        ttl_seconds: u64,
        verify_user: bool,
        passphrase: Option<&'a str>,
    ) -> Self {
        Self {
            project_id: &profile.project_id,
            passphrase,
            verify_user,
            unlock_reason: None,
            ttl_seconds,
            audit: UnlockAudit { store_path: &context.store_path, profile_id: &profile.id },
        }
    }
}

/// An OS key that requires Keychain interaction can still unlock after fresh
/// verification. Refuse only when a fallback envelope exists and no OS key
/// can serve the vault. Check wrapped-entry metadata before any silent read.
fn require_os_key_for_noninteractive_unlock(
    context: &RuntimeContext,
    project_id: &str,
    vault_label: impl FnOnce() -> String,
) -> Result<(), CliError> {
    if !context.passphrase_store.contains_project(project_id)? {
        return Ok(());
    }
    if let Some(migration) = context.key_store.legacy_migration()
        && migration.wrapped_project_ids()?.contains(project_id)
    {
        return Ok(());
    }
    let result = without_keyring_prompts(|| context.key_store.load_master_key(project_id));
    if let Err(error) = result
        && (matches!(error, PlatformError::MasterKeyNotFound) || error.is_keychain_unavailable())
    {
        return Err(typed_cli_error(
            LocketError::UnlockRequired,
            format!(
                "Vault {} uses a passphrase fallback and cannot unlock non-interactively; run `locket unlock` in a terminal to enter its passphrase",
                vault_label()
            ),
        ));
    }
    Ok(())
}

#[cfg(test)]
#[test]
fn verified_unlocks_reject_passphrase_only_vault_before_agent_request()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let context = crate::tests::init_project_in(&crate::tests::test_context(&directory), "app")?;
    let resolved = crate::require_project(&context)?;
    let project_id = resolved.config.project_id.as_str();
    let store = Store::open_read_only(&context.store_path)?;
    let profile = default_profile(&store, &resolved.config)?;
    let key = context.key_store.load_master_key(project_id)?;
    context.passphrase_store.store_master_key(
        project_id,
        &key,
        b"test fallback passphrase",
        now_unix_nanos()?,
    )?;
    require_os_key_for_noninteractive_unlock(&context, project_id, || "app".to_owned())?;
    context.key_store.delete_master_key(project_id)?;

    let args = UnlockArgs {
        reason: Some("run test".to_owned()),
        verify_user: true,
        ..UnlockArgs::default()
    };
    let mut output = Vec::new();
    for result in [
        unlock_for_execution(&context, &store, &[profile], "run test"),
        unlock_vaults(&context, &mut output, &args, false).map(|_| ()),
    ] {
        let error = result.err().ok_or("a passphrase-only vault unexpectedly unlocked")?;
        assert_eq!(error.locket_kind(), Some(LocketError::UnlockRequired));
        assert!(
            error.to_string().contains(
                "Vault app uses a passphrase fallback and cannot unlock non-interactively",
            ),
            "{error}",
        );
    }
    assert_eq!(output, [] as [u8; 0]);
    Ok(())
}

/// Request the same unlock lifetime as the manual command, with mandatory
/// local verification and no interactive passphrase fallback.
pub(in crate::commands) fn unlock_for_execution(
    context: &RuntimeContext,
    store: &Store,
    profiles: &[ProfileRecord],
    reason_detail: &str,
) -> Result<(), CliError> {
    use locket_agent::AgentMethod;

    for profile in profiles {
        let project_id = &profile.project_id;
        require_os_key_for_noninteractive_unlock(context, project_id, || {
            vault_display_label(project_id, &vault_name(store, project_id))
        })?;
    }
    let ttl = unlock_ttl(context, None)?;
    let (method, payload) = if let [profile] = profiles {
        let request = UnlockRequest::new(context, profile, ttl, true, None);
        let mut payload = serde_json::to_value(request)?;
        payload["reason_detail"] = json!(reason_detail);
        (AgentMethod::Unlock, payload)
    } else {
        let projects = profiles
            .iter()
            .map(|profile| UnlockRequest::new(context, profile, ttl, false, None))
            .collect::<Vec<_>>();
        (
            AgentMethod::UnlockBatch,
            json!({ "projects": projects, "verify_user": true, "reason_detail": reason_detail }),
        )
    };
    let _: serde_json::Value = agent_invoke(context, method, &payload, "unlock for execution")?;
    Ok(())
}

/// Result of one `Unlock` request.
struct AgentUnlock {
    keychain: Option<KeychainAccessReport>,
    /// When the unlock expires, in Unix seconds; `None` from an older agent.
    unlocked_until_unix: Option<i64>,
}

/// Make the local agent ready for an interactive owner pairing ceremony.
pub fn ensure_pairing_unlocked(
    context: &RuntimeContext,
    store: &Store,
    project: &str,
) -> Result<(), CliError> {
    crate::commands::agent::ensure_agent_running_for_execution(context)?;
    if crate::commands::agent::request_project_status_snapshot(
        &crate::agent_socket_path(context),
        project,
    )
    .is_ok_and(|status| status["project_id"] == project && status["lock_state"] == "unlocked")
    {
        return Ok(());
    }
    let profile = project_profile(store, project)?;
    let vault_label = vault_display_label(project, &vault_name(store, project));
    unlock_agent(context, &profile, unlock_ttl(context, None)?, false, None, &vault_label)?;
    Ok(())
}

fn unlock_agent(
    context: &RuntimeContext,
    profile: &ProfileRecord,
    ttl: u64,
    verify_user: bool,
    reason: Option<&str>,
    vault_label: &str,
) -> Result<AgentUnlock, CliError> {
    let invoke = |passphrase: Option<&str>| {
        let mut payload = UnlockRequest::new(context, profile, ttl, verify_user, passphrase);
        payload.unlock_reason = reason;
        if (verify_user || reason.is_some()) && !prompts_disabled() {
            let _ = writeln!(
                io::stderr(),
                "locket: waiting for vault unlock for {vault_label} (Touch ID or password)..."
            );
        }
        let response: serde_json::Value =
            agent_invoke(context, locket_agent::AgentMethod::Unlock, &payload, "unlock vault")?;
        Ok::<_, CliError>(AgentUnlock {
            keychain: agent_keychain_report(&response),
            unlocked_until_unix: response
                .get("unlocked_until_unix")
                .and_then(serde_json::Value::as_i64),
        })
    };
    match invoke(None) {
        Err(CliError::Typed { kind: LocketError::UnlockRequired, message })
            if message.contains("supply a passphrase to unlock from the fallback envelope")
                && context.passphrase_store.contains_project(&profile.project_id)? =>
        {
            let passphrase = context.passphrase_reader.existing_passphrase_for(vault_label)?;
            invoke(Some(passphrase.as_str()))
        }
        result => result,
    }
}

/// Keychain calls the agent reported in an `Unlock` or `UnlockBatch`
/// response; `None` from an agent too old to report them.
fn agent_keychain_report(response: &serde_json::Value) -> Option<KeychainAccessReport> {
    response.get("keychain").and_then(|value| serde_json::from_value(value.clone()).ok())
}

/// Result of one `UnlockBatch` request.
struct AgentBatchUnlock {
    keychain: Option<KeychainAccessReport>,
    /// `(project_id, reason)` for vaults `--all` skipped.
    skipped: Vec<(String, String)>,
    /// Earliest expiry among the vaults unlocked, in Unix seconds; `None`
    /// from an older agent or when the batch unlocked nothing.
    unlocked_until_unix: Option<i64>,
}

// None means the existing per-vault path should handle this selection.
#[cfg(any(unix, windows))]
fn unlock_agent_batch(
    context: &RuntimeContext,
    targets: &[VaultTarget],
    ttl: u64,
    verify_user: bool,
    all: bool,
    reason: Option<&str>,
) -> Result<Option<AgentBatchUnlock>, CliError> {
    use locket_agent::{AgentMethod, RequestEnvelope, ResponseEnvelope};

    let projects: Vec<_> = targets
        .iter()
        .map(|target| UnlockRequest::new(context, &target.profile, ttl, false, None))
        .collect();
    let mut payload = json!({ "projects": projects, "verify_user": verify_user, "all": all });
    if let Some(reason) = reason {
        payload["unlock_reason"] = json!(reason);
    }
    let request = RequestEnvelope::new("run-unlock vault batch", AgentMethod::UnlockBatch, payload);
    if !prompts_disabled() {
        let names = targets.iter().map(VaultTarget::display_label).collect::<Vec<_>>().join(", ");
        let _ = writeln!(
            io::stderr(),
            "locket: waiting for vault unlock ({names}) (Touch ID or password)..."
        );
    }
    // Allow the agent to report a typed error after LocalAuthentication's deadline.
    let response = crate::commands::agent::exchange_agent_request(
        &crate::agent_socket_path(context),
        request,
        Some(crate::commands::exec::run::agent_rpc_deadline(AgentMethod::UnlockBatch)),
    ).map_err(|error| {
        if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
            typed_cli_error(
                LocketError::UnlockRequired,
                "vault unlock timed out waiting for Touch ID or password verification; run `locket unlock` from a desktop terminal or unlock in Locket Desktop",
            )
        } else {
            typed_cli_error(
                LocketError::AgentUnavailable,
                format!("AgentUnavailable: could not unlock vault: {error}"),
            )
        }
    })?;
    let error = match response {
        ResponseEnvelope::Success(success) => {
            let skipped = success
                .payload
                .get("skipped")
                .and_then(serde_json::Value::as_array)
                .map(|items| {
                    items
                        .iter()
                        .filter_map(|item| {
                            Some((
                                item.get("project_id")?.as_str()?.to_owned(),
                                item.get("reason")?.as_str()?.to_owned(),
                            ))
                        })
                        .collect()
                })
                .unwrap_or_default();
            return Ok(Some(AgentBatchUnlock {
                keychain: agent_keychain_report(&success.payload),
                skipped,
                unlocked_until_unix: success
                    .payload
                    .get("unlocked_until_unix")
                    .and_then(serde_json::Value::as_i64),
            }));
        }
        ResponseEnvelope::Error(error) => error,
    };
    if matches!(error.error.as_str(), "UnsupportedMethod" | "UnknownMethod")
        || (error.error == "ProtocolError"
            && (error.message.starts_with("unknown agent method")
                || error.message.starts_with("unknown method")))
    {
        return Ok(None);
    }
    if !all
        && error.error == "UnlockRequired"
        && error.message == "unlock batch requires an interactive passphrase"
    {
        return Ok(None);
    }
    // An agent older than `--all` ignores the flag and applies the explicit
    // batch limit; a current agent words its `--all` limit differently.
    if all
        && error.error == "MetadataInvalid"
        && error.message == "unlock batch requires 1 to 8 vaults"
    {
        return Err(typed_cli_error(
            LocketError::AgentUnavailable,
            "the running agent is older than this CLI and does not support unlock --all; restart the agent first: locket agent restart",
        ));
    }
    Err(crate::commands::agent::agent_error_envelope_to_cli(&error))
}

fn unlock_direct(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &mut Store,
    target: &VaultTarget,
    verify_user: bool,
    unlock_reason: Option<&str>,
) -> Result<(), CliError> {
    let profile = &target.profile;
    let vault_label = target.display_label();
    let profile_name = display_text(&profile.name, 32);
    let mut reason = format!("unlock the Locket vault {vault_label} ({profile_name})");
    if let Some(unlock_reason) = unlock_reason {
        reason.push_str(" — ");
        reason.push_str(&display_text(unlock_reason.trim(), 224));
    }
    let user_verification = if verify_user {
        require_user_verification(context, "vault unlock", reason)?
    } else {
        crate::runtime::user_verification::configured_user_verification(
            context,
            "user_verification_required_for.unlock",
            "vault unlock",
            reason,
        )?
    };
    let project_id = profile.project_id.as_str();
    let (audit_key, source) =
        load_project_key_with_source(context, store, project_id, KeyPurpose::Audit)?;
    let method = unlock_method(source);

    let timestamp = now_unix_nanos()?;
    let metadata = json!({
        "schema_version": 1,
        "action": "UNLOCK",
        "status": "SUCCESS",
        "command": UNLOCK_COMMAND,
        "client_kind": DIRECT_CLI_CLIENT_KIND,
        "method": method,
        "agent_available": false,
        "cached_keys": false,
        "user_verification": user_verification,
        "grant_actions": [],
        "ttl_seconds": 0,
    });
    let audit = AuditWrite {
        project_id,
        profile_id: Some(&profile.id),
        action: "UNLOCK",
        status: "SUCCESS",
        secret_name: None,
        command: Some(UNLOCK_COMMAND),
        metadata_json: &metadata,
        timestamp,
    };
    store.append_audit(audit_key.as_ref(), &audit)?;

    let verify_status = if user_verification.satisfied { "satisfied" } else { "not requested" };
    writeln!(output, "unlock: metadata-only direct CLI unlock succeeded")?;
    writeln!(output, "project_id: {project_id}")?;
    writeln!(output, "active_profile: {} ({})", profile.name, profile.id)?;
    writeln!(output, "unlock_method: {method}")?;
    writeln!(output, "agent: unavailable")?;
    writeln!(output, "cached_keys: no")?;
    writeln!(output, "verify_user: {verify_status}")?;
    Ok(())
}

/// What a verification command (`fleet verify`, `import --verify-policy`)
/// needs from the agent before it runs anything.
pub struct VerificationVaults<'a> {
    /// Projects whose policies run; each must be held unlocked in the agent.
    pub project_ids: Vec<String>,
    /// The command, for messages: `fleet verify`.
    pub action: &'a str,
    /// The command as the unlock offer names it: `verify`.
    pub offer_name: &'a str,
    /// What to run instead when no offer is made: `locket unlock --all`.
    pub unlock_command: String,
    /// Whether to offer one batch unlock: a human at a terminal, not `--json`.
    pub offer: bool,
}

/// Why the agent does not hold some vault: the most recent lock it reported
/// among `last_locks`, or that the vaults are locked when it knows nothing.
fn locked_vaults_reason(last_locks: &[&serde_json::Value]) -> String {
    let label = crate::commands::agent::local_time_label;
    let latest = last_locks
        .iter()
        .filter_map(|record| Some((record.get("locked_at_unix")?.as_i64()?, *record)))
        .max_by_key(|(locked_at, _)| *locked_at);
    let Some((locked_at, record)) = latest else {
        return "the vaults are locked in the agent".to_owned();
    };
    let source = record.get("source").and_then(serde_json::Value::as_str).unwrap_or("unknown");
    if source == "idle_expired" {
        format!("the agent unlock expired after inactivity at {}", label(locked_at))
    } else if source == "ttl_expired" {
        format!(
            "the agent unlock expired at {}{}",
            label(locked_at),
            crate::commands::agent::ended_unlock(record)
        )
    } else {
        format!("the agent locked the vaults at {} ({source})", label(locked_at))
    }
}

/// Refuses, or on a terminal offers one batch unlock, when the agent does not
/// hold every vault `vaults` names. A verification run must take its values
/// from the agent so the agent observes it; a vault the CLI could decrypt
/// locally does not count. Without an offer it never unlocks anything.
pub fn ensure_verification_vaults_unlocked(
    context: &RuntimeContext,
    output: &mut impl Write,
    vaults: &VerificationVaults<'_>,
) -> Result<(), CliError> {
    if vaults.project_ids.is_empty() {
        return Ok(());
    }
    crate::commands::agent::ensure_agent_running_for_execution(context)?;
    // In-process command fixtures without an agent exercise local decryption.
    #[cfg(test)]
    if context.agent_data_dir.is_none() {
        return Ok(());
    }
    let locked = agent_locked_vaults(context, &vaults.project_ids)?;
    if locked.is_empty() {
        return Ok(());
    }
    let last_locks: Vec<&serde_json::Value> =
        locked.iter().filter_map(|(_, last_lock)| last_lock.as_ref()).collect();
    let reason = locked_vaults_reason(&last_locks);
    let needs = format!(
        "{} needs the vaults unlocked in the agent so it can observe runs and deliver values",
        vaults.action
    );
    let refusal = |command: &str| {
        typed_cli_error(LocketError::UnlockRequired, format!("{reason}; {needs}; run `{command}`"))
    };
    if !vaults.offer {
        return Err(refusal(&vaults.unlock_command));
    }
    let count = locked.len();
    let projects = if count == 1 { "1 project".to_owned() } else { format!("{count} projects") };
    writeln!(output, "{reason}; {needs}")?;
    write!(output, "Unlock the {projects} {} needs now? [y/N] ", vaults.offer_name)?;
    output.flush()?;
    let answer = context.confirmation_reader.read_confirmation("unlock for verification")?;
    if !matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
        return Err(refusal(&vaults.unlock_command));
    }
    let ids: Vec<String> = locked.into_iter().map(|(id, _)| id).collect();
    unlock_for_verification(context, output, &ids)?;
    let still_locked = agent_locked_vaults(context, &ids)?;
    if still_locked.is_empty() {
        return Ok(());
    }
    let store = Store::open_read_only(&context.store_path).ok();
    let names: Vec<String> = still_locked
        .iter()
        .map(|(id, _)| store.as_ref().map_or_else(|| id.clone(), |store| vault_name(store, id)))
        .collect();
    Err(typed_cli_error(
        LocketError::UnlockRequired,
        format!(
            "the agent still does not hold {}; {needs}; unlock them with `locket unlock --project <name>`",
            names.join(", ")
        ),
    ))
}

/// `(project_id, last_lock)` for each of `project_ids` the agent does not
/// hold unlocked, with the agent's record of why when it has one.
fn agent_locked_vaults(
    context: &RuntimeContext,
    project_ids: &[String],
) -> Result<Vec<(String, Option<serde_json::Value>)>, CliError> {
    let socket = crate::agent_socket_path(context);
    let mut locked = Vec::new();
    for project_id in project_ids {
        let snapshot = crate::commands::agent::request_project_status_snapshot(&socket, project_id)
            .map_err(|error| {
                typed_cli_error(
                    LocketError::AgentUnavailable,
                    format!("could not check the agent unlock: {error}"),
                )
            })?;
        if snapshot["project_id"].as_str() != Some(project_id.as_str())
            || snapshot["lock_state"].as_str() != Some("unlocked")
        {
            let last_lock = snapshot.get("last_lock").filter(|value| value.is_object()).cloned();
            locked.push((project_id.clone(), last_lock));
        }
    }
    Ok(locked)
}

/// One `UnlockBatch` for exactly `project_ids`, with the configured TTL: one
/// user verification however many vaults. Sent in `--all` mode so more than
/// eight vaults fit and a vault without an OS Keychain key is skipped, not
/// fatal; the caller re-checks what the agent holds.
fn unlock_for_verification(
    context: &RuntimeContext,
    output: &mut impl Write,
    project_ids: &[String],
) -> Result<(), CliError> {
    let store = open_store(context)?;
    let mut targets = Vec::with_capacity(project_ids.len());
    for project_id in project_ids {
        targets.push(VaultTarget {
            profile: project_profile(&store, project_id)?,
            explicit: true,
            name: vault_name(&store, project_id),
        });
    }
    let ttl = unlock_ttl(context, None)?;
    #[cfg(any(unix, windows))]
    let batch = unlock_agent_batch(context, &targets, ttl, false, true, None)?.ok_or_else(|| {
        typed_cli_error(
            LocketError::AgentUnavailable,
            "the running agent does not support batch unlock; restart it with `locket agent restart`",
        )
    })?;
    #[cfg(not(any(unix, windows)))]
    let batch: AgentBatchUnlock = {
        let _ = (ttl, &targets);
        return Err(typed_cli_error(
            LocketError::AgentUnavailable,
            "unlocking for verification requires the local agent",
        ));
    };
    for target in &targets {
        let id = &target.profile.project_id;
        if let Some((_, reason)) = batch.skipped.iter().find(|(skipped, _)| skipped == id) {
            writeln!(output, "vault {}: skipped ({reason})", target.name)?;
        }
    }
    writeln!(output, "unlocked: {}", targets.len() - batch.skipped.len())?;
    if targets.len() > batch.skipped.len() {
        let mut until = UnlockedUntil::new(ttl);
        until.note(batch.unlocked_until_unix);
        until.write(output)?;
    }
    Ok(())
}
