//! Implementation of the `locket init` command and its private helpers.
//!
//! Encapsulates project initialization, key material setup, recovery
//! envelope creation, and the rollback bookkeeping used to keep init
//! atomic on failure.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use locket_core::{ProfileName, ProjectConfig, ProjectId};
use locket_crypto::{
    KeyPurpose, derive_recovery_key_v1, generate_key, generate_recovery_code_bytes,
    generate_recovery_salt,
};
use locket_platform::{RecoveryEnvelope, RecoveryKdfToml, save_recovery_state};
use locket_store::{AuditWrite, Store};
use serde_json::json;

use crate::commands::team::device::{DeviceInitWrites, device_init_command};
use crate::runtime::RuntimeContext;
use crate::runtime::error::{
    CliError, confirmation_failed_error, invalid_profile_name_error, metadata_invalid_error,
};
use crate::runtime::key_access::{
    MasterKeySource, default_profile, load_master_key_verified_by_project_key, load_project_key,
    store_master_key_with_fallback,
};
use crate::support::project_files::{
    EXAMPLE_FILE, ExampleInitState, GITIGNORE_FILE, ensure_example_file, ensure_gitignore,
    example_path,
};
use crate::support::style::{self, Tone};
use crate::{
    InitArgs, LOCKET_TOML, ensure_project_metadata, fallback_project_name, format_hex,
    formatted_recovery_code, insert_wrapped_key, now_unix_nanos, open_store, resolve_project,
    seal_recovery_envelope_entry, trust_root, write_project_config,
};

fn write_already_initialized(
    output: &mut impl Write,
    resolved: &crate::ResolvedProject,
    is_parent_project: bool,
) -> Result<(), CliError> {
    if style::enabled() {
        style::write_banner(output, "project", "already initialized")?;
        style::write_kv(output, "project_id", resolved.config.project_id.as_str())?;
        if is_parent_project {
            style::write_kv(output, "parent_root", resolved.root.display().to_string())?;
            style::write_kv(
                output,
                "hint",
                "run `locket setup --here` to create a separate nested project in this directory",
            )?;
        }
    } else if is_parent_project {
        writeln!(
            output,
            "locket: project already initialized in parent directory {} ({}, {}); run `locket setup --here` to create a separate nested project in this directory",
            resolved.root.display(),
            resolved.config.name,
            resolved.config.project_id
        )?;
    } else {
        writeln!(output, "locket: project already initialized ({})", resolved.config.project_id)?;
    }
    Ok(())
}

pub fn init(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: InitArgs,
) -> Result<(), CliError> {
    let mut store = open_store(context)?;
    let timestamp = now_unix_nanos()?;

    let canonical_cwd = context.cwd.canonicalize().ok();
    let existing = resolve_project(&context.cwd)?;
    if let Some(resolved) = existing {
        let is_parent_project = canonical_cwd.as_deref().is_some_and(|cwd| resolved.root != cwd);
        if is_parent_project && args.here {
            // Explicitly creating a separate nested project in the current directory.
        } else {
            let state = inspect_init_state(&store, &resolved.config, &resolved.root)?;
            if state.is_complete(args.recovery_code) {
                return write_already_initialized(output, &resolved, is_parent_project);
            }

            let mut rollback = InitRollback::capture(
                &store,
                &resolved.root,
                resolved.config.project_id.as_str(),
                !state.project_present,
                !state.project_key_exists,
            )?;
            let result = complete_init(
                context,
                output,
                &mut store,
                &resolved.config,
                &resolved.root,
                timestamp,
                args.recovery_code,
                args.no_device,
                args.register_passkey,
                args.no_passkey,
                &mut rollback.device_writes,
            )
            .and_then(|completion| write_init_summary(output, &resolved.config, completion, true));
            if let Err(error) = result {
                rollback.rollback(context, &store, true);
                return Err(error);
            }
            if io::stdin().is_terminal() && !crate::runtime::prompts::prompts_disabled() {
                super::setup::offer_interactive_setup(context, output)?;
            }
            return Ok(());
        }
    }

    let profile_name = match args.profile {
        Some(profile) => ProfileName::new(profile)
            .map_err(|_| invalid_profile_name_error("invalid profile name"))?,
        None => ProfileName::new("dev")
            .map_err(|_| invalid_profile_name_error("invalid profile name"))?,
    };
    let project_name = args.name.unwrap_or_else(|| fallback_project_name(&context.cwd));
    let config = ProjectConfig::new(
        ProjectId::generate().map_err(|_| CliError::Time)?,
        project_name,
        profile_name,
    );

    let config_path = context.cwd.join(LOCKET_TOML);
    if config_path.exists() {
        return Err(metadata_invalid_error("locket.toml already exists but could not be resolved"));
    }

    let mut rollback =
        InitRollback::capture(&store, &context.cwd, config.project_id.as_str(), true, true)?;
    write_project_config(&config_path, &config)?;
    let result = complete_init(
        context,
        output,
        &mut store,
        &config,
        &context.cwd,
        timestamp,
        args.recovery_code,
        args.no_device,
        args.register_passkey,
        args.no_passkey,
        &mut rollback.device_writes,
    )
    .and_then(|completion| write_init_summary(output, &config, completion, false));
    if let Err(error) = result {
        rollback.rollback(context, &store, true);
        return Err(error);
    }
    if io::stdin().is_terminal() && !crate::runtime::prompts::prompts_disabled() {
        super::setup::offer_interactive_setup(context, output)?;
    }
    Ok(())
}

/// Checks local registration without creating a store for a fresh setup preview.
pub(super) fn setup_is_initialized(
    context: &RuntimeContext,
    resolved: &crate::ResolvedProject,
) -> Result<bool, CliError> {
    if !context.store_path.try_exists()? {
        return Ok(false);
    }
    let store = crate::commands::discovery::require_metadata_store(context)?;
    let state = inspect_init_state(&store, &resolved.config, &resolved.root)?;
    Ok(state.project_present
        && state.profile_present
        && state.project_keys_complete
        && state.profile_keys_complete)
}

/// Provisions a reviewed project before its policy file is published. The
/// publisher owns compensation for the policy file, including concurrent edits.
pub(super) fn commit_setup(
    context: &RuntimeContext,
    output: &mut impl Write,
    resolved: &crate::ResolvedProject,
    args: &InitArgs,
    template: Option<&super::onboarding::ProjectTemplate>,
    publish: impl FnOnce(&mut Store) -> Result<(), CliError>,
) -> Result<(), CliError> {
    locket_platform::with_cached_root_kek(|| {
        let mut store = open_store(context)?;
        let config = &resolved.config;
        let root = &resolved.root;
        let timestamp = now_unix_nanos()?;
        let state = inspect_init_state(&store, config, root)?;
        let mut rollback = InitRollback::capture(
            &store,
            root,
            config.project_id.as_str(),
            !state.project_present,
            !state.project_key_exists,
        )?;
        let mut published = false;
        let result = (|| {
            let keys = prepare_init(context, output, &store, config, root, timestamp)?;
            if let Some(template) = template {
                crate::ensure_template_profiles(context, &store, config, template, timestamp)?;
            }
            publish(&mut store)?;
            published = true;
            // Device and passkey commands resolve the published project by walking from cwd.
            // Keep setup output concise by suppressing the verbose `device init` banner.
            let completion = finish_init(
                context,
                output,
                &mut store,
                config,
                root,
                timestamp,
                &keys,
                args.recovery_code,
                args.no_device,
                args.register_passkey,
                !args.register_passkey,
                true,
                &mut rollback.device_writes,
            )?;
            if let Some(template) = template {
                let mut names = crate::active_profile_secret_names(
                    &store,
                    config.project_id.as_str(),
                    &default_profile(&store, config)?.id,
                )?;
                names.extend(template.expected_secrets.iter().cloned());
                crate::write_example_block(root, &names)?;
            } else {
                crate::support::project_files::refresh_example_for_project_if_enabled(context);
            }
            write_init_summary(output, config, completion, state.project_present)
        })();
        if result.is_err() {
            rollback.rollback(context, &store, published);
        }
        result
    })
}

#[derive(Debug, Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct InitState {
    project_present: bool,
    profile_present: bool,
    project_key_exists: bool,
    project_keys_complete: bool,
    profile_keys_complete: bool,
    recovery_ready: bool,
}

impl InitState {
    const fn is_complete(self, recovery_required: bool) -> bool {
        self.project_present
            && self.profile_present
            && self.project_keys_complete
            && self.profile_keys_complete
            && (!recovery_required || self.recovery_ready)
    }
}

#[derive(Debug, Clone, Copy)]
struct InitCompletion {
    master_key_source: MasterKeySource,
    example_state: ExampleInitState,
}

#[derive(Debug)]
struct FileSnapshot {
    path: PathBuf,
    original: Option<Vec<u8>>,
}

impl FileSnapshot {
    fn capture(path: PathBuf) -> Result<Self, CliError> {
        let original = match fs::read(&path) {
            Ok(bytes) => Some(bytes),
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        Ok(Self { path, original })
    }

    fn restore(&self) {
        match &self.original {
            Some(bytes) => {
                if let Some(parent) = self.path.parent() {
                    let _ignored = fs::create_dir_all(parent);
                }
                if fs::read(&self.path).as_deref().ok() != Some(bytes.as_slice()) {
                    let _ignored = fs::write(&self.path, bytes);
                }
            }
            None => {
                let _ignored = fs::remove_file(&self.path);
            }
        }
    }
}

#[derive(Debug)]
struct StoreSnapshot {
    profile_ids: BTreeSet<String>,
    device_ids: BTreeSet<String>,
    key_ids: BTreeSet<String>,
    root_hashes: BTreeSet<Vec<u8>>,
    secret_ids: BTreeSet<String>,
    policy_names: BTreeSet<String>,
    max_audit_seq: Option<i64>,
}

impl StoreSnapshot {
    fn capture(store: &Store, project_id: &str) -> Result<Self, CliError> {
        let max_audit_seq: Option<i64> = store
            .connection()
            .query_row(
                "SELECT MAX(sequence) FROM audit_log WHERE project_id = ?1",
                [project_id],
                |row| row.get(0),
            )
            .map_err(locket_store::StoreError::from)?;
        Ok(Self {
            profile_ids: string_set(
                store,
                "SELECT id FROM profiles WHERE project_id = ?1",
                project_id,
            )?,
            device_ids: string_set(
                store,
                "SELECT id FROM devices WHERE project_id = ?1",
                project_id,
            )?,
            key_ids: string_set(store, "SELECT id FROM keys WHERE project_id = ?1", project_id)?,
            root_hashes: bytes_set(
                store,
                "SELECT root_hash FROM project_roots WHERE project_id = ?1",
                project_id,
            )?,
            secret_ids: string_set(
                store,
                "SELECT id FROM secrets WHERE project_id = ?1",
                project_id,
            )?,
            policy_names: string_set(
                store,
                "SELECT name FROM command_policies WHERE project_id = ?1",
                project_id,
            )?,
            max_audit_seq,
        })
    }

    fn rollback_new_rows(&self, store: &Store, project_id: &str, device_id: Option<&str>) {
        if let Some(id) = device_id
            && !self.device_ids.contains(id)
        {
            let _ignored = store
                .connection()
                .execute("DELETE FROM devices WHERE project_id = ?1 AND id = ?2", (project_id, id));
        }
        if let Ok(ids) =
            string_set(store, "SELECT id FROM secrets WHERE project_id = ?1", project_id)
        {
            for id in ids.difference(&self.secret_ids) {
                let _ignored =
                    store.connection().execute("DELETE FROM secrets WHERE id = ?1", [id]);
            }
        }
        if let Ok(names) =
            string_set(store, "SELECT name FROM command_policies WHERE project_id = ?1", project_id)
        {
            for name in names.difference(&self.policy_names) {
                let _ignored = store.connection().execute(
                    "DELETE FROM command_policies WHERE project_id = ?1 AND name = ?2",
                    (project_id, name.as_str()),
                );
            }
        }
        if let Some(max_seq) = self.max_audit_seq {
            let _ignored = store.connection().execute(
                "DELETE FROM audit_log WHERE project_id = ?1 AND sequence > ?2",
                (project_id, max_seq),
            );
        } else {
            let _ignored = store
                .connection()
                .execute("DELETE FROM audit_log WHERE project_id = ?1", [project_id]);
        }
        if let Ok(ids) = string_set(store, "SELECT id FROM keys WHERE project_id = ?1", project_id)
        {
            for id in ids.difference(&self.key_ids) {
                let _ignored = store.connection().execute("DELETE FROM keys WHERE id = ?1", [id]);
            }
        }
        if let Ok(ids) =
            string_set(store, "SELECT id FROM profiles WHERE project_id = ?1", project_id)
        {
            for id in ids.difference(&self.profile_ids) {
                let _ignored =
                    store.connection().execute("DELETE FROM profiles WHERE id = ?1", [id]);
            }
        }
        if let Ok(root_hashes) = bytes_set(
            store,
            "SELECT root_hash FROM project_roots WHERE project_id = ?1",
            project_id,
        ) {
            for root_hash in root_hashes.difference(&self.root_hashes) {
                let _ignored = store.connection().execute(
                    "DELETE FROM project_roots WHERE project_id = ?1 AND root_hash = ?2",
                    (project_id, root_hash.as_slice()),
                );
            }
        }
    }
}

#[derive(Debug)]
struct InitRollback {
    project_id: String,
    remove_store_project: bool,
    master_key_rollback: MasterKeyRollback,
    store_snapshot: StoreSnapshot,
    config_snapshot: FileSnapshot,
    snapshots: Vec<FileSnapshot>,
    device_writes: DeviceInitWrites,
    recovery_dir: PathBuf,
    recovery_dir_existed: bool,
    locket_dir: PathBuf,
    locket_dir_existed: bool,
}

impl InitRollback {
    fn capture(
        store: &Store,
        root: &Path,
        project_id: &str,
        remove_store_project: bool,
        delete_master_key: bool,
    ) -> Result<Self, CliError> {
        let recovery_dir = root.join(".locket").join("recovery");
        let locket_dir = root.join(".locket");
        let config_snapshot = FileSnapshot::capture(root.join(LOCKET_TOML))?;
        let snapshots = vec![
            FileSnapshot::capture(root.join(GITIGNORE_FILE))?,
            FileSnapshot::capture(example_path(root)?)?,
            FileSnapshot::capture(recovery_dir.join("envelope.bin"))?,
        ];
        Ok(Self {
            project_id: project_id.to_owned(),
            remove_store_project,
            master_key_rollback: MasterKeyRollback::from_delete(delete_master_key),
            store_snapshot: StoreSnapshot::capture(store, project_id)?,
            config_snapshot,
            snapshots,
            device_writes: DeviceInitWrites::default(),
            recovery_dir_existed: recovery_dir.exists(),
            recovery_dir,
            locket_dir_existed: locket_dir.exists(),
            locket_dir,
        })
    }

    fn rollback(&self, context: &RuntimeContext, store: &Store, restore_policy: bool) {
        if self.remove_store_project {
            let _ignored = store.delete_project(&self.project_id);
        } else {
            self.store_snapshot.rollback_new_rows(
                store,
                &self.project_id,
                self.device_writes.device_id.as_deref(),
            );
        }
        for path in &self.device_writes.key_paths {
            let _ignored = fs::remove_file(path);
        }
        if self.master_key_rollback.should_delete() {
            context.master_key_cache.remove(&self.project_id);
            let _ignored = context.key_store.delete_master_key(&self.project_id);
            let _ignored = context.passphrase_store.delete_master_key(&self.project_id);
        }
        for snapshot in self.snapshots.iter().rev() {
            snapshot.restore();
        }
        if restore_policy {
            self.config_snapshot.restore();
        }
        if !self.recovery_dir_existed {
            let _ignored = fs::remove_dir(&self.recovery_dir);
        }
        if !self.locket_dir_existed {
            let _ignored = fs::remove_dir(&self.locket_dir);
        }
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum MasterKeyRollback {
    Preserve,
    Delete,
}

impl MasterKeyRollback {
    const fn from_delete(delete: bool) -> Self {
        if delete { Self::Delete } else { Self::Preserve }
    }

    const fn should_delete(self) -> bool {
        matches!(self, Self::Delete)
    }
}

fn string_set(
    store: &Store,
    sql: &str,
    project_id: &str,
) -> Result<BTreeSet<String>, locket_store::StoreError> {
    let mut statement = store.connection().prepare(sql)?;
    let rows = statement
        .query_map([project_id], |row| row.get::<_, String>(0))?
        .collect::<Result<BTreeSet<_>, _>>()?;
    Ok(rows)
}

fn bytes_set(
    store: &Store,
    sql: &str,
    project_id: &str,
) -> Result<BTreeSet<Vec<u8>>, locket_store::StoreError> {
    let mut statement = store.connection().prepare(sql)?;
    let rows = statement
        .query_map([project_id], |row| row.get::<_, Vec<u8>>(0))?
        .collect::<Result<BTreeSet<_>, _>>()?;
    Ok(rows)
}

fn inspect_init_state(
    store: &Store,
    config: &ProjectConfig,
    root: &Path,
) -> Result<InitState, CliError> {
    let project_id = config.project_id.as_str();
    let project_present = store.get_project(project_id)?.is_some();
    let profile = store.get_profile_by_name(project_id, config.default_profile.as_str())?;
    let metadata_key_exists = key_exists(store, project_id, None, KeyPurpose::ProjectMetadata)?;
    let audit_key_exists = key_exists(store, project_id, None, KeyPurpose::Audit)?;
    let project_key_exists = metadata_key_exists || audit_key_exists;
    let project_keys_complete = metadata_key_exists && audit_key_exists;
    let profile_keys_complete = if let Some(profile) = &profile {
        key_exists(store, project_id, Some(&profile.id), KeyPurpose::ProfileSecret)?
            && key_exists(store, project_id, Some(&profile.id), KeyPurpose::ProfileFingerprint)?
    } else {
        false
    };
    Ok(InitState {
        project_present,
        profile_present: profile.is_some(),
        project_key_exists,
        project_keys_complete,
        profile_keys_complete,
        recovery_ready: init_recovery_files_ready(root),
    })
}

fn init_recovery_files_ready(root: &Path) -> bool {
    let recovery_dir = root.join(".locket").join("recovery");
    locket_platform::load_recovery_kdf_toml(&recovery_dir).is_ok()
        && locket_platform::load_recovery_envelope(&recovery_dir).is_ok()
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn complete_init(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &mut Store,
    config: &ProjectConfig,
    root: &Path,
    timestamp: i64,
    recovery_code: bool,
    no_device: bool,
    register_passkey: bool,
    no_passkey: bool,
    device_writes: &mut DeviceInitWrites,
) -> Result<InitCompletion, CliError> {
    let keys = prepare_init(context, output, store, config, root, timestamp)?;
    finish_init(
        context,
        output,
        store,
        config,
        root,
        timestamp,
        &keys,
        recovery_code,
        no_device,
        register_passkey,
        no_passkey,
        false,
        device_writes,
    )
}

fn prepare_init(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &Store,
    config: &ProjectConfig,
    root: &Path,
    timestamp: i64,
) -> Result<InitKeyMaterial, CliError> {
    ensure_project_metadata(store, config, timestamp)?;
    let key_material = ensure_project_key_material(context, store, config, timestamp)?;
    if key_material.generated && root.join(".locket").join("recovery").join("envelope.bin").exists()
    {
        write_stale_envelope_warning(output)?;
    }
    trust_root(store, config, root, timestamp)?;
    Ok(key_material)
}

#[allow(clippy::too_many_arguments, clippy::fn_params_excessive_bools)]
fn finish_init(
    context: &RuntimeContext,
    output: &mut impl Write,
    store: &mut Store,
    config: &ProjectConfig,
    root: &Path,
    timestamp: i64,
    key_material: &InitKeyMaterial,
    recovery_code: bool,
    no_device: bool,
    register_passkey: bool,
    no_passkey: bool,
    quiet_device: bool,
    device_writes: &mut DeviceInitWrites,
) -> Result<InitCompletion, CliError> {
    if quiet_device {
        maybe_init_device(context, &mut io::sink(), no_device, device_writes);
    } else {
        maybe_init_device(context, output, no_device, device_writes);
    }
    let recovery_code_bytes = if recovery_code {
        ensure_initial_recovery_envelope(
            context,
            root,
            config,
            &key_material.master_key,
            timestamp,
        )?
    } else {
        None
    };
    maybe_register_passkey(context, output, register_passkey, no_passkey);
    ensure_gitignore(root)?;
    let example_state = ensure_example_file(root)?;
    if let Some(code_bytes) = recovery_code_bytes {
        display_initial_recovery_code(context, output, config, &code_bytes)?;
    }
    write_init_audit(
        context,
        store,
        config,
        timestamp,
        recovery_code_bytes.is_some(),
        root.join(GITIGNORE_FILE).exists(),
        example_state,
    )?;
    Ok(InitCompletion { master_key_source: key_material.source, example_state })
}

/// Run `device init` automatically as part of `init`, swallowing any
/// failure with a stderr warning so the vault remains usable. Skipped
/// when the user passes `--no-device`.
fn maybe_init_device(
    context: &RuntimeContext,
    output: &mut impl Write,
    no_device: bool,
    device_writes: &mut DeviceInitWrites,
) {
    if no_device {
        return;
    }
    let device_args = crate::DeviceInitArgs { force: false };
    if let Err(error) = device_init_command(context, output, &device_args, Some(device_writes)) {
        let mut stderr = std::io::stderr();
        let _ = writeln!(
            stderr,
            "locket: device init failed during init: {error}\n\
             locket: vault is usable; run `locket device init` later to retry."
        );
    }
}

/// Optionally register a passkey as part of `init`. Honors `--register-passkey`
/// to skip the prompt, `--no-passkey` to suppress the flow entirely, and
/// otherwise asks the user once on a TTY. Failures emit a stderr warning
/// rather than failing init.
fn maybe_register_passkey(
    context: &RuntimeContext,
    output: &mut impl Write,
    register_passkey: bool,
    no_passkey: bool,
) {
    if no_passkey {
        return;
    }
    if !context.passkey_registrar.supports_registration() {
        if register_passkey {
            let _ = writeln!(
                output,
                "passkey: WebAuthn/FIDO2 registration is unavailable in this build; \
                 vault unlock with the OS keyring or passphrase remains available."
            );
        }
        return;
    }
    let should_register = if register_passkey {
        true
    } else if io::stdin().is_terminal() && io::stderr().is_terminal() {
        context
            .confirmation_reader
            .read_confirmation("Register a passkey for this device? [y/N] ")
            .is_ok_and(|response| {
                let trimmed = response.trim().to_lowercase();
                matches!(trimmed.as_str(), "y" | "yes")
            })
    } else {
        false
    };
    if !should_register {
        return;
    }
    let label = locket_platform::local_hostname()
        .filter(|value| !value.trim().is_empty())
        .unwrap_or_else(|| "primary".to_owned());
    let args = crate::PasskeyRegisterArgs {
        label,
        relying_party_id: locket_store::DEFAULT_WEBAUTHN_RELYING_PARTY_ID.to_owned(),
    };
    if let Err(error) =
        crate::commands::vault::passkey::passkey_register_command(context, output, &args)
    {
        let mut stderr = std::io::stderr();
        let _ = writeln!(
            stderr,
            "locket: passkey registration failed during init: {error}\n\
             locket: vault is usable; run `locket passkey register --label <name>` later to retry."
        );
    }
}

fn write_init_summary(
    output: &mut impl Write,
    config: &ProjectConfig,
    completion: InitCompletion,
    resumed: bool,
) -> Result<(), CliError> {
    let InitCompletion { master_key_source, example_state } = completion;
    if style::enabled() {
        let status = if resumed { "resumed" } else { "initialized" };
        style::write_banner(output, "project", status)?;
        style::write_kv(output, "project_id", config.project_id.as_str())?;
        style::write_kv(output, "default_profile", config.default_profile.as_str())?;
        style::write_kv(output, "master_key_source", master_key_source.as_str())?;
        style::write_kv(output, "metadata_only", "yes")?;
    } else {
        if resumed {
            writeln!(output, "resumed locket project {}", config.project_id)?;
        } else {
            writeln!(output, "initialized locket project {}", config.project_id)?;
        }
        writeln!(output, "default_profile: {}", config.default_profile)?;
        writeln!(output, "master_key_source: {}", master_key_source.as_str())?;
    }
    if example_state == ExampleInitState::PreservedUnmanaged {
        writeln!(output, ".env.example: preserved (existing template)")?;
    }
    Ok(())
}

fn key_exists(
    store: &Store,
    project_id: &str,
    profile_id: Option<&str>,
    purpose: KeyPurpose,
) -> Result<bool, CliError> {
    Ok(store.get_key_by_scope(project_id, profile_id, purpose.as_str())?.is_some())
}

struct InitKeyMaterial {
    master_key: zeroize::Zeroizing<locket_crypto::KeyBytes>,
    source: MasterKeySource,
    /// Whether init generated this master key rather than loading one.
    generated: bool,
}

/// Init generated a new master key, so an existing recovery envelope still
/// holds an earlier vault's key. Init keeps the envelope unchanged.
fn write_stale_envelope_warning(output: &mut impl Write) -> Result<(), CliError> {
    writeln!(
        output,
        "warning: the existing recovery envelope (.locket/recovery/envelope.bin) belongs to a previous vault key and will not recover this vault; run `locket recovery rotate --reseal` to seal the current key under a new recovery code"
    )?;
    Ok(())
}

fn ensure_project_key_material(
    context: &RuntimeContext,
    store: &Store,
    config: &ProjectConfig,
    timestamp: i64,
) -> Result<InitKeyMaterial, CliError> {
    let project_id = config.project_id.as_str();
    let metadata_key_exists = key_exists(store, project_id, None, KeyPurpose::ProjectMetadata)?;
    let audit_key_exists = key_exists(store, project_id, None, KeyPurpose::Audit)?;
    let generated = !(metadata_key_exists || audit_key_exists);
    let (master_key, source) = if generated {
        let master_key = generate_key()?;
        let source = store_master_key_with_fallback(context, project_id, &master_key, timestamp)?;
        (master_key, source)
    } else {
        let purpose =
            if metadata_key_exists { KeyPurpose::ProjectMetadata } else { KeyPurpose::Audit };
        load_master_key_verified_by_project_key(context, store, project_id, purpose)?
    };

    ensure_wrapped_key(
        store,
        project_id,
        None,
        KeyPurpose::ProjectMetadata,
        &master_key,
        timestamp,
    )?;
    ensure_wrapped_key(store, project_id, None, KeyPurpose::Audit, &master_key, timestamp)?;
    let profile = default_profile(store, config)?;
    ensure_wrapped_key(
        store,
        project_id,
        Some(&profile.id),
        KeyPurpose::ProfileSecret,
        &master_key,
        timestamp,
    )?;
    ensure_wrapped_key(
        store,
        project_id,
        Some(&profile.id),
        KeyPurpose::ProfileFingerprint,
        &master_key,
        timestamp,
    )?;
    Ok(InitKeyMaterial { master_key, source, generated })
}

fn ensure_wrapped_key(
    store: &Store,
    project_id: &str,
    profile_id: Option<&str>,
    purpose: KeyPurpose,
    master_key: &locket_crypto::KeyBytes,
    timestamp: i64,
) -> Result<(), CliError> {
    if key_exists(store, project_id, profile_id, purpose)? {
        return Ok(());
    }
    insert_wrapped_key(store, project_id, profile_id, purpose, master_key, timestamp)
}

fn ensure_initial_recovery_envelope(
    context: &RuntimeContext,
    root: &Path,
    config: &ProjectConfig,
    master_key: &locket_crypto::KeyBytes,
    timestamp: i64,
) -> Result<Option<[u8; locket_crypto::RECOVERY_CODE_BYTES]>, CliError> {
    let recovery_dir = root.join(".locket").join("recovery");
    if recovery_dir.join("envelope.bin").exists() {
        locket_platform::load_recovery_kdf_toml(&recovery_dir)?;
        locket_platform::load_recovery_envelope(&recovery_dir)?;
        return Ok(None);
    }

    let code_bytes = generate_recovery_code_bytes()?;
    let salt = generate_recovery_salt()?;
    let kdf_profile_id = format!("lk_kdf_{}", format_hex(&salt[..16]));
    let kdf = RecoveryKdfToml::new_v1(kdf_profile_id, &salt, timestamp);
    let recovery_root = derive_recovery_key_v1(&code_bytes, &salt, kdf.to_crypto_params())?;
    let entry = seal_recovery_envelope_entry(
        &recovery_root,
        &kdf.kdf_profile_id,
        "master_key",
        config.project_id.as_str(),
        master_key,
    )?;
    let mut entries = vec![entry];
    let resolved = crate::require_project(context)?;
    crate::commands::vault::recovery::replace_device_recovery_entries(
        context,
        &resolved,
        &kdf,
        &recovery_root,
        &mut entries,
    )?;
    let envelope = RecoveryEnvelope {
        kdf_profile_id: kdf.kdf_profile_id.clone(),
        created_at_unix_nanos: i128::from(timestamp),
        entries,
    };
    save_recovery_state(&recovery_dir, &kdf, &envelope)
        .map_err(|error| metadata_invalid_error(format!("save recovery envelope: {error}")))?;
    Ok(Some(code_bytes))
}

fn display_initial_recovery_code(
    context: &RuntimeContext,
    output: &mut impl Write,
    config: &ProjectConfig,
    code_bytes: &[u8; locket_crypto::RECOVERY_CODE_BYTES],
) -> Result<(), CliError> {
    let code = formatted_recovery_code(code_bytes)?;
    if style::enabled() {
        style::write_banner(output, "recovery-code", "shown once")?;
        style::write_kv(output, "recovery_code_init", "success")?;
        writeln!(
            output,
            "  {} {}",
            style::paint(Tone::Warn, "warning"),
            style::paint(Tone::Value, "terminal scrollback may retain this code")
        )?;
        writeln!(output, "  {}", style::paint(Tone::Secret, &code))?;
        writeln!(
            output,
            "  {}",
            style::paint(
                Tone::Muted,
                format!("type project name '{}' after recording the recovery code", config.name)
            )
        )?;
    } else {
        writeln!(output, "recovery_code_init: success")?;
        writeln!(output, "recovery_code (shown once, store securely):")?;
        writeln!(output, "{code}")?;
        writeln!(output, "warning: terminal scrollback may retain this code")?;
        writeln!(output, "type project name '{}' after recording the recovery code", config.name)?;
    }
    let confirmation = context.confirmation_reader.read_confirmation("init recovery code")?;
    if confirmation.trim_end_matches(['\r', '\n']) != config.name {
        return Err(confirmation_failed_error("confirmation did not match project name"));
    }
    try_clear_screen();
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

/// Emits ANSI clear-screen codes to stdout when stdout is an interactive
/// terminal. No-op when stdout is piped, redirected, or in a test harness.
fn try_clear_screen() {
    if io::stdout().is_terminal() {
        let _ = io::stdout().write_all(b"\x1b[2J\x1b[H");
    }
}

fn write_init_audit(
    context: &RuntimeContext,
    store: &mut Store,
    config: &ProjectConfig,
    timestamp: i64,
    recovery_code_displayed: bool,
    gitignore_exists: bool,
    example_state: ExampleInitState,
) -> Result<(), CliError> {
    let audit_key =
        load_project_key(context, store, config.project_id.as_str(), KeyPurpose::Audit)?;
    let profile = default_profile(store, config)?;
    let mut generated_files = Vec::new();
    if gitignore_exists {
        generated_files.push(GITIGNORE_FILE);
    }
    if example_state != ExampleInitState::PreservedUnmanaged {
        generated_files.push(EXAMPLE_FILE);
    }
    let metadata = json!({
        "schema_version": 1,
        "action": "INIT",
        "status": "SUCCESS",
        "command": "init",
        "project_id": config.project_id.as_str(),
        "default_profile_id": profile.id,
        "generated_files": generated_files,
        "recovery_code_displayed": recovery_code_displayed,
    });
    let audit = AuditWrite {
        project_id: config.project_id.as_str(),
        profile_id: Some(&profile.id),
        action: "INIT",
        status: "SUCCESS",
        secret_name: None,
        command: Some("init"),
        metadata_json: &metadata,
        timestamp,
    };
    store.append_audit(audit_key.as_ref(), &audit)?;
    Ok(())
}
