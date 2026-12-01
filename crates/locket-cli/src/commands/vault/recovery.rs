use locket_core::LocketError;
use locket_crypto::{KeyPurpose, derive_recovery_key_v1, open_recovery_entry_v1};
use locket_platform::{
    ExclusiveFileLock, LocalDevicePrivateKeyStorage, PlatformError, RecoveryEnvelope,
    RecoveryEnvelopeEntry, RecoveryKdfToml, WrappedLocalFileDevicePrivateKeyStorage,
    decode_recovery_state, load_recovery_state, save_recovery_state, secure_directory,
    write_user_only_file,
};
use locket_store::{AuditWrite, Store};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

use crate::runtime::error::{confirmation_failed_error, tty_required_error, typed_cli_error};
use crate::runtime::key_access::{MasterKeySource, load_project_key_with_master};
use crate::runtime::prompts::{prompts_disabled, vault_display_label};
use crate::runtime::user_verification::{UserVerificationAudit, require_user_verification};
use crate::{
    CliError, RecoverArgs, RecoveryCommand, ResolvedProject, RuntimeContext, format_hex,
    formatted_recovery_code, generate_recovery_code_bytes, generate_recovery_salt, load_master_key,
    load_project_key, metadata_invalid_error, now_unix_nanos, open_store, recovery_code_decode,
    require_project, seal_recovery_envelope_entry,
};

const DEVICE_SIGNING_PRIVATE_KEY_ENTRY_KIND: &str = "device_signing_private_key";
const DEVICE_SEALING_PRIVATE_KEY_ENTRY_KIND: &str = "device_sealing_private_key";

pub fn recover_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &RecoverArgs,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let recovery_dir = recovery_dir(&resolved);
    let (requested_kdf, _) = load_recovery_state(&recovery_dir)
        .map_err(|error| metadata_invalid_error(format!("recovery/envelope.bin: {error}")))?;
    let vault_label =
        vault_display_label(resolved.config.project_id.as_str(), &resolved.config.name);
    let code = context
        .recovery_code_reader
        .read_recovery_code(&format!("recovery code for {vault_label}"))?;
    let code_bytes = recovery_code_decode(code.trim())?;
    let _lock = lock_recovery(context)?;
    let (kdf, envelope) = load_recovery_state(&recovery_dir)
        .map_err(|error| metadata_invalid_error(format!("recovery/envelope.bin: {error}")))?;
    if requested_kdf.kdf_profile_id != kdf.kdf_profile_id {
        return Err(metadata_invalid_error(
            "recovery envelope changed while reading the code; retry with the current code",
        ));
    }
    restore_keys(context, output, &resolved, &kdf, &envelope, &code_bytes, args.force)
}

pub fn recovery_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    command: RecoveryCommand,
) -> Result<(), CliError> {
    match command {
        RecoveryCommand::Rotate(args) if args.reseal => recovery_reseal_command(context, output),
        RecoveryCommand::Rotate(_) => recovery_rotate_command(context, output),
    }
}

pub fn recovery_rotate_command(
    context: &RuntimeContext,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let project_id = resolved.config.project_id.as_str();
    let vault_label = vault_display_label(project_id, &resolved.config.name);
    let user_verification = require_user_verification(
        context,
        "recovery rotate",
        format!("rotate the local recovery code for Locket vault {vault_label}"),
    )?;
    let recovery_dir = recovery_dir(&resolved);
    let _lock = lock_recovery(context)?;
    let envelope_path = recovery_dir.join("envelope.bin");
    let has_envelope = match fs::symlink_metadata(&envelope_path) {
        Ok(metadata) if metadata.is_file() => true,
        Ok(_) => return Err(metadata_invalid_error("recovery envelope must be a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => false,
        Err(error) => return Err(error.into()),
    };
    let timestamp = now_unix_nanos()?;
    let code_bytes = generate_recovery_code_bytes()?;
    let salt = generate_recovery_salt()?;
    let kdf_profile_id = format!("lk_kdf_{}", format_hex(&salt[..16]));
    let new_kdf = RecoveryKdfToml::new_v1(kdf_profile_id, &salt, timestamp);
    let new_root = derive_recovery_key_v1(&code_bytes, &salt, new_kdf.to_crypto_params())?;

    let entries = if has_envelope {
        let (old_kdf, old_envelope) = load_recovery_state(&recovery_dir)
            .map_err(|error| metadata_invalid_error(format!("recovery/envelope.bin: {error}")))?;
        validate_recovery_metadata(project_id, &old_kdf, &old_envelope)?;
        let old_code = context
            .recovery_code_reader
            .read_recovery_code(&format!("current recovery code for {vault_label}"))?;
        let old_code_bytes = recovery_code_decode(old_code.trim())?;
        let old_salt = old_kdf
            .decode_salt()
            .map_err(|error| metadata_invalid_error(format!("recovery kdf salt: {error}")))?;
        let old_root =
            derive_recovery_key_v1(&old_code_bytes, &old_salt, old_kdf.to_crypto_params())?;
        // Never carry forward an envelope whose master key no longer opens
        // this vault, such as one an earlier `init` left behind.
        let (old_master, _) =
            read_master_recovery_key(project_id, &old_kdf, &old_envelope, &old_root)?;
        require_current_vault_key(context, project_id, &old_master, |_| {
            metadata_invalid_error(
                "this envelope holds a previous vault key and cannot recover this vault; use `locket recovery rotate --reseal` to seal the current key under a new code; nothing was changed",
            )
        })?;
        let mut entries = rewrap_recovery_entries(
            &old_envelope,
            &old_kdf.kdf_profile_id,
            &old_root,
            &new_kdf,
            &new_root,
        )?;
        replace_device_recovery_entries(context, &resolved, &new_kdf, &new_root, &mut entries)?;
        entries
    } else {
        let (master_key, _source) = load_master_key(context, project_id)?;
        let mut entries = vec![seal_recovery_envelope_entry(
            &new_root,
            &new_kdf.kdf_profile_id,
            "master_key",
            project_id,
            master_key.as_ref(),
        )?];
        replace_device_recovery_entries(context, &resolved, &new_kdf, &new_root, &mut entries)?;
        entries
    };

    let new_envelope = RecoveryEnvelope {
        kdf_profile_id: new_kdf.kdf_profile_id.clone(),
        created_at_unix_nanos: i128::from(timestamp),
        entries,
    };
    display_recovery_code(context, output, &resolved.config.name, &code_bytes)?;
    secure_directory(&recovery_dir)?;
    let staged = tempfile::Builder::new().prefix(".rotate-").tempdir_in(&recovery_dir)?;
    save_recovery_state(staged.path(), &new_kdf, &new_envelope)
        .map_err(|error| metadata_invalid_error(format!("stage recovery envelope: {error}")))?;
    let mut store = open_store(context)?;
    write_recovery_rotate_audit(
        context,
        &mut store,
        &resolved,
        &new_kdf.kdf_profile_id,
        timestamp,
        user_verification,
        false,
    )?;
    // The old code remains valid through audit commit. An unsuccessful rename
    // leaves the old envelope in place, including after a process restart.
    fs::rename(staged.path().join("envelope.bin"), envelope_path)?;
    writeln!(output, "recovery_code_rotate: success")?;
    Ok(())
}

/// `locket recovery rotate --reseal`: seals the vault's current master key
/// and device keys under a new recovery code without reading the old code.
///
/// For an envelope that holds a previous vault key (for example one an
/// earlier `init` left behind). The previous `envelope.bin` is kept unchanged
/// as `envelope.bin.replaced-<UTC time>` next to the new one; its KDF
/// metadata is embedded in it, so no separate KDF file exists to keep.
pub fn recovery_reseal_command(
    context: &RuntimeContext,
    output: &mut impl Write,
) -> Result<(), CliError> {
    let resolved = require_project(context)?;
    let project_id = resolved.config.project_id.as_str();
    confirm_reseal(context, output, &resolved.config.name)?;
    let vault_label = vault_display_label(project_id, &resolved.config.name);
    let user_verification = require_user_verification(
        context,
        "recovery rotate --reseal",
        format!(
            "seal the current vault key for Locket vault {vault_label} under a new recovery code"
        ),
    )?;
    let (master_key, _source) = load_master_key(context, project_id)?;
    require_current_vault_key(context, project_id, &master_key, |error| {
        metadata_invalid_error(format!(
            "the loaded master key does not open this vault's keys ({error}); nothing was changed"
        ))
    })?;

    let recovery_dir = recovery_dir(&resolved);
    let _lock = lock_recovery(context)?;
    let envelope_path = recovery_dir.join("envelope.bin");
    // Raw bytes: a corrupt envelope must not block replacing it.
    let previous = match fs::symlink_metadata(&envelope_path) {
        Ok(metadata) if metadata.is_file() => Some(fs::read(&envelope_path)?),
        Ok(_) => return Err(metadata_invalid_error("recovery envelope must be a regular file")),
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error.into()),
    };

    let timestamp = now_unix_nanos()?;
    let code_bytes = generate_recovery_code_bytes()?;
    let salt = generate_recovery_salt()?;
    let kdf_profile_id = format!("lk_kdf_{}", format_hex(&salt[..16]));
    let new_kdf = RecoveryKdfToml::new_v1(kdf_profile_id, &salt, timestamp);
    let new_root = derive_recovery_key_v1(&code_bytes, &salt, new_kdf.to_crypto_params())?;
    let mut entries = vec![seal_recovery_envelope_entry(
        &new_root,
        &new_kdf.kdf_profile_id,
        "master_key",
        project_id,
        master_key.as_ref(),
    )?];
    replace_device_recovery_entries(context, &resolved, &new_kdf, &new_root, &mut entries)?;
    let new_envelope = RecoveryEnvelope {
        kdf_profile_id: new_kdf.kdf_profile_id.clone(),
        created_at_unix_nanos: i128::from(timestamp),
        entries,
    };

    display_recovery_code(context, output, &resolved.config.name, &code_bytes)?;
    secure_directory(&recovery_dir)?;
    let staged = tempfile::Builder::new().prefix(".rotate-").tempdir_in(&recovery_dir)?;
    save_recovery_state(staged.path(), &new_kdf, &new_envelope)
        .map_err(|error| metadata_invalid_error(format!("stage recovery envelope: {error}")))?;
    let replaced = previous
        .as_deref()
        .map(|bytes| write_replaced_envelope_copy(&recovery_dir, bytes, timestamp))
        .transpose()?;
    let audited = open_store(context).and_then(|mut store| {
        write_recovery_rotate_audit(
            context,
            &mut store,
            &resolved,
            &new_kdf.kdf_profile_id,
            timestamp,
            user_verification,
            true,
        )
    });
    if let Err(error) = audited {
        if let Some(replaced) = &replaced {
            let _ = fs::remove_file(replaced);
        }
        return Err(error);
    }
    fs::rename(staged.path().join("envelope.bin"), &envelope_path)?;
    if let Some(replaced) = replaced.as_deref().and_then(Path::file_name) {
        writeln!(output, "previous_envelope: .locket/recovery/{}", replaced.to_string_lossy())?;
    }
    writeln!(output, "recovery_code_rotate: success (resealed)")?;
    Ok(())
}

/// Refuses without an interactive terminal, explains the reseal, and reads
/// the typed confirmation `reseal <project name>`.
fn confirm_reseal(
    context: &RuntimeContext,
    output: &mut impl Write,
    project_name: &str,
) -> Result<(), CliError> {
    let expected = format!("reseal {project_name}");
    if prompts_disabled() || !context.confirmation_reader.is_interactive() {
        return Err(tty_required_error(format!(
            "recovery rotate --reseal replaces the recovery code and needs the typed confirmation `{expected}` in an interactive terminal; rerun it from a TTY"
        )));
    }
    writeln!(
        output,
        "recovery rotate --reseal: seals this vault's current master key under a new recovery code"
    )?;
    writeln!(
        output,
        "the previous envelope is kept as .locket/recovery/envelope.bin.replaced-<time>; its code opens only that copy"
    )?;
    output.flush()?;
    let answer =
        context.confirmation_reader.read_confirmation(&format!("type `{expected}` to confirm"))?;
    if answer.trim() != expected {
        return Err(confirmation_failed_error(format!(
            "confirmation did not match `{expected}`; nothing was changed"
        )));
    }
    Ok(())
}

/// Checks that `master_key` opens this vault's audit key. `mismatch` builds
/// the error for a key that does not.
fn require_current_vault_key(
    context: &RuntimeContext,
    project_id: &str,
    master_key: &locket_crypto::KeyBytes,
    mismatch: impl FnOnce(&CliError) -> CliError,
) -> Result<(), CliError> {
    let store = open_store(context)?;
    if store.get_key_by_scope(project_id, None, KeyPurpose::Audit.as_str())?.is_none() {
        return Err(metadata_invalid_error(
            "this vault has no project keys in the local store; run `locket init` first",
        ));
    }
    match load_project_key_with_master(&store, project_id, KeyPurpose::Audit, master_key) {
        Ok(_) => Ok(()),
        Err(error) => Err(mismatch(&error)),
    }
}

/// Writes `bytes` as `envelope.bin.replaced-<YYYYMMDDTHHMMSS>` (UTC), mode
/// 0600, never replacing an existing file; a second copy in the same second
/// gets a `-2`, `-3`, ... suffix.
fn write_replaced_envelope_copy(
    recovery_dir: &Path,
    bytes: &[u8],
    timestamp: i64,
) -> Result<PathBuf, CliError> {
    let stamp = crate::support::time::unix_nanos_to_rfc3339(timestamp)
        .map(|text| text.chars().take(19).filter(|c| !matches!(c, '-' | ':')).collect::<String>())
        .ok_or(CliError::Time)?;
    for attempt in 1..=100_u32 {
        let name = if attempt == 1 {
            format!("envelope.bin.replaced-{stamp}")
        } else {
            format!("envelope.bin.replaced-{stamp}-{attempt}")
        };
        let path = recovery_dir.join(name);
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
        let mut file = match options.open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(error) => return Err(error.into()),
        };
        let written = file.write_all(bytes).and_then(|()| file.sync_all());
        if let Err(error) = written {
            drop(file);
            let _ = fs::remove_file(&path);
            return Err(error.into());
        }
        return Ok(path);
    }
    Err(metadata_invalid_error("too many replaced recovery envelopes with the same timestamp"))
}

/// Takes `recovery.lock`, which every read-modify-write of a recovery
/// envelope holds. Not re-entrant, and never held across a prompt.
#[allow(clippy::redundant_pub_crate)]
pub(crate) fn lock_recovery(context: &RuntimeContext) -> Result<ExclusiveFileLock, CliError> {
    let root = crate::commands::team::device::device_private_key_root(context)?;
    Ok(ExclusiveFileLock::acquire(&root.join("recovery.lock"))?)
}

/// Raw `envelope.bin` bytes read before an interactive recovery-code prompt,
/// so a writer can confirm under [`lock_recovery`] that nothing replaced the
/// envelope while the prompt was open.
#[allow(clippy::redundant_pub_crate)]
pub(crate) struct RecoveryEnvelopeSnapshot {
    recovery_dir: PathBuf,
    bytes: Vec<u8>,
}

impl RecoveryEnvelopeSnapshot {
    /// Reads `recovery_dir/envelope.bin` and decodes it.
    pub(crate) fn read(
        recovery_dir: PathBuf,
    ) -> Result<(Self, RecoveryKdfToml, RecoveryEnvelope), CliError> {
        let invalid = |error: &dyn std::fmt::Display| {
            metadata_invalid_error(format!("recovery/envelope.bin: {error}"))
        };
        let bytes = fs::read(recovery_dir.join("envelope.bin")).map_err(|error| invalid(&error))?;
        let (kdf, envelope) = decode_recovery_state(&bytes).map_err(|error| invalid(&error))?;
        Ok((Self { recovery_dir, bytes }, kdf, envelope))
    }

    /// Takes [`lock_recovery`] and checks that `envelope.bin` still holds the
    /// snapshot bytes. Hold the returned lock through the write.
    pub(crate) fn lock_unchanged(
        &self,
        context: &RuntimeContext,
    ) -> Result<ExclusiveFileLock, CliError> {
        let lock = lock_recovery(context)?;
        // A deleted envelope counts as changed.
        let unchanged = match fs::read(self.recovery_dir.join("envelope.bin")) {
            Ok(current) => current == self.bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => false,
            Err(error) => return Err(error.into()),
        };
        if !unchanged {
            return Err(metadata_invalid_error(
                "recovery envelope changed while reading the recovery code; retry",
            ));
        }
        Ok(lock)
    }

    /// Writes `envelope` under `kdf` (the metadata the snapshot held) while
    /// the caller holds the lock from [`Self::lock_unchanged`].
    pub(crate) fn save(
        &self,
        _lock: &ExclusiveFileLock,
        kdf: &RecoveryKdfToml,
        envelope: &RecoveryEnvelope,
    ) -> Result<(), CliError> {
        save_recovery_state(&self.recovery_dir, kdf, envelope)
            .map_err(|error| metadata_invalid_error(format!("save recovery envelope: {error}")))
    }
}

#[cfg(test)]
pub fn restore_from_recovery_code(
    context: &RuntimeContext,
    output: &mut impl Write,
    resolved: &ResolvedProject,
    kdf: &RecoveryKdfToml,
    envelope: &RecoveryEnvelope,
    code_bytes: &[u8; locket_crypto::RECOVERY_CODE_BYTES],
    force: bool,
) -> Result<(), CliError> {
    let _lock = lock_recovery(context)?;
    restore_keys(context, output, resolved, kdf, envelope, code_bytes, force)
}

fn restore_keys(
    context: &RuntimeContext,
    output: &mut impl Write,
    resolved: &ResolvedProject,
    kdf: &RecoveryKdfToml,
    envelope: &RecoveryEnvelope,
    code_bytes: &[u8; locket_crypto::RECOVERY_CODE_BYTES],
    force: bool,
) -> Result<(), CliError> {
    let project_id = resolved.config.project_id.as_str();
    validate_recovery_metadata(project_id, kdf, envelope)?;
    let previous_master = match context.key_store.load_master_key(project_id) {
        Ok(key) => Some(key),
        Err(PlatformError::MasterKeyNotFound) => None,
        // RootWrappingKeyMissing stops here, before any write: the key could
        // not be stored without the root, and the rollback would delete the
        // wrapped entry that restoring the original root would still open.
        Err(error) => return Err(error.into()),
    };
    if !force && previous_master.is_some() {
        return Err(crate::secret_already_exists_error(
            "master key already exists; use --force to overwrite",
        ));
    }
    let force_verification = if previous_master.is_some() {
        let vault_label = vault_display_label(project_id, &resolved.config.name);
        Some(require_user_verification(
            context,
            "recover --force",
            format!("overwrite an intact recovery target for Locket vault {vault_label}"),
        )?)
    } else {
        None
    };

    let salt = kdf
        .decode_salt()
        .map_err(|error| metadata_invalid_error(format!("recovery kdf salt: {error}")))?;
    let unwrap_root = derive_recovery_key_v1(code_bytes, &salt, kdf.to_crypto_params())?;
    let (master_key, master_count) =
        read_master_recovery_key(project_id, kdf, envelope, &unwrap_root)?;
    let mut store = open_store(context)?;
    let device_keys = read_device_recovery_keys(&store, project_id, kdf, envelope, &unwrap_root)?;
    let mut device =
        device_keys.map(|keys| DeviceRecoveryWrite::new(context, project_id, keys)).transpose()?;
    let audit_key =
        load_project_key_with_master(&store, project_id, KeyPurpose::Audit, &master_key)?;
    let audit = RestoreAudit {
        project_id,
        kdf_profile_id: &kdf.kdf_profile_id,
        checksum: format_hex(&Sha256::digest(envelope.serialize()?)),
        device_id: device
            .as_ref()
            .map_or_else(|| "unknown".to_owned(), |write| write.keys.device_id.clone()),
        force,
        verification: force_verification.as_ref(),
        key: audit_key.as_ref(),
        timestamp: now_unix_nanos()?,
    };
    // A process stop can interrupt compensation across SQLite and the keychain.
    // Record the attempt before touching either local key backend.
    audit.append(&mut store, "RECOVERY_RESTORE_BEGIN", "STARTED", None)?;
    let mut attempted_master = false;
    let result = store.with_atomic_write(|store| {
        let mut restored = RecoveryRestoreSummary { master: master_count, ..Default::default() };
        attempted_master = true;
        context.key_store.store_master_key(project_id, &master_key)?;
        if let Some(device) = &mut device {
            device.write()?;
            restored.device_signing_private = 1;
            restored.device_sealing_private = 1;
        }
        audit.append(store, "RECOVER", "SUCCESS", Some(&restored))?;
        Ok(restored)
    });
    let restored = match result {
        Ok(restored) => restored,
        Err(error) => {
            let mut rollback_failures = Vec::new();
            if let Some(device) = device {
                device.rollback(&mut rollback_failures);
            }
            if attempted_master {
                let rollback = previous_master.map_or_else(
                    || context.key_store.delete_master_key(project_id),
                    |previous| context.key_store.store_master_key(project_id, &previous),
                );
                if let Err(rollback) = rollback {
                    rollback_failures.push(format!("master key: {rollback}"));
                }
            }
            if rollback_failures.is_empty() {
                return Err(error);
            }
            return Err(crate::corrupt_db_error(format!(
                "{error}; recovery rollback failed: {}",
                rollback_failures.join(", ")
            )));
        }
    };
    context.master_key_cache.insert(project_id, master_key, MasterKeySource::OsKeyStore);
    writeln!(output, "recovered: master_key")?;
    if restored.device_sealing_private > 0 {
        writeln!(output, "recovered: device_private_keys=1")?;
    }
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

fn read_master_recovery_key(
    project_id: &str,
    kdf: &RecoveryKdfToml,
    envelope: &RecoveryEnvelope,
    unwrap_root: &locket_crypto::KeyBytes,
) -> Result<(Zeroizing<locket_crypto::KeyBytes>, usize), CliError> {
    let mut recovered_master = None;
    let mut count = 0;
    for entry in &envelope.entries {
        if entry.entry_kind != "master_key" {
            continue;
        }
        if entry.entry_id != project_id {
            return Err(metadata_invalid_error("recovery envelope project id mismatch"));
        }
        let plaintext = open_recovery_entry_v1(
            unwrap_root,
            &kdf.kdf_profile_id,
            &entry.entry_kind,
            &entry.entry_id,
            &entry.nonce,
            &entry.ciphertext,
        )?;
        if plaintext.len() != locket_crypto::KEY_LEN {
            return Err(CliError::Crypto(locket_crypto::CryptoError::InvalidWrappedKey));
        }
        let mut master_key = Zeroizing::new([0_u8; locket_crypto::KEY_LEN]);
        master_key.copy_from_slice(&plaintext);
        recovered_master = Some(master_key);
        count += 1;
    }
    let master_key = recovered_master.ok_or_else(|| {
        metadata_invalid_error("no master_key entries found in recovery envelope")
    })?;
    Ok((master_key, count))
}

#[derive(Default)]
struct RecoveryRestoreSummary {
    master: usize,
    device_signing_private: usize,
    device_sealing_private: usize,
}

struct DeviceRecoveryKeys {
    device_id: String,
    fingerprint: String,
    signing: zeroize::Zeroizing<locket_crypto::KeyBytes>,
    sealing: zeroize::Zeroizing<locket_crypto::KeyBytes>,
}

struct DeviceRecoveryWrite {
    keys: DeviceRecoveryKeys,
    storage: WrappedLocalFileDevicePrivateKeyStorage,
    previous: [DeviceEnvelopeSnapshot; 2],
    attempted: usize,
}

impl DeviceRecoveryWrite {
    fn new(
        context: &RuntimeContext,
        project_id: &str,
        keys: DeviceRecoveryKeys,
    ) -> Result<Self, CliError> {
        let storage = WrappedLocalFileDevicePrivateKeyStorage::new(
            crate::commands::team::device::device_private_key_root(context)?,
            project_id.to_owned(),
            context.key_store.clone(),
        );
        let previous = [
            DeviceEnvelopeSnapshot::read(storage.envelope_path(&keys.device_id)?)?,
            DeviceEnvelopeSnapshot::read(
                storage.clone().for_signing().envelope_path(&keys.fingerprint)?,
            )?,
        ];
        Ok(Self { keys, storage, previous, attempted: 0 })
    }

    fn write(&mut self) -> Result<(), CliError> {
        self.attempted = 1;
        self.storage.store(&self.keys.device_id, &self.keys.sealing)?;
        self.attempted = 2;
        self.storage.clone().for_signing().store(&self.keys.fingerprint, &self.keys.signing)?;
        Ok(())
    }

    fn rollback(self, failures: &mut Vec<String>) {
        for snapshot in self.previous.into_iter().take(self.attempted).rev() {
            if let Err(error) = snapshot.restore() {
                failures.push(format!("device private-key envelope: {error}"));
            }
        }
    }
}

struct DeviceEnvelopeSnapshot {
    path: PathBuf,
    contents: Option<Vec<u8>>,
}

impl DeviceEnvelopeSnapshot {
    fn read(path: PathBuf) -> Result<Self, CliError> {
        let contents = match fs::symlink_metadata(&path) {
            Ok(metadata) if metadata.is_file() => Some(fs::read(&path)?),
            Ok(_) => {
                return Err(metadata_invalid_error("device key envelope must be a regular file"));
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        Ok(Self { path, contents })
    }

    fn restore(self) -> Result<(), CliError> {
        if let Some(contents) = self.contents {
            write_user_only_file(&self.path, &contents)?;
        } else {
            match fs::remove_file(self.path) {
                Ok(()) => {}
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error.into()),
            }
        }
        Ok(())
    }
}

fn read_device_recovery_keys(
    store: &Store,
    project_id: &str,
    kdf: &RecoveryKdfToml,
    envelope: &RecoveryEnvelope,
    unwrap_root: &locket_crypto::KeyBytes,
) -> Result<Option<DeviceRecoveryKeys>, CliError> {
    let Some(device) = store.get_active_local_device(project_id)? else {
        return Ok(None);
    };
    let signing = open_required_device_recovery_entry(
        envelope,
        unwrap_root,
        kdf,
        DEVICE_SIGNING_PRIVATE_KEY_ENTRY_KIND,
        &device.id,
    )?;
    if signing.len() != locket_crypto::KEY_LEN {
        return Err(CliError::Crypto(locket_crypto::CryptoError::InvalidWrappedKey));
    }
    let mut signing_key = zeroize::Zeroizing::new([0_u8; locket_crypto::KEY_LEN]);
    signing_key.copy_from_slice(&signing);
    let signing_public =
        ed25519_dalek::SigningKey::from_bytes(&signing_key).verifying_key().to_bytes();
    if signing_public.as_slice() != device.signing_public_key.as_slice() {
        return Err(metadata_invalid_error("recovery envelope device signing key mismatch"));
    }

    let sealing = open_required_device_recovery_entry(
        envelope,
        unwrap_root,
        kdf,
        DEVICE_SEALING_PRIVATE_KEY_ENTRY_KIND,
        &device.id,
    )?;
    if sealing.len() != locket_crypto::KEY_LEN {
        return Err(CliError::Crypto(locket_crypto::CryptoError::InvalidWrappedKey));
    }
    let mut sealing_key = zeroize::Zeroizing::new([0_u8; locket_crypto::KEY_LEN]);
    sealing_key.copy_from_slice(&sealing);
    let derived = x25519_dalek::PublicKey::from(&x25519_dalek::StaticSecret::from(*sealing_key));
    if derived.as_bytes().as_slice() != device.sealing_public_key.as_slice() {
        return Err(metadata_invalid_error("recovery envelope device sealing key mismatch"));
    }
    Ok(Some(DeviceRecoveryKeys {
        device_id: device.id,
        fingerprint: device.fingerprint,
        signing: signing_key,
        sealing: sealing_key,
    }))
}

fn open_required_device_recovery_entry(
    envelope: &RecoveryEnvelope,
    unwrap_root: &locket_crypto::KeyBytes,
    kdf: &RecoveryKdfToml,
    entry_kind: &str,
    entry_id: &str,
) -> Result<zeroize::Zeroizing<Vec<u8>>, CliError> {
    let entry = envelope
        .entries
        .iter()
        .find(|entry| entry.entry_kind == entry_kind && entry.entry_id == entry_id)
        .ok_or_else(|| {
            typed_cli_error(
                LocketError::UnrecoverableVault,
                format!("recovery envelope is missing required {entry_kind} entry"),
            )
        })?;
    open_recovery_entry_v1(
        unwrap_root,
        &kdf.kdf_profile_id,
        &entry.entry_kind,
        &entry.entry_id,
        &entry.nonce,
        &entry.ciphertext,
    )
    .map_err(CliError::Crypto)
}

fn validate_recovery_metadata(
    project_id: &str,
    kdf: &RecoveryKdfToml,
    envelope: &RecoveryEnvelope,
) -> Result<(), CliError> {
    kdf.validate()?;
    if envelope.kdf_profile_id != kdf.kdf_profile_id {
        return Err(metadata_invalid_error("recovery envelope kdf profile mismatch"));
    }
    if !envelope
        .entries
        .iter()
        .any(|entry| entry.entry_kind == "master_key" && entry.entry_id == project_id)
    {
        return Err(metadata_invalid_error(
            "recovery envelope does not contain this project master key",
        ));
    }
    Ok(())
}

fn rewrap_recovery_entries(
    old_envelope: &RecoveryEnvelope,
    old_kdf_profile_id: &str,
    old_root: &locket_crypto::KeyBytes,
    new_kdf: &RecoveryKdfToml,
    new_root: &locket_crypto::KeyBytes,
) -> Result<Vec<RecoveryEnvelopeEntry>, CliError> {
    let mut entries = Vec::with_capacity(old_envelope.entries.len());
    for entry in &old_envelope.entries {
        // Retired automation keys cannot grant access and need not be opened.
        if entry.entry_kind == "automation_client_private_key"
            || entry.entry_kind.starts_with("automation_client_private_key:")
        {
            continue;
        }
        let plaintext = open_recovery_entry_v1(
            old_root,
            old_kdf_profile_id,
            &entry.entry_kind,
            &entry.entry_id,
            &entry.nonce,
            &entry.ciphertext,
        )?;
        entries.push(seal_recovery_envelope_entry(
            new_root,
            &new_kdf.kdf_profile_id,
            &entry.entry_kind,
            &entry.entry_id,
            &plaintext,
        )?);
    }
    Ok(entries)
}

pub fn replace_device_recovery_entries(
    context: &RuntimeContext,
    resolved: &ResolvedProject,
    new_kdf: &RecoveryKdfToml,
    new_root: &locket_crypto::KeyBytes,
    entries: &mut Vec<RecoveryEnvelopeEntry>,
) -> Result<(), CliError> {
    entries.retain(|entry| {
        !matches!(
            entry.entry_kind.as_str(),
            DEVICE_SIGNING_PRIVATE_KEY_ENTRY_KIND | DEVICE_SEALING_PRIVATE_KEY_ENTRY_KIND
        )
    });
    let project_id = resolved.config.project_id.as_str();
    let store = open_store(context)?;
    let Some(device) = store.get_active_local_device(project_id)? else {
        return Ok(());
    };
    if device.revoked_at.is_some() {
        return Ok(());
    }
    let signing_private_key = zeroize::Zeroizing::new(
        crate::commands::team::device::load_device_signing_key(context, &device)?.to_bytes(),
    );
    let storage =
        crate::commands::team::device::build_device_private_key_storage(context, project_id)?;
    let sealing_private_key = storage.load(&device.id)?;
    entries.push(seal_recovery_envelope_entry(
        new_root,
        &new_kdf.kdf_profile_id,
        DEVICE_SIGNING_PRIVATE_KEY_ENTRY_KIND,
        &device.id,
        signing_private_key.as_ref(),
    )?);
    entries.push(seal_recovery_envelope_entry(
        new_root,
        &new_kdf.kdf_profile_id,
        DEVICE_SEALING_PRIVATE_KEY_ENTRY_KIND,
        &device.id,
        sealing_private_key.as_ref(),
    )?);
    Ok(())
}

pub fn recovery_dir(resolved: &ResolvedProject) -> PathBuf {
    resolved.root.join(".locket").join("recovery")
}

fn display_recovery_code(
    context: &RuntimeContext,
    output: &mut impl Write,
    project_name: &str,
    code_bytes: &[u8; locket_crypto::RECOVERY_CODE_BYTES],
) -> Result<(), CliError> {
    let code = formatted_recovery_code(code_bytes)?;
    writeln!(output, "recovery_code (shown once, store securely):")?;
    writeln!(output, "{code}")?;
    writeln!(output, "warning: terminal scrollback may retain this code")?;
    writeln!(output, "type project name '{project_name}' after recording the recovery code")?;
    output.flush()?;
    let confirmation = context.confirmation_reader.read_confirmation("recovery rotate code")?;
    if confirmation.trim_end_matches(['\r', '\n']) != project_name {
        return Err(crate::confirmation_failed_error("confirmation did not match project name"));
    }
    if io::stdout().is_terminal() {
        let _ = io::stdout().write_all(b"\x1b[2J\x1b[H");
    }
    writeln!(output, "metadata_only: yes")?;
    Ok(())
}

fn write_recovery_rotate_audit(
    context: &RuntimeContext,
    store: &mut Store,
    resolved: &ResolvedProject,
    kdf_profile_id: &str,
    timestamp: i64,
    user_verification: UserVerificationAudit,
    reseal: bool,
) -> Result<(), CliError> {
    let audit_key =
        load_project_key(context, store, resolved.config.project_id.as_str(), KeyPurpose::Audit)?;
    let device_id = store
        .get_active_local_device(resolved.config.project_id.as_str())?
        .map_or_else(|| "unknown".to_owned(), |d| d.id);
    let metadata = json!({
        "schema_version": 1,
        "action": "RECOVERY_ROTATE",
        "status": "SUCCESS",
        "command": "recovery rotate",
        "kdf_profile_id": kdf_profile_id,
        "device_id": device_id,
        "user_verification": user_verification,
        "reseal": reseal,
    });
    let audit = AuditWrite {
        project_id: resolved.config.project_id.as_str(),
        profile_id: None,
        action: "RECOVERY_ROTATE",
        status: "SUCCESS",
        secret_name: None,
        command: Some("recovery rotate"),
        metadata_json: &metadata,
        timestamp,
    };
    store.append_audit(audit_key.as_ref(), &audit)?;
    Ok(())
}

struct RestoreAudit<'a> {
    project_id: &'a str,
    kdf_profile_id: &'a str,
    checksum: String,
    device_id: String,
    force: bool,
    verification: Option<&'a UserVerificationAudit>,
    key: &'a [u8],
    timestamp: i64,
}

impl RestoreAudit<'_> {
    fn append(
        &self,
        store: &mut Store,
        action: &str,
        status: &str,
        restored: Option<&RecoveryRestoreSummary>,
    ) -> Result<(), CliError> {
        let mut metadata = json!({
            "schema_version": 1,
            "action": action,
            "status": status,
            "command": "recover",
            "project_id": self.project_id,
            "kdf_profile_id": self.kdf_profile_id,
            "envelope_checksum_sha256": self.checksum,
            "force": self.force,
            "device_id": self.device_id,
        });
        if let Some(user_verification) = self.verification {
            metadata["user_verification"] = serde_json::to_value(user_verification)?;
            metadata["intact_keychain_override"] = json!(true);
        }
        if let Some(restored) = restored {
            let mut kinds = vec!["master_key"];
            if restored.device_sealing_private > 0 {
                kinds.extend([
                    DEVICE_SIGNING_PRIVATE_KEY_ENTRY_KIND,
                    DEVICE_SEALING_PRIVATE_KEY_ENTRY_KIND,
                ]);
            }
            metadata["restored_entry_kinds"] = json!(kinds);
            metadata["restored_entry_counts"] = json!({
                "master_key": restored.master,
                "device_signing_private_key": restored.device_signing_private,
                "device_sealing_private_key": restored.device_sealing_private,
            });
        }
        store.append_audit(
            self.key,
            &AuditWrite {
                project_id: self.project_id,
                profile_id: None,
                action,
                status,
                secret_name: None,
                command: Some("recover"),
                metadata_json: &metadata,
                timestamp: self.timestamp,
            },
        )?;
        Ok(())
    }
}
