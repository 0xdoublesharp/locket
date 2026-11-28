//! Master-key store trait and OS keyring / in-memory implementations.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use data_encoding::BASE64URL_NOPAD;
use keyring_core::Entry;
use locket_crypto::{
    KEY_LEN, KeyBytes, NONCE_LEN, WrappedKeyMaterial, append_canonical_field, append_u16_le,
    generate_key, unwrap_key_material_v1, wrap_key_material_v1,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::LocketInstance;
use crate::error::PlatformError;
use crate::storage::fs_helpers::write_user_only_file;

const MASTER_KEY_ACCOUNT_PREFIX: &str = "master:";
const ROOT_KEK_ACCOUNT: &str = "root:local-v1";
const ROOT_WRAP_AAD_PREFIX: &[u8] = b"locket-root-master-wrap-v1";
const ROOT_WRAP_SCHEMA_V1: u16 = 1;
const WRAPPED_MASTER_KEYS_FILE: &str = "master-keys.v1.json";

static WRAPPED_KEYS_FILE_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

enum RootKekScope {
    Inactive,
    Empty,
    Cached(Zeroizing<KeyBytes>),
}

thread_local! {
    static SCOPED_ROOT_KEK: RefCell<RootKekScope> = const { RefCell::new(RootKekScope::Inactive) };
}

/// Executes `operation` while caching the single OS Keychain root wrapping key
/// (`root:local-v1`) on the current thread, then unconditionally zeroizes and
/// clears the cached key on return or panic.
///
/// This collapses multi-project batch operations (`UnlockBatch`, `policy refresh --all`)
/// to a single OS Keychain read without persisting the root wrapping key across
/// idle or lock boundaries.
pub fn with_cached_root_kek<T>(operation: impl FnOnce() -> T) -> T {
    struct ScopeReset(RootKekScope);
    impl Drop for ScopeReset {
        fn drop(&mut self) {
            let previous = std::mem::replace(&mut self.0, RootKekScope::Inactive);
            SCOPED_ROOT_KEK.with(|slot| {
                *slot.borrow_mut() = previous;
            });
        }
    }

    let previous = SCOPED_ROOT_KEK.with(|slot| {
        let mut guard = slot.borrow_mut();
        std::mem::replace(&mut *guard, RootKekScope::Empty)
    });
    let _reset = ScopeReset(previous);
    operation()
}

fn root_wrap_aad_v1(project_id: &str) -> Result<Vec<u8>, PlatformError> {
    let mut aad = Vec::with_capacity(ROOT_WRAP_AAD_PREFIX.len() + 2 + project_id.len() + 32);
    aad.extend_from_slice(ROOT_WRAP_AAD_PREFIX);
    append_u16_le(&mut aad, ROOT_WRAP_SCHEMA_V1);
    append_canonical_field(&mut aad, "project_id", project_id)
        .map_err(|_| PlatformError::InvalidMasterKey)?;
    Ok(aad)
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct WrappedMasterKeyFile {
    schema_version: u16,
    entries: BTreeMap<String, WrappedMasterKeyRecord>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct WrappedMasterKeyRecord {
    nonce: String,
    ciphertext: String,
}

fn wrapped_keys_file_path() -> Option<PathBuf> {
    if let Some(override_path) = std::env::var_os("LOCKET_WRAPPED_KEYS_FILE")
        && !override_path.is_empty()
    {
        return Some(PathBuf::from(override_path));
    }
    let dirs = LocketInstance::current().project_dirs()?;
    Some(dirs.data_local_dir().join(WRAPPED_MASTER_KEYS_FILE))
}

fn read_wrapped_file(path: &Path) -> Result<WrappedMasterKeyFile, PlatformError> {
    match fs::read(path) {
        Ok(bytes) => {
            let parsed: WrappedMasterKeyFile =
                serde_json::from_slice(&bytes).map_err(|_| PlatformError::InvalidMasterKey)?;
            if parsed.schema_version != ROOT_WRAP_SCHEMA_V1 {
                return Err(PlatformError::InvalidMasterKey);
            }
            Ok(parsed)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(WrappedMasterKeyFile {
            schema_version: ROOT_WRAP_SCHEMA_V1,
            entries: BTreeMap::new(),
        }),
        Err(error) => Err(PlatformError::Io(error)),
    }
}

fn write_wrapped_file(path: &Path, doc: &WrappedMasterKeyFile) -> Result<(), PlatformError> {
    let bytes = serde_json::to_vec_pretty(doc).map_err(|_| PlatformError::InvalidMasterKey)?;
    write_user_only_file(path, &bytes)
}

fn wrap_project_key(
    root_kek: &KeyBytes,
    project_id: &str,
    master_key: &KeyBytes,
) -> Result<WrappedMasterKeyRecord, PlatformError> {
    let aad = root_wrap_aad_v1(project_id)?;
    let wrapped = wrap_key_material_v1(root_kek, master_key, &aad)
        .map_err(|_| PlatformError::InvalidMasterKey)?;
    Ok(WrappedMasterKeyRecord {
        nonce: BASE64URL_NOPAD.encode(&wrapped.nonce),
        ciphertext: BASE64URL_NOPAD.encode(&wrapped.ciphertext),
    })
}

fn unwrap_project_key(
    root_kek: &KeyBytes,
    project_id: &str,
    record: &WrappedMasterKeyRecord,
) -> Result<Zeroizing<KeyBytes>, PlatformError> {
    let nonce_bytes = BASE64URL_NOPAD
        .decode(record.nonce.as_bytes())
        .map_err(|_| PlatformError::InvalidMasterKey)?;
    if nonce_bytes.len() != NONCE_LEN {
        return Err(PlatformError::InvalidMasterKey);
    }
    let mut nonce = [0_u8; NONCE_LEN];
    nonce.copy_from_slice(&nonce_bytes);
    let ciphertext = BASE64URL_NOPAD
        .decode(record.ciphertext.as_bytes())
        .map_err(|_| PlatformError::InvalidMasterKey)?;
    let aad = root_wrap_aad_v1(project_id)?;
    unwrap_key_material_v1(root_kek, &WrappedKeyMaterial { ciphertext, nonce }, &aad)
        .map_err(|_| PlatformError::InvalidMasterKey)
}

/// Testable single-root wrapped master-key store backed by an arbitrary root KEK
/// loader/creator, a `master-keys.v1.json` file, and an optional legacy fallback.
pub struct WrappedMasterKeyStore<R, L> {
    file_path: PathBuf,
    root_store: R,
    legacy_store: L,
}

impl<R: MasterKeyStore, L: MasterKeyStore> WrappedMasterKeyStore<R, L> {
    /// Creates a wrapped master-key store at `file_path` using `root_store` for
    /// the single `"root:local-v1"` key and `legacy_store` for pre-0.3.18 fallback.
    #[must_use]
    pub const fn new(file_path: PathBuf, root_store: R, legacy_store: L) -> Self {
        Self { file_path, root_store, legacy_store }
    }

    fn load_root_kek(&self) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        let cached = SCOPED_ROOT_KEK.with(|slot| match &*slot.borrow() {
            RootKekScope::Cached(kek) => Some(kek.clone()),
            RootKekScope::Inactive | RootKekScope::Empty => None,
        });
        if let Some(cached) = cached {
            return Ok(cached);
        }
        let kek = self.root_store.load_master_key(ROOT_KEK_ACCOUNT)?;
        SCOPED_ROOT_KEK.with(|slot| {
            let mut guard = slot.borrow_mut();
            if !matches!(*guard, RootKekScope::Inactive) {
                *guard = RootKekScope::Cached(kek.clone());
            }
        });
        Ok(kek)
    }

    fn load_or_create_root_kek(&self) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        match self.load_root_kek() {
            Ok(kek) => Ok(kek),
            Err(PlatformError::MasterKeyNotFound) => {
                let fresh = generate_key().map_err(|_| PlatformError::InvalidMasterKey)?;
                self.root_store.store_master_key(ROOT_KEK_ACCOUNT, &fresh)?;
                SCOPED_ROOT_KEK.with(|slot| {
                    let mut guard = slot.borrow_mut();
                    if !matches!(*guard, RootKekScope::Inactive) {
                        *guard = RootKekScope::Cached(fresh.clone());
                    }
                });
                Ok(fresh)
            }
            Err(error) => Err(error),
        }
    }

    fn save_wrapped_entry(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError> {
        let kek = self.load_or_create_root_kek()?;
        let record = wrap_project_key(&kek, project_id, master_key)?;
        let _guard = WRAPPED_KEYS_FILE_LOCK
            .get_or_init(|| Mutex::new(()))
            .lock()
            .map_err(|_| PlatformError::MemoryPoisoned)?;
        let mut doc = read_wrapped_file(&self.file_path)?;
        doc.entries.insert(project_id.to_owned(), record);
        write_wrapped_file(&self.file_path, &doc)
    }

    /// Verifies each wrapped entry in `master-keys.v1.json` can unwrap under
    /// `root:local-v1`, then deletes its legacy per-project Keychain item
    /// (or lists verified candidates without deleting when `dry_run` is `true`).
    ///
    /// Never deletes a legacy entry unless the wrapped copy unwraps cleanly.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if the wrapped key file or `root:local-v1`
    /// cannot be read.
    pub fn prune_verified_legacy_keys(
        &self,
        dry_run: bool,
    ) -> Result<LegacyKeyPruneReport, PlatformError> {
        let doc = {
            let _guard = WRAPPED_KEYS_FILE_LOCK
                .get_or_init(|| Mutex::new(()))
                .lock()
                .map_err(|_| PlatformError::MemoryPoisoned)?;
            read_wrapped_file(&self.file_path)?
        };
        if doc.entries.is_empty() {
            return Ok(LegacyKeyPruneReport::default());
        }
        with_cached_root_kek(|| {
            let kek = self.load_root_kek()?;
            let mut report = LegacyKeyPruneReport { dry_run, ..LegacyKeyPruneReport::default() };
            for (project_id, record) in &doc.entries {
                if unwrap_project_key(&kek, project_id, record).is_err() {
                    report.failed += 1;
                    continue;
                }
                report.verified_wrapped += 1;
                report.verified_project_ids.push(project_id.clone());
                if dry_run {
                    continue;
                }
                match self.legacy_store.delete_master_key(project_id) {
                    Ok(()) => report.pruned_legacy += 1,
                    Err(PlatformError::MasterKeyNotFound) => report.already_absent += 1,
                    Err(_) => report.failed += 1,
                }
            }
            Ok(report)
        })
    }
}

/// Summary returned by [`prune_verified_legacy_master_keys`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LegacyKeyPruneReport {
    /// Whether this run only verified wrapped entries without deleting legacy items.
    pub dry_run: bool,
    /// Wrapped project keys verified to unwrap under `root:local-v1`.
    pub verified_wrapped: usize,
    /// Project IDs verified under `root:local-v1` (candidates for legacy removal).
    pub verified_project_ids: Vec<String>,
    /// Legacy `master:<project_id>` Keychain entries deleted after verification.
    pub pruned_legacy: usize,
    /// Verified projects whose legacy Keychain entry was already absent.
    pub already_absent: usize,
    /// Entries skipped because verification or legacy deletion failed.
    pub failed: usize,
}

/// Counts wrapped project master keys currently stored in `master-keys.v1.json`.
///
/// # Errors
///
/// Returns [`PlatformError`] when `master-keys.v1.json` exists but cannot be
/// parsed.
pub fn wrapped_master_key_count() -> Result<usize, PlatformError> {
    let Some(path) = wrapped_keys_file_path() else {
        return Ok(0);
    };
    let _guard = WRAPPED_KEYS_FILE_LOCK
        .get_or_init(|| Mutex::new(()))
        .lock()
        .map_err(|_| PlatformError::MemoryPoisoned)?;
    Ok(read_wrapped_file(&path)?.entries.len())
}

/// Verifies every wrapped project master key in `master-keys.v1.json` unwraps
/// under `root:local-v1`, then deletes its legacy per-project OS Keychain item
/// unless `dry_run` is `true`.
///
/// # Errors
///
/// Returns [`PlatformError`] when `master-keys.v1.json` or `root:local-v1`
/// cannot be accessed.
pub fn prune_verified_legacy_master_keys(
    dry_run: bool,
) -> Result<LegacyKeyPruneReport, PlatformError> {
    let Some(path) = wrapped_keys_file_path() else {
        return Ok(LegacyKeyPruneReport { dry_run, ..LegacyKeyPruneReport::default() });
    };
    let store = WrappedMasterKeyStore::new(
        path,
        RawKeyringStore { root_mode: true },
        RawKeyringStore { root_mode: false },
    );
    store.prune_verified_legacy_keys(dry_run)
}

impl<R: MasterKeyStore, L: MasterKeyStore> MasterKeyStore for WrappedMasterKeyStore<R, L> {
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError> {
        self.save_wrapped_entry(project_id, master_key)
    }

    fn load_master_key(&self, project_id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        let maybe_record = {
            let _guard = WRAPPED_KEYS_FILE_LOCK
                .get_or_init(|| Mutex::new(()))
                .lock()
                .map_err(|_| PlatformError::MemoryPoisoned)?;
            read_wrapped_file(&self.file_path)?.entries.remove(project_id)
        };
        if let Some(record) = maybe_record {
            let kek = self.load_root_kek()?;
            return unwrap_project_key(&kek, project_id, &record);
        }
        // Fallback for legacy pre-0.3.18 per-project Keychain items: load once and
        // auto-migrate a wrapped copy under `root:local-v1` (keeping the legacy item intact).
        let legacy_key = self.legacy_store.load_master_key(project_id)?;
        let _ignored = self.save_wrapped_entry(project_id, &legacy_key);
        Ok(legacy_key)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        let mut deleted_any = false;
        {
            let _guard = WRAPPED_KEYS_FILE_LOCK
                .get_or_init(|| Mutex::new(()))
                .lock()
                .map_err(|_| PlatformError::MemoryPoisoned)?;
            let mut doc = read_wrapped_file(&self.file_path)?;
            if doc.entries.remove(project_id).is_some() {
                write_wrapped_file(&self.file_path, &doc)?;
                deleted_any = true;
            }
        }
        match self.legacy_store.delete_master_key(project_id) {
            Ok(()) => Ok(()),
            Err(_) if deleted_any => Ok(()),
            Err(error) => Err(error),
        }
    }
}

struct RawKeyringStore {
    root_mode: bool,
}

impl RawKeyringStore {
    fn entry_for(&self, id: &str) -> Result<Entry, PlatformError> {
        if self.root_mode {
            Entry::new(LocketInstance::current().keyring_service(), id)
                .map_err(PlatformError::Keyring)
        } else {
            master_key_entry(id)
        }
    }
}

impl MasterKeyStore for RawKeyringStore {
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError> {
        let prompts_disabled = crate::keyring_prompts_disabled();
        let write = || {
            let entry = self.entry_for(project_id)?;
            entry
                .set_password(&encode_key(master_key))
                .map_err(|err| map_keyring_write_error(err, prompts_disabled))
        };
        if prompts_disabled { crate::without_keyring_user_interaction(write) } else { write() }
    }

    fn load_master_key(&self, project_id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        let prompts_disabled = crate::keyring_prompts_disabled();
        let read = || {
            let entry = self.entry_for(project_id)?;
            let encoded = Zeroizing::new(
                entry
                    .get_secret()
                    .map_err(|err| map_keyring_get_error_with_mode(err, prompts_disabled))?,
            );
            drop(entry);
            decode_key(&encoded)
        };
        if prompts_disabled { crate::without_keyring_user_interaction(read) } else { read() }
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        let prompts_disabled = crate::keyring_prompts_disabled();
        let delete = || {
            let entry = self.entry_for(project_id)?;
            entry.delete_credential().map_err(|err| map_keyring_write_error(err, prompts_disabled))
        };
        if prompts_disabled { crate::without_keyring_user_interaction(delete) } else { delete() }
    }
}

/// Interface for local master-key storage.
pub trait MasterKeyStore {
    /// Stores a master key for `project_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when the platform storage backend rejects the
    /// write.
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError>;

    /// Loads a master key for `project_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::MasterKeyNotFound`] when no key exists and
    /// [`PlatformError`] for backend failures or invalid key material.
    fn load_master_key(&self, project_id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError>;

    /// Deletes a master key for `project_id`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when the backend rejects deletion.
    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError>;
}

/// OS keychain-backed master-key store.
///
/// Uses a single `"root:local-v1"` Keychain wrapping key and `0600` local
/// wrapped project keys, with seamless fallback and auto-migration for legacy
/// per-project Keychain items.
#[derive(Debug, Clone, Copy, Default)]
pub struct KeyringMasterKeyStore;

impl MasterKeyStore for KeyringMasterKeyStore {
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError> {
        if let Some(path) = wrapped_keys_file_path() {
            let store = WrappedMasterKeyStore::new(
                path,
                RawKeyringStore { root_mode: true },
                RawKeyringStore { root_mode: false },
            );
            return store.store_master_key(project_id, master_key);
        }
        RawKeyringStore { root_mode: false }.store_master_key(project_id, master_key)
    }

    fn load_master_key(&self, project_id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        if let Some(path) = wrapped_keys_file_path() {
            let store = WrappedMasterKeyStore::new(
                path,
                RawKeyringStore { root_mode: true },
                RawKeyringStore { root_mode: false },
            );
            return store.load_master_key(project_id);
        }
        RawKeyringStore { root_mode: false }.load_master_key(project_id)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        if let Some(path) = wrapped_keys_file_path() {
            let store = WrappedMasterKeyStore::new(
                path,
                RawKeyringStore { root_mode: true },
                RawKeyringStore { root_mode: false },
            );
            return store.delete_master_key(project_id);
        }
        RawKeyringStore { root_mode: false }.delete_master_key(project_id)
    }
}

/// In-memory master-key store for short-lived operations and deterministic tests.
#[derive(Default)]
pub struct MemoryMasterKeyStore {
    key: Mutex<Option<(String, Zeroizing<KeyBytes>)>>,
}

impl std::fmt::Debug for MemoryMasterKeyStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("MemoryMasterKeyStore").finish_non_exhaustive()
    }
}
impl MasterKeyStore for MemoryMasterKeyStore {
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError> {
        *self.key.lock().map_err(|_| PlatformError::MemoryPoisoned)? =
            Some((project_id.to_owned(), Zeroizing::new(*master_key)));
        Ok(())
    }

    fn load_master_key(&self, project_id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        let guard = self.key.lock().map_err(|_| PlatformError::MemoryPoisoned)?;
        let loaded = guard
            .as_ref()
            .filter(|(stored_project_id, _)| stored_project_id == project_id)
            .map(|(_, key)| key.clone());
        drop(guard);
        loaded.ok_or(PlatformError::MasterKeyNotFound)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        let mut guard = self.key.lock().map_err(|_| PlatformError::MemoryPoisoned)?;
        if guard.as_ref().is_some_and(|(stored_project_id, _)| stored_project_id == project_id) {
            *guard = None;
        }
        drop(guard);
        Ok(())
    }
}

/// Deterministic master-key store mock with per-operation failure injection.
#[derive(Debug, Default)]
pub struct MockMasterKeyStore {
    store: MemoryMasterKeyStore,
    failures: Mutex<MockMasterKeyStoreFailures>,
}

/// Failure mode returned by [`MockMasterKeyStore`] operations.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MockMasterKeyStoreFailure {
    /// Return [`PlatformError::MasterKeyNotFound`].
    MasterKeyNotFound,
    /// Return [`PlatformError::InvalidMasterKey`].
    InvalidMasterKey,
    /// Return [`PlatformError::MemoryPoisoned`].
    MemoryPoisoned,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct MockMasterKeyStoreFailures {
    store: Option<MockMasterKeyStoreFailure>,
    load: Option<MockMasterKeyStoreFailure>,
    delete: Option<MockMasterKeyStoreFailure>,
}

impl MockMasterKeyStoreFailure {
    const fn into_platform_error(self) -> PlatformError {
        match self {
            Self::MasterKeyNotFound => PlatformError::MasterKeyNotFound,
            Self::InvalidMasterKey => PlatformError::InvalidMasterKey,
            Self::MemoryPoisoned => PlatformError::MemoryPoisoned,
        }
    }
}

impl MockMasterKeyStore {
    /// Configures the next and future store operations to return `failure`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::MemoryPoisoned`] if the mock's failure state is poisoned.
    pub fn set_store_failure(
        &self,
        failure: Option<MockMasterKeyStoreFailure>,
    ) -> Result<(), PlatformError> {
        self.failures.lock().map_err(|_| PlatformError::MemoryPoisoned)?.store = failure;
        Ok(())
    }

    /// Configures the next and future load operations to return `failure`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::MemoryPoisoned`] if the mock's failure state is poisoned.
    pub fn set_load_failure(
        &self,
        failure: Option<MockMasterKeyStoreFailure>,
    ) -> Result<(), PlatformError> {
        self.failures.lock().map_err(|_| PlatformError::MemoryPoisoned)?.load = failure;
        Ok(())
    }

    /// Configures the next and future delete operations to return `failure`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::MemoryPoisoned`] if the mock's failure state is poisoned.
    pub fn set_delete_failure(
        &self,
        failure: Option<MockMasterKeyStoreFailure>,
    ) -> Result<(), PlatformError> {
        self.failures.lock().map_err(|_| PlatformError::MemoryPoisoned)?.delete = failure;
        Ok(())
    }

    fn configured_failure(
        &self,
        operation: impl FnOnce(&MockMasterKeyStoreFailures) -> Option<MockMasterKeyStoreFailure>,
    ) -> Result<Option<PlatformError>, PlatformError> {
        let failures = self.failures.lock().map_err(|_| PlatformError::MemoryPoisoned)?;
        Ok(operation(&failures).map(MockMasterKeyStoreFailure::into_platform_error))
    }
}

impl MasterKeyStore for MockMasterKeyStore {
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError> {
        if let Some(error) = self.configured_failure(|failures| failures.store)? {
            return Err(error);
        }
        self.store.store_master_key(project_id, master_key)
    }

    fn load_master_key(&self, project_id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        if let Some(error) = self.configured_failure(|failures| failures.load)? {
            return Err(error);
        }
        self.store.load_master_key(project_id)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        if let Some(error) = self.configured_failure(|failures| failures.delete)? {
            return Err(error);
        }
        self.store.delete_master_key(project_id)
    }
}

pub fn master_key_entry(project_id: &str) -> Result<Entry, PlatformError> {
    Entry::new(LocketInstance::current().keyring_service(), &master_key_account(project_id))
        .map_err(PlatformError::Keyring)
}

pub fn master_key_account(project_id: &str) -> String {
    format!("{MASTER_KEY_ACCOUNT_PREFIX}{project_id}")
}

pub fn encode_key(key: &KeyBytes) -> Zeroizing<String> {
    Zeroizing::new(BASE64URL_NOPAD.encode(key))
}

pub fn decode_key(encoded: &[u8]) -> Result<Zeroizing<KeyBytes>, PlatformError> {
    if encoded.len() != BASE64URL_NOPAD.encode_len(KEY_LEN) {
        return Err(PlatformError::InvalidMasterKey);
    }

    let mut key = Zeroizing::new([0_u8; KEY_LEN]);
    BASE64URL_NOPAD.decode_mut(encoded, &mut *key).map_err(|_| PlatformError::InvalidMasterKey)?;
    Ok(key)
}

pub fn is_keyring_interaction_error(message: &str, prompts_disabled: bool) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("interaction is not allowed")
        || lower.contains("interaction not allowed")
        || lower.contains("user canceled")
        || lower.contains("user cancelled")
        || lower.contains("-25308")
        || lower.contains("-128")
        || (prompts_disabled
            && (lower.contains("user name or passphrase")
                || lower.contains("not correct")
                || lower.contains("-25293")
                || lower.contains("authorization")
                || lower.contains("keychain")
                || lower.contains("locked")))
}

pub fn map_keyring_get_error_with_mode(
    error: keyring_core::Error,
    prompts_disabled: bool,
) -> PlatformError {
    match error {
        keyring_core::Error::NoEntry => PlatformError::MasterKeyNotFound,
        other if is_keyring_interaction_error(&other.to_string(), prompts_disabled) => {
            PlatformError::KeyringInteractionRequired
        }
        other => PlatformError::Keyring(other),
    }
}

pub fn map_keyring_write_error(
    error: keyring_core::Error,
    prompts_disabled: bool,
) -> PlatformError {
    if is_keyring_interaction_error(&error.to_string(), prompts_disabled) {
        PlatformError::KeyringInteractionRequired
    } else {
        PlatformError::Keyring(error)
    }
}
