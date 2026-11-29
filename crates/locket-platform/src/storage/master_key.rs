//! Master-key store trait and OS keyring / in-memory implementations.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock, PoisonError};

use data_encoding::BASE64URL_NOPAD;
use keyring_core::Entry;
use locket_crypto::{
    KEY_LEN, KeyBytes, NONCE_LEN, WrappedKeyMaterial, append_canonical_field, append_u16_le,
    generate_key, legacy_master_key_fingerprint_v1, unwrap_key_material_v1,
    verify_legacy_master_key_fingerprint_v1, wrap_key_material_v1,
};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::LocketInstance;
use crate::error::PlatformError;
use crate::storage::fs_helpers::{open_lock_file, secure_directory, write_user_only_file};
use crate::storage::keychain_access::{
    CountingKeychainStore, KeychainItem, record_keychain_access,
};
use crate::storage::legacy_keychain_items::{
    KeychainAccountLister, LegacyKeychainInventory, NativeKeychainAccountLister,
    legacy_keychain_inventory,
};

const MASTER_KEY_ACCOUNT_PREFIX: &str = "master:";
const ROOT_KEK_ACCOUNT: &str = "root:local-v1";
const ROOT_WRAP_AAD_PREFIX: &[u8] = b"locket-root-master-wrap-v1";
const ROOT_WRAP_SCHEMA_V1: u16 = 1;
/// File name of the wrapped project master keys, stored beside `store.db`.
pub const WRAPPED_MASTER_KEYS_FILE: &str = "master-keys.v1.json";
/// File name of the advisory lock that serializes every writer of
/// [`WRAPPED_MASTER_KEYS_FILE`] across processes, stored beside it.
pub const WRAPPED_MASTER_KEYS_LOCK_FILE: &str = "master-keys.v1.lock";
/// Name of the single OS Keychain item that wraps every local project master key.
pub const ROOT_KEK_ITEM: &str = ROOT_KEK_ACCOUNT;
/// File name of the instance-wide lock every Locket home of this instance
/// takes around creating [`ROOT_KEK_ITEM`], in [`crate::instance_lock_dir`].
pub const ROOT_KEK_LOCK_FILE: &str = "root-local-v1.lock";

/// Serializes threads of this process before they take the file lock. `flock`
/// already excludes separate handles in one process, but some filesystems
/// (NFS) emulate it with per-process `fcntl` locks that do not.
static WRAPPED_KEYS_THREAD_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Serializes threads of this process before they take the instance-wide
/// root creation lock. Separate from [`WRAPPED_KEYS_THREAD_LOCK`], which the
/// thread already holds when it takes this one.
static ROOT_CREATION_THREAD_LOCK: OnceLock<Mutex<()>> = OnceLock::new();

/// Exclusive hold on a lock file plus an in-process mutex. Field order is
/// drop order: close (and unlock) the file, then release the mutex.
struct HeldFileLock {
    _file: fs::File,
    _thread: MutexGuard<'static, ()>,
}

impl HeldFileLock {
    /// Blocks until this process holds `thread` and the lock file at
    /// `lock_path`.
    fn acquire(
        thread: &'static OnceLock<Mutex<()>>,
        lock_path: &Path,
    ) -> Result<Self, PlatformError> {
        // The mutex guards no data, so a panic elsewhere leaves nothing to repair.
        let thread =
            thread.get_or_init(|| Mutex::new(())).lock().unwrap_or_else(PoisonError::into_inner);
        let file = open_lock_file(lock_path)?;
        retry_interrupted(|| file.lock())?;
        Ok(Self { _file: file, _thread: thread })
    }
}

/// Exclusive hold on a wrapped-key file's sibling lock file, plus the
/// in-process mutex. Not re-entrant: helpers that need the lock take
/// `&WrappedKeysLock` as proof instead of acquiring it again.
struct WrappedKeysLock {
    _held: HeldFileLock,
}

impl WrappedKeysLock {
    /// Blocks until this process holds the lock file at `lock_path`.
    fn acquire(lock_path: &Path) -> Result<Self, PlatformError> {
        HeldFileLock::acquire(&WRAPPED_KEYS_THREAD_LOCK, lock_path).map(|held| Self { _held: held })
    }
}

/// Takes the instance-wide root creation lock at `lock_path`, creating its
/// directory (owner-only) when it does not exist yet. Always taken after a
/// home's [`WrappedKeysLock`], never before, so two homes cannot deadlock.
fn acquire_root_creation_lock(lock_path: &Path) -> Result<HeldFileLock, PlatformError> {
    if let Some(directory) = lock_path.parent()
        && !directory.as_os_str().is_empty()
        && !directory.exists()
    {
        secure_directory(directory)?;
    }
    HeldFileLock::acquire(&ROOT_CREATION_THREAD_LOCK, lock_path)
}

/// Runs `operation` until it returns anything other than
/// [`io::ErrorKind::Interrupted`]; a blocking lock wait can be cut short by a
/// signal.
fn retry_interrupted(mut operation: impl FnMut() -> io::Result<()>) -> io::Result<()> {
    loop {
        match operation() {
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            result => return result,
        }
    }
}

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
    /// Set when the key was wrapped from the project's legacy
    /// `master:<project_id>` Keychain item. Fresh keys are never marked.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    migrated_from_legacy: bool,
    /// [`legacy_master_key_fingerprint_v1`] of the legacy key, under the root.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    legacy_fingerprint: Option<String>,
}

/// Where a wrapped key came from. Only a key wrapped from the project's
/// legacy item lets prune delete that item.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum KeyProvenance {
    /// A key Locket generated or restored (`store_master_key`).
    Fresh,
    /// A key read from the legacy `master:<project_id>` item.
    Legacy,
}

fn parse_wrapped_file(bytes: &[u8]) -> Result<WrappedMasterKeyFile, PlatformError> {
    let parsed: WrappedMasterKeyFile =
        serde_json::from_slice(bytes).map_err(|_| PlatformError::InvalidMasterKey)?;
    if parsed.schema_version != ROOT_WRAP_SCHEMA_V1 {
        return Err(PlatformError::InvalidMasterKey);
    }
    Ok(parsed)
}

fn read_wrapped_file(path: &Path) -> Result<WrappedMasterKeyFile, PlatformError> {
    match fs::read(path) {
        Ok(bytes) => parse_wrapped_file(&bytes),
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
    provenance: KeyProvenance,
) -> Result<WrappedMasterKeyRecord, PlatformError> {
    let aad = root_wrap_aad_v1(project_id)?;
    let wrapped = wrap_key_material_v1(root_kek, master_key, &aad)
        .map_err(|_| PlatformError::InvalidMasterKey)?;
    let legacy_fingerprint = match provenance {
        KeyProvenance::Fresh => None,
        KeyProvenance::Legacy => Some(
            BASE64URL_NOPAD.encode(
                &legacy_master_key_fingerprint_v1(root_kek, project_id, master_key)
                    .map_err(|_| PlatformError::InvalidMasterKey)?,
            ),
        ),
    };
    Ok(WrappedMasterKeyRecord {
        nonce: BASE64URL_NOPAD.encode(&wrapped.nonce),
        ciphertext: BASE64URL_NOPAD.encode(&wrapped.ciphertext),
        migrated_from_legacy: provenance == KeyProvenance::Legacy,
        legacy_fingerprint,
    })
}

/// Whether `record` provably holds the key of the project's legacy item: it
/// is marked as migrated and its fingerprint matches `unwrapped`, the key it
/// unwraps to under `root_kek`. The legacy item itself is never read.
fn proves_legacy_copy(
    root_kek: &KeyBytes,
    project_id: &str,
    record: &WrappedMasterKeyRecord,
    unwrapped: &KeyBytes,
) -> bool {
    record.migrated_from_legacy
        && record
            .legacy_fingerprint
            .as_ref()
            .and_then(|encoded| BASE64URL_NOPAD.decode(encoded.as_bytes()).ok())
            .is_some_and(|fingerprint| {
                verify_legacy_master_key_fingerprint_v1(
                    root_kek,
                    project_id,
                    unwrapped,
                    &fingerprint,
                )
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
///
/// Both Keychain stores are wrapped in a [`CountingKeychainStore`], so every
/// root or legacy Keychain call is recorded in the active
/// [`crate::with_keychain_access_report`] scope.
pub struct WrappedMasterKeyStore<R, L> {
    file_path: PathBuf,
    root_store: CountingKeychainStore<R>,
    legacy_store: CountingKeychainStore<L>,
    /// Earlier location of the wrapped key file, moved into `file_path` on
    /// first use (see [`relocate_wrapped_keys_file`]).
    relocate_from: Option<PathBuf>,
    relocated: AtomicBool,
    /// Set for a side-by-side `LOCKET_HOME`: the legacy fallback is off, so
    /// no legacy item is read, copied, or deleted implicitly.
    side_by_side_home: Option<PathBuf>,
    /// Lists Keychain account names for [`LegacyKeychainMigration::legacy_keychain_inventory`].
    account_lister: Option<Arc<dyn KeychainAccountLister>>,
    /// Instance-wide lock file taken around creating the root item, which
    /// every home of this instance shares (see [`Self::with_root_creation_lock`]).
    root_creation_lock: Option<PathBuf>,
}

impl<R: MasterKeyStore, L: MasterKeyStore> WrappedMasterKeyStore<R, L> {
    /// Creates a wrapped master-key store at `file_path` using `root_store` for
    /// the single `"root:local-v1"` key and `legacy_store` for pre-0.3.18 fallback.
    #[must_use]
    pub const fn new(file_path: PathBuf, root_store: R, legacy_store: L) -> Self {
        Self {
            file_path,
            root_store: CountingKeychainStore::new(root_store, KeychainItem::Root),
            legacy_store: CountingKeychainStore::new(legacy_store, KeychainItem::Legacy),
            relocate_from: None,
            relocated: AtomicBool::new(false),
            side_by_side_home: None,
            account_lister: None,
            root_creation_lock: None,
        }
    }

    /// Creates the root item only while holding the lock file at `lock_path`
    /// as well as this home's own lock. Every Locket home of one instance
    /// (the default home and any side-by-side `LOCKET_HOME`) shares the one
    /// root item but has its own wrapped-key lock, so without a lock they
    /// all take, two homes that both find the root missing could each mint
    /// one, and the second upsert would orphan the entries the first wrapped.
    #[must_use]
    pub fn with_root_creation_lock(mut self, lock_path: PathBuf) -> Self {
        self.root_creation_lock = Some(lock_path);
        self
    }

    /// Turns the legacy `master:<project_id>` fallback off for a store in
    /// the side-by-side Locket home `home`: a project without a wrapped
    /// entry is [`PlatformError::MasterKeyNotFound`] without any legacy read
    /// or copy, `delete_master_key` removes only the wrapped entry, and
    /// `migrate_legacy_keys` reads nothing. Legacy deletes
    /// ([`LegacyKeychainMigration::delete_legacy_items`] and a non-dry-run
    /// [`LegacyKeychainMigration::prune_verified_legacy_keys`]) fail with
    /// [`PlatformError::SideBySideLegacyDeleteRefused`].
    #[must_use]
    pub fn without_legacy_fallback(mut self, home: PathBuf) -> Self {
        self.side_by_side_home = Some(home);
        self
    }

    /// Lists legacy items with `lister` (account names only).
    #[must_use]
    pub fn with_account_lister(mut self, lister: Arc<dyn KeychainAccountLister>) -> Self {
        self.account_lister = Some(lister);
        self
    }

    /// Moves a wrapped key file left at `old_file` by an earlier release into
    /// this store's location before its first read or write, as
    /// [`relocate_wrapped_keys_file`] describes.
    #[must_use]
    pub fn with_relocation_from(mut self, old_file: PathBuf) -> Self {
        self.relocate_from = Some(old_file);
        self
    }

    /// Runs the one-time move, if one is configured and has not yet run in
    /// this process. An error leaves it pending, so the next call retries.
    fn ensure_relocated(&self) -> Result<(), PlatformError> {
        let Some(old_file) = &self.relocate_from else { return Ok(()) };
        if self.relocated.load(Ordering::Acquire) {
            return Ok(());
        }
        relocate_wrapped_keys_file(old_file, &self.file_path, unix_seconds_now())?;
        self.relocated.store(true, Ordering::Release);
        Ok(())
    }

    /// Path of the `master-keys.v1.json` file this store reads and writes.
    #[must_use]
    pub fn file_path(&self) -> &Path {
        &self.file_path
    }

    /// Path of the sibling lock file (`master-keys.v1.lock` beside
    /// `master-keys.v1.json`).
    fn lock_path(&self) -> PathBuf {
        self.file_path.with_extension("lock")
    }

    /// Takes the cross-process lock that every read-modify-write of the
    /// wrapped key file, and every root creation, holds.
    fn lock(&self) -> Result<WrappedKeysLock, PlatformError> {
        self.ensure_relocated()?;
        WrappedKeysLock::acquire(&self.lock_path())
    }

    /// Reads the wrapped key file without the lock. Writers replace it
    /// atomically, so a lockless read sees one whole version; use it only
    /// for decisions that are re-checked under the lock or are read-only.
    fn read_wrapped_doc(&self) -> Result<WrappedMasterKeyFile, PlatformError> {
        self.ensure_relocated()?;
        read_wrapped_file(&self.file_path)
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

    /// Loads the root wrapping key, or `None` when the item does not exist.
    ///
    /// This read can raise a Keychain dialog, so callers make it before
    /// taking the file lock. A lookup that finds no item raises none.
    fn try_load_root_kek(&self) -> Result<Option<Zeroizing<KeyBytes>>, PlatformError> {
        match self.load_root_kek() {
            Ok(kek) => Ok(Some(kek)),
            Err(PlatformError::MasterKeyNotFound) => Ok(None),
            Err(error) => Err(error),
        }
    }

    /// Reads the root wrapping key from the Keychain, bypassing and then
    /// refreshing an active [`with_cached_root_kek`] cache.
    fn reload_root_kek(&self) -> Result<Option<Zeroizing<KeyBytes>>, PlatformError> {
        let loaded = match self.root_store.load_master_key(ROOT_KEK_ACCOUNT) {
            Ok(kek) => Some(kek),
            Err(PlatformError::MasterKeyNotFound) => None,
            Err(error) => return Err(error),
        };
        SCOPED_ROOT_KEK.with(|slot| {
            let mut guard = slot.borrow_mut();
            if !matches!(*guard, RootKekScope::Inactive) {
                *guard = loaded.clone().map_or(RootKekScope::Empty, RootKekScope::Cached);
            }
        });
        Ok(loaded)
    }

    /// Returns the root wrapping key to wrap new entries under, given the
    /// root read before the lock was taken (`preloaded`, possibly from a
    /// batch cache) and `doc`, read under the same lock.
    ///
    /// The pre-lock root may be stale: the item can be deleted, and a new
    /// root minted by another process into an empty file, between that read
    /// and this lock. So `preloaded` is used only when it unwraps an entry
    /// already in `doc` (every entry shares one root, and no root is minted
    /// while entries exist). Otherwise the root is re-read under the lock, and
    /// minted only when it is still absent and `doc` holds no entries. A new
    /// root would orphan existing entries, so that case is
    /// [`PlatformError::RootWrappingKeyMissing`].
    fn root_kek_locked(
        &self,
        _lock: &WrappedKeysLock,
        preloaded: Option<Zeroizing<KeyBytes>>,
        doc: &WrappedMasterKeyFile,
    ) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        if let Some(kek) = preloaded
            && doc
                .entries
                .iter()
                .any(|(project_id, record)| unwrap_project_key(&kek, project_id, record).is_ok())
        {
            return Ok(kek);
        }
        if let Some(kek) = self.reload_root_kek()? {
            return Ok(kek);
        }
        if !doc.entries.is_empty() {
            return Err(PlatformError::RootWrappingKeyMissing);
        }
        // Another home of this instance shares the root item but not this
        // home's lock. Under the instance-wide lock, re-read the root: a home
        // that minted first is seen here, and its root is used, not replaced.
        // The extra read happens only on this path, where the root was just
        // found missing, so it normally finds nothing and raises no dialog.
        let _instance_lock = match &self.root_creation_lock {
            Some(lock_path) => {
                let held = acquire_root_creation_lock(lock_path)?;
                if let Some(kek) = self.reload_root_kek()? {
                    return Ok(kek);
                }
                Some(held)
            }
            None => None,
        };
        let fresh = generate_key().map_err(|_| PlatformError::InvalidMasterKey)?;
        // This write is an upsert, not add-only: keyring-core 1.1's
        // `set_secret` is the only write, and the macOS store implements it
        // with `set_generic_password`, which overwrites an existing item.
        // The locks above serialize current writers in every home; the CLI
        // refuses to migrate while an older agent, which ignores them, is
        // running.
        self.root_store.store_master_key(ROOT_KEK_ACCOUNT, &fresh)?;
        SCOPED_ROOT_KEK.with(|slot| {
            let mut guard = slot.borrow_mut();
            if !matches!(*guard, RootKekScope::Inactive) {
                *guard = RootKekScope::Cached(fresh.clone());
            }
        });
        Ok(fresh)
    }

    /// Loads the root wrapping key, creating it only under the lock and only
    /// while no wrapped entries exist. Writers still revalidate the result
    /// under their own lock with [`Self::root_kek_locked`].
    fn load_or_create_root_kek(&self) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        if let Some(kek) = self.try_load_root_kek()? {
            return Ok(kek);
        }
        let lock = self.lock()?;
        let doc = read_wrapped_file(&self.file_path)?;
        self.root_kek_locked(&lock, None, &doc)
    }

    /// Wraps `master_key` and saves it under the lock. With `only_if_absent`,
    /// an entry another writer saved first is kept and `Ok(false)` returned.
    fn save_wrapped_entry(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
        only_if_absent: bool,
        provenance: KeyProvenance,
    ) -> Result<bool, PlatformError> {
        let preloaded = self.try_load_root_kek()?;
        let lock = self.lock()?;
        let mut doc = read_wrapped_file(&self.file_path)?;
        if only_if_absent && doc.entries.contains_key(project_id) {
            return Ok(false);
        }
        let kek = self.root_kek_locked(&lock, preloaded, &doc)?;
        let record = wrap_project_key(&kek, project_id, master_key, provenance)?;
        doc.entries.insert(project_id.to_owned(), record);
        write_wrapped_file(&self.file_path, &doc)?;
        drop(lock);
        Ok(true)
    }

    /// Wraps one legacy key under the root revalidated under the lock,
    /// verifies the unwrap before and after the write, and saves it unless
    /// another writer saved an entry for the project first (`Ok(false)`).
    ///
    /// Inside a [`with_cached_root_kek`] scope the pre-lock root comes from
    /// the cache, and a revalidation that re-reads the root refreshes it.
    fn migrate_one(&self, project_id: &str, legacy_key: &KeyBytes) -> Result<bool, PlatformError> {
        let preloaded = self.try_load_root_kek()?;
        let lock = self.lock()?;
        let mut doc = read_wrapped_file(&self.file_path)?;
        if doc.entries.contains_key(project_id) {
            return Ok(false);
        }
        let kek = self.root_kek_locked(&lock, preloaded, &doc)?;
        let record = wrap_project_key(&kek, project_id, legacy_key, KeyProvenance::Legacy)?;
        verify_wrapped_record(&kek, project_id, Some(&record), legacy_key)?;
        doc.entries.insert(project_id.to_owned(), record);
        write_wrapped_file(&self.file_path, &doc)?;
        let saved = read_wrapped_file(&self.file_path)?.entries.remove(project_id);
        drop(lock);
        verify_wrapped_record(&kek, project_id, saved.as_ref(), legacy_key)?;
        Ok(true)
    }

    /// Never deletes a legacy entry unless the wrapped copy unwraps cleanly
    /// and provably holds that legacy key: the record must be marked as
    /// migrated from it and carry a matching fingerprint. A record created
    /// fresh under the same project id (a rebuilt vault) keeps the legacy
    /// item, which may be another store's only copy. The legacy item is
    /// never read, so prune costs no per-vault dialog.
    ///
    /// The root is read before the lock (it can raise a dialog). The wrapped
    /// file is then re-read and every verify-and-delete runs under one lock
    /// hold, so no other writer can change the file between a verification
    /// and the legacy delete that relies on it.
    fn prune_verified(&self, dry_run: bool) -> Result<LegacyKeyPruneReport, PlatformError> {
        if !dry_run && self.side_by_side_home.is_some() {
            return Err(PlatformError::SideBySideLegacyDeleteRefused);
        }
        if self.read_wrapped_doc()?.entries.is_empty() {
            return Ok(LegacyKeyPruneReport { dry_run, ..LegacyKeyPruneReport::default() });
        }
        with_cached_root_kek(|| {
            let kek = self.load_root_kek()?;
            let lock = self.lock()?;
            let doc = read_wrapped_file(&self.file_path)?;
            let mut report = LegacyKeyPruneReport { dry_run, ..LegacyKeyPruneReport::default() };
            for (project_id, record) in &doc.entries {
                let Ok(unwrapped) = unwrap_project_key(&kek, project_id, record) else {
                    report.failed += 1;
                    continue;
                };
                report.verified_wrapped += 1;
                if !proves_legacy_copy(&kek, project_id, record, &unwrapped) {
                    report.kept_unrelated_legacy += 1;
                    report.kept_project_ids.push(project_id.clone());
                    continue;
                }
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
            drop(lock);
            Ok(report)
        })
    }

    /// Deletes exactly the legacy items of `project_ids`, under the wrapped
    /// key lock like prune, without reading them or the wrapped file.
    fn delete_listed_legacy(
        &self,
        project_ids: &[String],
    ) -> Result<LegacyItemDeleteReport, PlatformError> {
        if self.side_by_side_home.is_some() {
            return Err(PlatformError::SideBySideLegacyDeleteRefused);
        }
        let mut report = LegacyItemDeleteReport::default();
        if project_ids.is_empty() {
            return Ok(report);
        }
        if let Some(directory) = self.file_path.parent().filter(|dir| !dir.as_os_str().is_empty()) {
            fs::create_dir_all(directory)?;
        }
        let lock = self.lock()?;
        let mut seen = BTreeSet::new();
        for project_id in project_ids {
            if !seen.insert(project_id.as_str()) {
                continue;
            }
            match self.legacy_store.delete_master_key(project_id) {
                Ok(()) => report.deleted.push(project_id.clone()),
                Err(PlatformError::MasterKeyNotFound) => {
                    report.already_absent.push(project_id.clone());
                }
                Err(error) => report.failed.push((project_id.clone(), error.to_string())),
            }
        }
        drop(lock);
        Ok(report)
    }
}

/// Result of [`LegacyKeychainMigration::delete_legacy_items`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LegacyItemDeleteReport {
    /// Project ids whose `master:<project_id>` item was deleted.
    pub deleted: Vec<String>,
    /// Project ids whose item was already gone.
    pub already_absent: Vec<String>,
    /// Project ids whose delete failed, with a metadata-only reason.
    pub failed: Vec<(String, String)>,
}

/// Checks that `record` exists and unwraps under `kek` to exactly `expected`.
fn verify_wrapped_record(
    kek: &KeyBytes,
    project_id: &str,
    record: Option<&WrappedMasterKeyRecord>,
    expected: &KeyBytes,
) -> Result<(), PlatformError> {
    let record = record.ok_or(PlatformError::InvalidMasterKey)?;
    if *unwrap_project_key(kek, project_id, record)? != *expected {
        return Err(PlatformError::InvalidMasterKey);
    }
    Ok(())
}

/// Upper bound on the Keychain reads, and so dialogs, of a legacy migration.
///
/// [`LegacyKeychainMigration::migrate_legacy_keys`] for `pending` vaults with
/// no wrapped entry reads each legacy item once and the root once, plus,
/// while the wrapped file holds no entries (`wrapped_entries == 0`), the root
/// a second time under the lock. That re-read is what keeps a root replaced
/// after the first read from ever wrapping a key, so it is counted rather
/// than skipped.
#[must_use]
pub const fn legacy_migration_keychain_reads_bound(
    pending: usize,
    wrapped_entries: usize,
) -> usize {
    if pending == 0 {
        return 0;
    }
    pending.saturating_add(if wrapped_entries == 0 { 2 } else { 1 })
}

/// Project ids of the wrapped key file entries shaped like keys migrated
/// from legacy items.
///
/// Each such entry has a nonce and ciphertext of the
/// lengths Locket writes, the `migrated_from_legacy` mark, and a fingerprint
/// of the right length. Reads neither the root nor any Keychain item, so the
/// fingerprint itself is not verified. A file that does not parse as a
/// wrapped key file yields no ids.
#[must_use]
pub fn wrapped_entries_marked_from_legacy(bytes: &[u8]) -> BTreeSet<String> {
    let Ok(doc) = parse_wrapped_file(bytes) else { return BTreeSet::new() };
    let decoded_len =
        |encoded: &str| BASE64URL_NOPAD.decode(encoded.as_bytes()).ok().map(|b| b.len());
    doc.entries
        .into_iter()
        .filter(|(_, record)| {
            record.migrated_from_legacy
                && decoded_len(&record.nonce) == Some(NONCE_LEN)
                && decoded_len(&record.ciphertext) == Some(KEY_LEN + locket_crypto::TAG_LEN)
                && record.legacy_fingerprint.as_deref().and_then(decoded_len)
                    == Some(locket_crypto::FINGERPRINT_LEN)
        })
        .map(|(project_id, _)| project_id)
        .collect()
}

/// Outcome of [`relocate_wrapped_keys_file`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum WrappedKeysRelocation {
    /// No file at the old location; nothing to do.
    NothingToMove,
    /// The old file was copied into place and kept, renamed to `backup`.
    Moved {
        /// The old file's new name, `master-keys.v1.json.moved-<unix seconds>`.
        backup: PathBuf,
    },
    /// The new file already exists and is used; the old one is stale.
    StaleOldCopy,
    /// The old file is not a valid wrapped key file, so it was left alone.
    OldUnreadable,
}

/// Moves a wrapped key file from an earlier release's location, once.
///
/// Under the wrapped-key lock beside `new_file`, and only while `new_file` is
/// absent: verifies that `old_file` parses,
/// copies its exact bytes into place atomically, then renames `old_file` to
/// `<name>.moved-<now_unix_secs>` rather than deleting it. When both exist,
/// `new_file` wins and nothing changes.
///
/// # Errors
///
/// Returns [`PlatformError::Io`] when the files cannot be read, the new
/// directory cannot be created, or the copy cannot be written.
pub fn relocate_wrapped_keys_file(
    old_file: &Path,
    new_file: &Path,
    now_unix_secs: u64,
) -> Result<WrappedKeysRelocation, PlatformError> {
    if !old_file.exists() {
        return Ok(WrappedKeysRelocation::NothingToMove);
    }
    if let Some(directory) = new_file.parent().filter(|dir| !dir.as_os_str().is_empty()) {
        fs::create_dir_all(directory)?;
    }
    let lock = WrappedKeysLock::acquire(&new_file.with_extension("lock"))?;
    if new_file.exists() {
        return Ok(WrappedKeysRelocation::StaleOldCopy);
    }
    let bytes = match fs::read(old_file) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(WrappedKeysRelocation::NothingToMove);
        }
        Err(error) => return Err(error.into()),
    };
    if parse_wrapped_file(&bytes).is_err() {
        return Ok(WrappedKeysRelocation::OldUnreadable);
    }
    write_user_only_file(new_file, &bytes)?;
    let backup = moved_wrapped_keys_backup(old_file, now_unix_secs);
    // The copy is in place; a failed rename only leaves a stale old copy.
    let outcome = match fs::rename(old_file, &backup) {
        Ok(()) => WrappedKeysRelocation::Moved { backup },
        Err(_) => WrappedKeysRelocation::StaleOldCopy,
    };
    drop(lock);
    Ok(outcome)
}

fn moved_wrapped_keys_backup(old_file: &Path, now_unix_secs: u64) -> PathBuf {
    let mut name = old_file.file_name().map_or_else(std::ffi::OsString::new, Into::into);
    name.push(format!(".moved-{now_unix_secs}"));
    old_file.with_file_name(name)
}

fn unix_seconds_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| elapsed.as_secs())
}

/// Returns the old location to move from when `file_path` is the current
/// wrapped key file of `locations` (`(old, current)`). Directories that
/// resolve to the same place match even when spelled differently; any other
/// directory never moves anything.
fn relocation_source_for(
    file_path: &Path,
    locations: Option<(PathBuf, PathBuf)>,
) -> Option<PathBuf> {
    let (old, current) = locations?;
    if old == current {
        return None;
    }
    let same_directory = || match (file_path.parent(), current.parent()) {
        (Some(left), Some(right)) => {
            matches!((fs::canonicalize(left), fs::canonicalize(right)), (Ok(a), Ok(b)) if a == b)
        }
        _ => false,
    };
    let same =
        file_path == current || (file_path.file_name() == current.file_name() && same_directory());
    same.then_some(old)
}

/// What `doctor` reports about a wrapped key file's earlier location.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct WrappedKeysLocationStatus {
    /// The file Locket reads now.
    pub current: PathBuf,
    /// The earlier location.
    pub old: PathBuf,
    /// Whether a file is still at `old`.
    pub old_present: bool,
    /// Whether a file is at `current`.
    pub current_present: bool,
    /// The most recent `<old>.moved-<seconds>` backup a move left behind.
    pub moved_backup: Option<PathBuf>,
}

/// Inspects `old_file` and `new_file` without changing either.
#[must_use]
pub fn wrapped_keys_location_status(old_file: &Path, new_file: &Path) -> WrappedKeysLocationStatus {
    let prefix = old_file
        .file_name()
        .map(|name| format!("{}.moved-", name.to_string_lossy()))
        .unwrap_or_default();
    let moved_backup = old_file
        .parent()
        .and_then(|dir| fs::read_dir(dir).ok())
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let seconds: u64 = name.strip_prefix(&prefix)?.parse().ok()?;
            Some((seconds, entry.path()))
        })
        .max_by_key(|(seconds, _)| *seconds)
        .map(|(_, path)| path);
    WrappedKeysLocationStatus {
        current: new_file.to_path_buf(),
        old: old_file.to_path_buf(),
        old_present: old_file.exists(),
        current_present: new_file.exists(),
        moved_backup,
    }
}

/// The 0.3.20 Windows location of the wrapped key file (`%LOCALAPPDATA%`)
/// and the current one (beside `store.db` in Roaming app data), when they
/// differ.
#[cfg(windows)]
#[must_use]
pub fn windows_wrapped_keys_locations() -> Option<(PathBuf, PathBuf)> {
    let dirs = LocketInstance::current().project_dirs()?;
    (dirs.data_local_dir() != dirs.data_dir()).then(|| {
        (
            dirs.data_local_dir().join(WRAPPED_MASTER_KEYS_FILE),
            dirs.data_dir().join(WRAPPED_MASTER_KEYS_FILE),
        )
    })
}

/// The 0.3.20 Windows location of the wrapped key file and the current one.
/// Always `None` off Windows, where the file never moved.
#[cfg(not(windows))]
#[must_use]
pub const fn windows_wrapped_keys_locations() -> Option<(PathBuf, PathBuf)> {
    None
}

/// Summary returned by [`LegacyKeychainMigration::prune_verified_legacy_keys`].
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LegacyKeyPruneReport {
    /// Whether this run only verified wrapped entries without deleting legacy items.
    pub dry_run: bool,
    /// Wrapped project keys verified to unwrap under `root:local-v1`.
    pub verified_wrapped: usize,
    /// Project IDs whose record unwraps and was migrated from their legacy
    /// item (candidates for legacy removal).
    pub verified_project_ids: Vec<String>,
    /// Records that unwrap but were not provably migrated from the legacy
    /// item (created fresh, or with a missing or mismatched fingerprint);
    /// any legacy item for them is kept and never read.
    pub kept_unrelated_legacy: usize,
    /// Project IDs counted in `kept_unrelated_legacy`.
    pub kept_project_ids: Vec<String>,
    /// Legacy `master:<project_id>` Keychain entries deleted after verification.
    pub pruned_legacy: usize,
    /// Verified projects whose legacy Keychain entry was already absent.
    pub already_absent: usize,
    /// Entries skipped because verification or legacy deletion failed.
    pub failed: usize,
}

/// Outcome of migrating one project in [`LegacyKeychainMigration::migrate_legacy_keys`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum LegacyKeyMigrationStatus {
    /// The legacy key was read once, wrapped, verified and saved.
    Migrated,
    /// `master-keys.v1.json` already held a wrapped key. The Keychain was not
    /// read unless another process saved the entry during this migration.
    AlreadyWrapped,
    /// No legacy `master:<project_id>` item exists (for example, a passphrase-only vault).
    MissingLegacy,
    /// Reading, wrapping, verifying or saving the key failed; nothing was written for it.
    Failed,
}

impl LegacyKeyMigrationStatus {
    /// Stable snake-case label used in text and JSON output.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Migrated => "migrated",
            Self::AlreadyWrapped => "already_wrapped",
            Self::MissingLegacy => "missing_legacy",
            Self::Failed => "failed",
        }
    }
}

/// Per-project result of a legacy Keychain migration.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LegacyKeyMigrationOutcome {
    /// Project whose master key was examined.
    pub project_id: String,
    /// What happened to it.
    pub status: LegacyKeyMigrationStatus,
    /// Metadata-only failure detail, when `status` is `Failed`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

/// Result of [`LegacyKeychainMigration::migrate_legacy_keys`], in input order.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct LegacyKeyMigrationReport {
    /// One outcome per distinct requested project.
    pub outcomes: Vec<LegacyKeyMigrationOutcome>,
}

impl LegacyKeyMigrationReport {
    /// Number of outcomes with `status`.
    #[must_use]
    pub fn count(&self, status: LegacyKeyMigrationStatus) -> usize {
        self.outcomes.iter().filter(|outcome| outcome.status == status).count()
    }
}

/// Wrapped-key bookkeeping for stores that still carry legacy per-project
/// Keychain items next to the single `root:local-v1` wrapping key.
pub trait LegacyKeychainMigration {
    /// Project IDs that already have a wrapped key in `master-keys.v1.json`.
    /// Reads only the file, never the Keychain.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when the file exists but cannot be parsed.
    fn wrapped_project_ids(&self) -> Result<BTreeSet<String>, PlatformError>;

    /// Wraps the legacy key of every listed project that has no wrapped entry,
    /// inside one root wrapping-key scope. Each legacy item is read at most
    /// once and left intact. Idempotent.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when `master-keys.v1.json` cannot be read or
    /// `root:local-v1` cannot be read or created, and
    /// [`PlatformError::RootWrappingKeyMissing`] when `root:local-v1` is
    /// missing while wrapped entries exist. Per-project failures are
    /// reported as [`LegacyKeyMigrationStatus::Failed`] instead.
    fn migrate_legacy_keys(
        &self,
        project_ids: &[String],
    ) -> Result<LegacyKeyMigrationReport, PlatformError>;

    /// Verifies each wrapped entry unwraps under `root:local-v1`, then deletes
    /// its legacy per-project item unless `dry_run` is `true`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] if the wrapped key file or `root:local-v1`
    /// cannot be read, and [`PlatformError::SideBySideLegacyDeleteRefused`]
    /// for a non-dry run in a side-by-side home.
    fn prune_verified_legacy_keys(
        &self,
        dry_run: bool,
    ) -> Result<LegacyKeyPruneReport, PlatformError>;

    /// Whether each wrapped entry is marked as migrated from its legacy
    /// item (`migrated_from_legacy`), by project id. Reads only the file:
    /// the mark is not verified against `root:local-v1`.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when the file exists but cannot be parsed.
    fn wrapped_legacy_marks(&self) -> Result<BTreeMap<String, bool>, PlatformError>;

    /// Lists the legacy `master:<project_id>` items and whether
    /// `root:local-v1` exists, by account name only. Reads no item and
    /// raises no dialog.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::KeychainEnumerationUnsupported`] where the
    /// items cannot be listed (Linux, Windows, or no lister configured).
    fn legacy_keychain_inventory(&self) -> Result<LegacyKeychainInventory, PlatformError> {
        Err(PlatformError::KeychainEnumerationUnsupported)
    }

    /// Deletes exactly the legacy items of `project_ids`, whatever the
    /// wrapped file holds, under the wrapped-key lock. Used by
    /// `doctor --prune-legacy-keychain --include-unrelated` after the user
    /// confirms the listed items.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::SideBySideLegacyDeleteRefused`] in a
    /// side-by-side home, whose default home may still need the items, and
    /// [`PlatformError`] when the lock cannot be taken. Per-item
    /// failures are reported in [`LegacyItemDeleteReport::failed`].
    fn delete_legacy_items(
        &self,
        project_ids: &[String],
    ) -> Result<LegacyItemDeleteReport, PlatformError>;
}

impl<R: MasterKeyStore, L: MasterKeyStore> LegacyKeychainMigration for WrappedMasterKeyStore<R, L> {
    fn wrapped_project_ids(&self) -> Result<BTreeSet<String>, PlatformError> {
        Ok(self.read_wrapped_doc()?.entries.into_keys().collect())
    }

    fn migrate_legacy_keys(
        &self,
        project_ids: &[String],
    ) -> Result<LegacyKeyMigrationReport, PlatformError> {
        let wrapped = self.wrapped_project_ids()?;
        let mut seen = BTreeSet::new();
        let mut report = LegacyKeyMigrationReport::default();
        let mut pending = Vec::new();
        for project_id in project_ids {
            if !seen.insert(project_id.as_str()) {
                continue;
            }
            if wrapped.contains(project_id) {
                report.outcomes.push(LegacyKeyMigrationOutcome {
                    project_id: project_id.clone(),
                    status: LegacyKeyMigrationStatus::AlreadyWrapped,
                    detail: None,
                });
            } else {
                pending.push(report.outcomes.len());
                report.outcomes.push(LegacyKeyMigrationOutcome {
                    project_id: project_id.clone(),
                    status: LegacyKeyMigrationStatus::Failed,
                    detail: None,
                });
            }
        }
        if pending.is_empty() {
            return Ok(report);
        }
        if let Some(home) = &self.side_by_side_home {
            // A side-by-side home never reads legacy items.
            for index in pending {
                report.outcomes[index].detail = Some(side_by_side_missing_key_message(
                    &report.outcomes[index].project_id,
                    home,
                ));
            }
            return Ok(report);
        }
        with_cached_root_kek(|| {
            // One root access before any legacy read, so its dialog comes
            // first. A new root is minted only under the lock and only while
            // no wrapped entries exist; each write revalidates it.
            self.load_or_create_root_kek()?;
            for index in pending {
                let outcome = &mut report.outcomes[index];
                // Legacy reads can raise dialogs, so they run outside the lock.
                match self.legacy_store.load_master_key(&outcome.project_id) {
                    Ok(legacy_key) => match self.migrate_one(&outcome.project_id, &legacy_key) {
                        Ok(true) => {
                            outcome.status = LegacyKeyMigrationStatus::Migrated;
                            record_keychain_access(|counts| counts.migrated += 1);
                        }
                        Ok(false) => outcome.status = LegacyKeyMigrationStatus::AlreadyWrapped,
                        Err(error) => outcome.detail = Some(error.to_string()),
                    },
                    Err(PlatformError::MasterKeyNotFound) => {
                        outcome.status = LegacyKeyMigrationStatus::MissingLegacy;
                    }
                    Err(error) => outcome.detail = Some(error.to_string()),
                }
            }
            Ok(report)
        })
    }

    fn prune_verified_legacy_keys(
        &self,
        dry_run: bool,
    ) -> Result<LegacyKeyPruneReport, PlatformError> {
        self.prune_verified(dry_run)
    }

    fn wrapped_legacy_marks(&self) -> Result<BTreeMap<String, bool>, PlatformError> {
        Ok(self
            .read_wrapped_doc()?
            .entries
            .into_iter()
            .map(|(project_id, record)| (project_id, record.migrated_from_legacy))
            .collect())
    }

    fn legacy_keychain_inventory(&self) -> Result<LegacyKeychainInventory, PlatformError> {
        let lister =
            self.account_lister.as_ref().ok_or(PlatformError::KeychainEnumerationUnsupported)?;
        legacy_keychain_inventory(lister.as_ref(), LocketInstance::current().keyring_service())
    }

    fn delete_legacy_items(
        &self,
        project_ids: &[String],
    ) -> Result<LegacyItemDeleteReport, PlatformError> {
        self.delete_listed_legacy(project_ids)
    }
}

impl<R: MasterKeyStore, L: MasterKeyStore> MasterKeyStore for WrappedMasterKeyStore<R, L> {
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError> {
        self.save_wrapped_entry(project_id, master_key, false, KeyProvenance::Fresh).map(|_| ())
    }

    fn load_master_key(&self, project_id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        if let Some(record) = self.read_wrapped_doc()?.entries.remove(project_id) {
            // A wrapped entry without its root is not a missing vault key:
            // only the original root (or the recovery code) can open it.
            let kek = self.load_root_kek().map_err(|error| match error {
                PlatformError::MasterKeyNotFound => PlatformError::RootWrappingKeyMissing,
                other => other,
            })?;
            return unwrap_project_key(&kek, project_id, &record);
        }
        if self.side_by_side_home.is_some() {
            // No legacy read in a side-by-side home: callers explain how to
            // create the key with `locket init` there.
            return Err(PlatformError::MasterKeyNotFound);
        }
        // Fallback for legacy pre-0.3.18 per-project Keychain items: load once and
        // auto-migrate a wrapped copy under `root:local-v1` (keeping the legacy item intact).
        // Never replace an entry another writer saved after the read above.
        let legacy_key = self.legacy_store.load_master_key(project_id)?;
        if matches!(
            self.save_wrapped_entry(project_id, &legacy_key, true, KeyProvenance::Legacy),
            Ok(true)
        ) {
            record_keychain_access(|report| report.migrated += 1);
        }
        Ok(legacy_key)
    }

    fn legacy_migration(&self) -> Option<&dyn LegacyKeychainMigration> {
        Some(self)
    }

    fn side_by_side_home(&self) -> Option<&Path> {
        self.side_by_side_home.as_deref()
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        let mut deleted_any = false;
        // Without a data directory there is no wrapped file and nothing to
        // lock; do not create the directory just to delete from it.
        if self.file_path.parent().is_none_or(|dir| dir.as_os_str().is_empty() || dir.is_dir()) {
            let lock = self.lock()?;
            let mut doc = read_wrapped_file(&self.file_path)?;
            if doc.entries.remove(project_id).is_some() {
                write_wrapped_file(&self.file_path, &doc)?;
                deleted_any = true;
            }
            drop(lock);
        }
        if self.side_by_side_home.is_some() {
            // The legacy item may be the live store's only copy.
            return if deleted_any { Ok(()) } else { Err(PlatformError::MasterKeyNotFound) };
        }
        // Legacy deletes can raise dialogs, so they run outside the lock.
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

    /// Wrapped-key migration hooks, for stores that keep legacy per-project
    /// Keychain items beside `root:local-v1`. Other stores return `None`.
    fn legacy_migration(&self) -> Option<&dyn LegacyKeychainMigration> {
        None
    }

    /// The side-by-side Locket home this store serves, when its legacy
    /// `master:<project_id>` fallback is off (see
    /// [`WrappedMasterKeyStore::without_legacy_fallback`]). `None` otherwise.
    fn side_by_side_home(&self) -> Option<&Path> {
        None
    }
}

impl<T: MasterKeyStore + ?Sized> MasterKeyStore for Arc<T> {
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError> {
        (**self).store_master_key(project_id, master_key)
    }

    fn load_master_key(&self, project_id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        (**self).load_master_key(project_id)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        (**self).delete_master_key(project_id)
    }

    fn legacy_migration(&self) -> Option<&dyn LegacyKeychainMigration> {
        (**self).legacy_migration()
    }

    fn side_by_side_home(&self) -> Option<&Path> {
        (**self).side_by_side_home()
    }
}

/// OS keychain-backed master-key store.
///
/// Uses a single `"root:local-v1"` Keychain wrapping key and `0600` local
/// wrapped project keys in `master-keys.v1.json` beside `store.db`, with
/// fallback and auto-migration for legacy per-project Keychain items.
pub struct KeyringMasterKeyStore {
    wrapped: WrappedMasterKeyStore<RawKeyringStore, RawKeyringStore>,
}

impl std::fmt::Debug for KeyringMasterKeyStore {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("KeyringMasterKeyStore")
            .field("wrapped_keys_file", &self.wrapped.file_path)
            .finish()
    }
}

impl KeyringMasterKeyStore {
    /// Keeps wrapped keys in `data_dir/master-keys.v1.json`.
    ///
    /// On Windows, when `data_dir` is the instance's own data directory, a
    /// file 0.3.20 left in Local app data is moved here on first use. Any
    /// other directory (`LOCKET_HOME`, tests) never moves it.
    ///
    /// When `data_dir` is a side-by-side `LOCKET_HOME` (set, and not the
    /// instance's default data directory; see
    /// [`crate::side_by_side_locket_home`]), the legacy per-project fallback
    /// is off, as [`WrappedMasterKeyStore::without_legacy_fallback`]
    /// describes. The CLI and the agent it starts under that home both
    /// build their store here.
    #[must_use]
    pub fn in_data_dir(data_dir: &Path) -> Self {
        let file_path = data_dir.join(WRAPPED_MASTER_KEYS_FILE);
        let mut wrapped = WrappedMasterKeyStore::new(
            file_path.clone(),
            RawKeyringStore { root_mode: true },
            RawKeyringStore { root_mode: false },
        )
        .with_account_lister(Arc::new(NativeKeychainAccountLister));
        if let Some(old) = relocation_source_for(&file_path, windows_wrapped_keys_locations()) {
            wrapped = wrapped.with_relocation_from(old);
        }
        if let Some(directory) = crate::instance::instance_lock_dir() {
            wrapped = wrapped.with_root_creation_lock(directory.join(ROOT_KEK_LOCK_FILE));
        }
        if let Some(home) = std::env::current_dir()
            .ok()
            .and_then(|cwd| crate::instance::side_by_side_locket_home(&cwd))
            .filter(|home| crate::instance::same_directory(home, data_dir))
        {
            wrapped = wrapped.without_legacy_fallback(home);
        }
        Self { wrapped }
    }

    /// Keeps wrapped keys beside `store_path` (the runtime data directory).
    #[must_use]
    pub fn beside_store(store_path: &Path) -> Self {
        Self::in_data_dir(store_path.parent().unwrap_or_else(|| Path::new(".")))
    }

    /// Resolves the data directory the way the agent resolves `${LOCKET_HOME}`
    /// without a store path: `LOCKET_HOME` when set, otherwise the current
    /// instance's platform data directory. Returns `None` when neither resolves.
    #[must_use]
    pub fn default_location() -> Option<Self> {
        if let Some(home) =
            std::env::current_dir().ok().and_then(|cwd| crate::instance::locket_home_override(&cwd))
        {
            return Some(Self::in_data_dir(&home));
        }
        LocketInstance::current().project_dirs().map(|dirs| Self::in_data_dir(dirs.data_dir()))
    }

    /// Path of the `master-keys.v1.json` file this store uses.
    #[must_use]
    pub fn wrapped_keys_file(&self) -> &Path {
        &self.wrapped.file_path
    }
}

impl MasterKeyStore for KeyringMasterKeyStore {
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &KeyBytes,
    ) -> Result<(), PlatformError> {
        self.wrapped.store_master_key(project_id, master_key)
    }

    fn load_master_key(&self, project_id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        self.wrapped.load_master_key(project_id)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        self.wrapped.delete_master_key(project_id)
    }

    fn legacy_migration(&self) -> Option<&dyn LegacyKeychainMigration> {
        Some(&self.wrapped)
    }

    fn side_by_side_home(&self) -> Option<&Path> {
        self.wrapped.side_by_side_home()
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
    /// Return [`PlatformError::KeyringInteractionRequired`].
    KeyringInteractionRequired,
    /// Return what the macOS store reports on a machine with no default
    /// keychain (`errSecNoDefaultKeychain`), mapped as a real load maps it.
    KeychainUnavailable,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct MockMasterKeyStoreFailures {
    store: Option<MockMasterKeyStoreFailure>,
    load: Option<MockMasterKeyStoreFailure>,
    delete: Option<MockMasterKeyStoreFailure>,
}

impl MockMasterKeyStoreFailure {
    fn into_platform_error(self) -> PlatformError {
        match self {
            Self::MasterKeyNotFound => PlatformError::MasterKeyNotFound,
            Self::InvalidMasterKey => PlatformError::InvalidMasterKey,
            Self::MemoryPoisoned => PlatformError::MemoryPoisoned,
            Self::KeyringInteractionRequired => PlatformError::KeyringInteractionRequired,
            Self::KeychainUnavailable => map_keyring_get_error_with_mode(
                keyring_core::Error::PlatformFailure(Box::new(io::Error::other(
                    "A default keychain could not be found.",
                ))),
                // The stricter mode, where any message naming the keychain
                // would otherwise count as a refused interaction.
                true,
            ),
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

/// The error text for a project with no wrapped key in the side-by-side
/// Locket home `home`, where legacy Keychain items are never read.
#[must_use]
pub fn side_by_side_missing_key_message(project_id: &str, home: &Path) -> String {
    format!(
        "no wrapped key for project {project_id} in LOCKET_HOME {home}; this side-by-side home never reads the legacy Keychain item master:{project_id}. Create the vault in this home first: run `LOCKET_HOME={quoted} locket init` in the project's folder, then re-import its .env files",
        home = home.display(),
        quoted = shell_quote_path(home),
    )
}

/// Quotes `path` for a POSIX shell when it holds anything beyond a plain
/// path character.
fn shell_quote_path(path: &Path) -> String {
    let text = path.display().to_string();
    if !text.is_empty()
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '.' | '_' | '-' | '~' | ':'))
    {
        text
    } else {
        format!("'{}'", text.replace('\'', "'\\''"))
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
    // A machine with no keychain at all (errSecNoDefaultKeychain) needs no
    // approval; with prompts disabled, its message would otherwise match
    // the broad "keychain" check below.
    if is_missing_keychain_message(&lower) {
        return false;
    }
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

fn is_missing_keychain_message(lower: &str) -> bool {
    lower.contains("-25307")
        || lower.contains("default keychain could not be found")
        || lower.contains("no default keychain")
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

#[cfg(test)]
#[path = "master_key_tests.rs"]
mod tests;
