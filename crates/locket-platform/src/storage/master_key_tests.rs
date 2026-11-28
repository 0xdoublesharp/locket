//! Cross-process locking and root-minting tests for [`WrappedMasterKeyStore`].
//!
//! Keychain stand-ins are in-memory maps or, where several processes must see
//! one shared root item, a plain file. None of these tests reach a real OS
//! Keychain.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use locket_crypto::{KEY_LEN, KeyBytes};
use zeroize::Zeroizing;

use super::{
    LegacyKeychainMigration as _, MasterKeyStore, WRAPPED_MASTER_KEYS_FILE, WrappedMasterKeyStore,
    decode_key, encode_key,
};
use crate::error::PlatformError;

type TestResult = Result<(), Box<dyn std::error::Error>>;

/// In-memory Keychain stand-in with optional injected delete failures.
#[derive(Default)]
struct MapStore {
    items: Mutex<BTreeMap<String, Zeroizing<KeyBytes>>>,
    failing_deletes: Vec<String>,
}

impl MapStore {
    fn with(items: &[(&str, KeyBytes)]) -> Self {
        let store = Self::default();
        if let Ok(mut map) = store.items.lock() {
            for (id, key) in items {
                map.insert((*id).to_owned(), Zeroizing::new(*key));
            }
        }
        store
    }

    fn contains(&self, id: &str) -> bool {
        self.items.lock().is_ok_and(|map| map.contains_key(id))
    }
}

impl MasterKeyStore for MapStore {
    fn store_master_key(&self, id: &str, key: &KeyBytes) -> Result<(), PlatformError> {
        self.items
            .lock()
            .map_err(|_| PlatformError::MemoryPoisoned)?
            .insert(id.to_owned(), Zeroizing::new(*key));
        Ok(())
    }

    fn load_master_key(&self, id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        self.items
            .lock()
            .map_err(|_| PlatformError::MemoryPoisoned)?
            .get(id)
            .cloned()
            .ok_or(PlatformError::MasterKeyNotFound)
    }

    fn delete_master_key(&self, id: &str) -> Result<(), PlatformError> {
        if self.failing_deletes.iter().any(|failing| failing == id) {
            return Err(PlatformError::KeyringInteractionRequired);
        }
        self.items
            .lock()
            .map_err(|_| PlatformError::MemoryPoisoned)?
            .remove(id)
            .map(|_| ())
            .ok_or(PlatformError::MasterKeyNotFound)
    }
}

/// One Keychain item shared by several processes, modelled as a file. Like
/// macOS `set_generic_password`, a store silently replaces an existing item.
/// A lookup that finds nothing pauses first, which widens the window in which
/// two processes can both see the item missing.
struct FileRootStore {
    path: PathBuf,
}

impl MasterKeyStore for FileRootStore {
    fn store_master_key(&self, _id: &str, key: &KeyBytes) -> Result<(), PlatformError> {
        fs::write(&self.path, encode_key(key).as_bytes())?;
        Ok(())
    }

    fn load_master_key(&self, _id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        match fs::read(&self.path) {
            Ok(bytes) => decode_key(&bytes),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                std::thread::sleep(Duration::from_millis(100));
                Err(PlatformError::MasterKeyNotFound)
            }
            Err(error) => Err(error.into()),
        }
    }

    fn delete_master_key(&self, _id: &str) -> Result<(), PlatformError> {
        fs::remove_file(&self.path)?;
        Ok(())
    }
}

fn wrapped_file(dir: &Path) -> PathBuf {
    dir.join(WRAPPED_MASTER_KEYS_FILE)
}

fn entry_ids(path: &Path) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let doc: serde_json::Value = serde_json::from_slice(&fs::read(path)?)?;
    Ok(doc["entries"]
        .as_object()
        .map(|entries| entries.keys().cloned().collect())
        .unwrap_or_default())
}

#[test]
fn store_refuses_to_mint_a_root_while_wrapped_entries_exist() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    let first = WrappedMasterKeyStore::new(path.clone(), MapStore::default(), MapStore::default());
    first.store_master_key("lk_proj_existing", &[1; KEY_LEN])?;
    let before = fs::read(&path)?;

    // Same file, but the root item is gone (a fresh, empty Keychain).
    let orphaned =
        WrappedMasterKeyStore::new(path.clone(), MapStore::default(), MapStore::default());
    let error = orphaned.store_master_key("lk_proj_new", &[2; KEY_LEN]);
    assert!(matches!(error, Err(PlatformError::RootWrappingKeyMissing)), "{error:?}");
    let message = PlatformError::RootWrappingKeyMissing.to_string();
    assert!(message.contains("root:local-v1") && message.contains("locket recover"), "{message}");
    assert!(!orphaned.root_store.inner().contains(super::ROOT_KEK_ACCOUNT));
    assert_eq!(fs::read(&path)?, before, "the wrapped key file must be unchanged");

    // Lazy migration on load also refuses to mint, but still returns the legacy key.
    let legacy = MapStore::with(&[("lk_proj_legacy", [3; KEY_LEN])]);
    let lazy = WrappedMasterKeyStore::new(path.clone(), MapStore::default(), legacy);
    assert_eq!(*lazy.load_master_key("lk_proj_legacy")?, [3; KEY_LEN]);
    assert!(!lazy.root_store.inner().contains(super::ROOT_KEK_ACCOUNT));
    assert_eq!(fs::read(&path)?, before);
    Ok(())
}

#[test]
fn racing_processes_create_one_root_that_unwraps_every_entry() -> TestResult {
    const CHILD: &str = "LOCKET_ROOT_RACE_CHILD";
    const DIR: &str = "LOCKET_ROOT_RACE_DIR";
    const PROCS: usize = 4;
    const PER: usize = 5;
    if let Some(index) = std::env::var_os(CHILD) {
        let index: usize = index.to_string_lossy().parse()?;
        let dir = PathBuf::from(std::env::var_os(DIR).ok_or("dir")?);
        let store = WrappedMasterKeyStore::new(
            wrapped_file(&dir),
            FileRootStore { path: dir.join("root.item") },
            MapStore::default(),
        );
        let deadline = Instant::now() + Duration::from_secs(30);
        while !dir.join("go").exists() {
            if Instant::now() > deadline {
                return Err("start gate never opened".into());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        for n in 0..PER {
            let key = [u8::try_from(index * PER + n)?; KEY_LEN];
            store.store_master_key(&format!("lk_proj_r{index}_{n}"), &key)?;
        }
        return Ok(());
    }

    let dir = tempfile::tempdir()?;
    let mut children = Vec::new();
    for index in 0..PROCS {
        children.push(
            Command::new(std::env::current_exe()?)
                .args(["racing_processes_create_one_root_that_unwraps_every_entry", "--nocapture"])
                .env(CHILD, index.to_string())
                .env(DIR, dir.path())
                .env_remove("LOCKET_KEYRING_HOST_TEST")
                .spawn()?,
        );
    }
    fs::write(dir.path().join("go"), b"")?;
    for mut child in children {
        assert!(child.wait()?.success());
    }

    let store = WrappedMasterKeyStore::new(
        wrapped_file(dir.path()),
        FileRootStore { path: dir.path().join("root.item") },
        MapStore::default(),
    );
    assert_eq!(entry_ids(&wrapped_file(dir.path()))?.len(), PROCS * PER);
    for index in 0..PROCS {
        for n in 0..PER {
            let key = [u8::try_from(index * PER + n)?; KEY_LEN];
            assert_eq!(*store.load_master_key(&format!("lk_proj_r{index}_{n}"))?, key);
        }
    }
    Ok(())
}

#[test]
fn prune_keeps_legacy_items_whose_wrapped_copy_fails_and_reports_delete_errors() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    let legacy = MapStore {
        failing_deletes: vec!["lk_proj_refused".to_owned()],
        ..MapStore::with(&[
            ("lk_proj_good", [1; KEY_LEN]),
            ("lk_proj_corrupt", [2; KEY_LEN]),
            ("lk_proj_refused", [3; KEY_LEN]),
        ])
    };
    let store = WrappedMasterKeyStore::new(path.clone(), MapStore::default(), legacy);
    for id in ["lk_proj_good", "lk_proj_corrupt", "lk_proj_refused"] {
        store.load_master_key(id)?;
    }
    // Swap in another project's ciphertext: the AAD no longer matches.
    let mut doc: serde_json::Value = serde_json::from_slice(&fs::read(&path)?)?;
    doc["entries"]["lk_proj_corrupt"] = doc["entries"]["lk_proj_good"].clone();
    fs::write(&path, serde_json::to_vec(&doc)?)?;

    let dry = store.prune_verified_legacy_keys(true)?;
    assert_eq!((dry.verified_wrapped, dry.failed, dry.pruned_legacy), (2, 1, 0));

    let report = store.prune_verified_legacy_keys(false)?;
    assert_eq!(report.verified_wrapped, 2);
    assert_eq!(report.verified_project_ids, ["lk_proj_good", "lk_proj_refused"]);
    assert_eq!(report.pruned_legacy, 1);
    assert_eq!(report.already_absent, 0);
    assert_eq!(report.failed, 2, "one unwrap failure and one refused legacy delete");
    let legacy = store.legacy_store.inner();
    assert!(!legacy.contains("lk_proj_good"));
    assert!(legacy.contains("lk_proj_corrupt"), "an unverified legacy item must never be deleted");
    assert!(legacy.contains("lk_proj_refused"));
    Ok(())
}

/// Legacy store whose deletes check, from a separate handle, whether the
/// wrapped-key lock file is held at that moment.
struct LockProbingLegacy {
    inner: MapStore,
    lock_path: PathBuf,
    held_during_delete: Mutex<Vec<bool>>,
}

impl MasterKeyStore for LockProbingLegacy {
    fn store_master_key(&self, id: &str, key: &KeyBytes) -> Result<(), PlatformError> {
        self.inner.store_master_key(id, key)
    }

    fn load_master_key(&self, id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        self.inner.load_master_key(id)
    }

    fn delete_master_key(&self, id: &str) -> Result<(), PlatformError> {
        let probe = fs::OpenOptions::new().read(true).write(true).open(&self.lock_path)?;
        let held = match probe.try_lock() {
            Ok(()) => false,
            Err(fs::TryLockError::WouldBlock) => true,
            Err(fs::TryLockError::Error(error)) => return Err(error.into()),
        };
        drop(probe);
        self.held_during_delete.lock().map_err(|_| PlatformError::MemoryPoisoned)?.push(held);
        self.inner.delete_master_key(id)
    }
}

#[test]
fn prune_holds_the_cross_process_lock_across_every_legacy_delete() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    let lock_path = dir.path().join("master-keys.v1.lock");
    let legacy = LockProbingLegacy {
        inner: MapStore::with(&[("lk_proj_a", [1; KEY_LEN]), ("lk_proj_b", [2; KEY_LEN])]),
        lock_path: lock_path.clone(),
        held_during_delete: Mutex::new(Vec::new()),
    };
    let store = WrappedMasterKeyStore::new(path.clone(), MapStore::default(), legacy);
    store.load_master_key("lk_proj_a")?;
    store.load_master_key("lk_proj_b")?;
    assert!(lock_path.is_file(), "writers create the sibling lock file");

    let report = store.prune_verified_legacy_keys(false)?;
    assert_eq!(report.pruned_legacy, 2);
    let held = store.legacy_store.inner().held_during_delete.lock().map_err(|_| "poisoned")?;
    assert_eq!(*held, [true, true], "another process could write between verify and delete");
    drop(held);
    // The lock is released once prune returns, and verified entries survive.
    // A child process that another test forks while the lock is held shares
    // the locked file description until it execs (O_CLOEXEC closes it there),
    // so allow a short window before declaring the lock leaked.
    let probe = fs::OpenOptions::new().read(true).write(true).open(&lock_path)?;
    let deadline = Instant::now() + Duration::from_secs(5);
    loop {
        match probe.try_lock() {
            Ok(()) => break,
            Err(fs::TryLockError::WouldBlock) if Instant::now() < deadline => {
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(error) => return Err(format!("lock still held after prune: {error:?}").into()),
        }
    }
    drop(probe);
    assert_eq!(entry_ids(&path)?, ["lk_proj_a", "lk_proj_b"]);
    Ok(())
}

#[test]
fn wrapped_record_verification_rejects_missing_mismatched_and_rebound_records() -> TestResult {
    let kek = [7; KEY_LEN];
    let key = [8; KEY_LEN];
    let record = super::wrap_project_key(&kek, "lk_proj_a", &key)?;
    super::verify_wrapped_record(&kek, "lk_proj_a", Some(&record), &key)?;
    // The saved copy vanished after the write.
    assert!(matches!(
        super::verify_wrapped_record(&kek, "lk_proj_a", None, &key),
        Err(PlatformError::InvalidMasterKey)
    ));
    // The saved copy unwraps, but to a different key.
    assert!(matches!(
        super::verify_wrapped_record(&kek, "lk_proj_a", Some(&record), &[9; KEY_LEN]),
        Err(PlatformError::InvalidMasterKey)
    ));
    // The saved copy belongs to another project or another root.
    assert!(matches!(
        super::verify_wrapped_record(&kek, "lk_proj_b", Some(&record), &key),
        Err(PlatformError::InvalidMasterKey)
    ));
    assert!(matches!(
        super::verify_wrapped_record(&[6; KEY_LEN], "lk_proj_a", Some(&record), &key),
        Err(PlatformError::InvalidMasterKey)
    ));
    Ok(())
}

#[test]
fn migration_never_replaces_an_entry_saved_after_its_snapshot() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    let store = WrappedMasterKeyStore::new(
        path,
        MapStore::default(),
        MapStore::with(&[("lk_proj_a", [1; KEY_LEN])]),
    );
    store.store_master_key("lk_proj_a", &[2; KEY_LEN])?;
    assert!(!store.migrate_one("lk_proj_a", &[1; KEY_LEN])?);
    assert!(!store.save_wrapped_entry("lk_proj_a", &[1; KEY_LEN], true)?);
    assert_eq!(*store.load_master_key("lk_proj_a")?, [2; KEY_LEN]);
    // An unconditional store does replace it.
    assert!(store.save_wrapped_entry("lk_proj_a", &[3; KEY_LEN], false)?);
    assert_eq!(*store.load_master_key("lk_proj_a")?, [3; KEY_LEN]);
    assert!(store.migrate_one("lk_proj_b", &[4; KEY_LEN])?);
    assert_eq!(*store.load_master_key("lk_proj_b")?, [4; KEY_LEN]);
    Ok(())
}

/// Legacy store that, while its item is being read, has another writer save
/// a newer wrapped key for the same project.
struct RacingLegacy {
    inner: MapStore,
    file_path: PathBuf,
    root: KeyBytes,
}

impl MasterKeyStore for RacingLegacy {
    fn store_master_key(&self, id: &str, key: &KeyBytes) -> Result<(), PlatformError> {
        self.inner.store_master_key(id, key)
    }

    fn load_master_key(&self, id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        let writer = WrappedMasterKeyStore::new(
            self.file_path.clone(),
            MapStore::with(&[(super::ROOT_KEK_ACCOUNT, self.root)]),
            MapStore::default(),
        );
        writer.store_master_key(id, &[0xee; KEY_LEN])?;
        self.inner.load_master_key(id)
    }

    fn delete_master_key(&self, id: &str) -> Result<(), PlatformError> {
        self.inner.delete_master_key(id)
    }
}

#[test]
fn concurrent_saves_win_over_lazy_and_batch_migration() -> TestResult {
    use crate::{LegacyKeyMigrationStatus, with_keychain_access_report};

    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    let root = [5; KEY_LEN];
    let store = WrappedMasterKeyStore::new(
        path.clone(),
        MapStore::with(&[(super::ROOT_KEK_ACCOUNT, root)]),
        RacingLegacy {
            inner: MapStore::with(&[
                ("lk_proj_lazy", [1; KEY_LEN]),
                ("lk_proj_batch", [2; KEY_LEN]),
            ]),
            file_path: path,
            root,
        },
    );

    let (loaded, counts) = with_keychain_access_report(|| store.load_master_key("lk_proj_lazy"));
    assert_eq!(*loaded?, [1; KEY_LEN]);
    assert_eq!(counts.migrated, 0, "the concurrently saved entry is kept, not replaced");
    assert_eq!(*store.load_master_key("lk_proj_lazy")?, [0xee; KEY_LEN]);

    let report = store.migrate_legacy_keys(&["lk_proj_batch".to_owned()])?;
    assert_eq!(report.outcomes[0].status, LegacyKeyMigrationStatus::AlreadyWrapped);
    assert_eq!(*store.load_master_key("lk_proj_batch")?, [0xee; KEY_LEN]);
    Ok(())
}

#[test]
fn delete_without_a_data_directory_creates_nothing() -> TestResult {
    let dir = tempfile::tempdir()?;
    let missing = dir.path().join("missing");
    let store = WrappedMasterKeyStore::new(
        wrapped_file(&missing),
        MapStore::default(),
        MapStore::with(&[("lk_proj_a", [1; KEY_LEN])]),
    );
    store.delete_master_key("lk_proj_a")?;
    assert!(!store.legacy_store.inner().contains("lk_proj_a"));
    assert!(matches!(store.delete_master_key("lk_proj_a"), Err(PlatformError::MasterKeyNotFound)));
    assert!(!missing.exists());
    // Reads and prune take no lock and create nothing either.
    assert!(matches!(store.load_master_key("lk_proj_a"), Err(PlatformError::MasterKeyNotFound)));
    assert_eq!(store.prune_verified_legacy_keys(false)?.verified_wrapped, 0);
    assert!(!missing.exists());
    Ok(())
}

#[test]
fn delete_removes_the_wrapped_entry_under_the_lock() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    let store = WrappedMasterKeyStore::new(path.clone(), MapStore::default(), MapStore::default());
    store.store_master_key("lk_proj_a", &[1; KEY_LEN])?;
    store.store_master_key("lk_proj_b", &[2; KEY_LEN])?;
    // The legacy item is absent, but the wrapped entry was deleted.
    store.delete_master_key("lk_proj_a")?;
    assert_eq!(entry_ids(&path)?, ["lk_proj_b"]);
    assert!(matches!(store.delete_master_key("lk_proj_a"), Err(PlatformError::MasterKeyNotFound)));
    Ok(())
}

#[cfg(unix)]
#[test]
fn lock_file_is_owner_only_and_never_followed_through_a_symlink() -> TestResult {
    use std::os::unix::fs::{PermissionsExt as _, symlink};

    let dir = tempfile::tempdir()?;
    let store = WrappedMasterKeyStore::new(
        wrapped_file(dir.path()),
        MapStore::default(),
        MapStore::default(),
    );
    store.store_master_key("lk_proj_a", &[1; KEY_LEN])?;
    let lock_path = dir.path().join(super::WRAPPED_MASTER_KEYS_LOCK_FILE);
    assert_eq!(store.lock_path(), lock_path);
    assert_eq!(fs::metadata(&lock_path)?.permissions().mode() & 0o777, 0o600);

    let other = tempfile::tempdir()?;
    let victim = other.path().join("victim");
    let linked = WrappedMasterKeyStore::new(
        wrapped_file(other.path()),
        MapStore::default(),
        MapStore::default(),
    );
    symlink(&victim, other.path().join(super::WRAPPED_MASTER_KEYS_LOCK_FILE))?;
    assert!(matches!(
        linked.store_master_key("lk_proj_a", &[1; KEY_LEN]),
        Err(PlatformError::Io(_))
    ));
    assert!(!victim.exists(), "the symlink target must not be created");
    assert!(!wrapped_file(other.path()).exists());
    assert!(!linked.root_store.inner().contains(super::ROOT_KEK_ACCOUNT));
    Ok(())
}

#[test]
fn lock_waits_retry_after_a_signal_and_report_other_errors() {
    let mut calls = 0;
    let result = super::retry_interrupted(|| {
        calls += 1;
        if calls < 3 { Err(std::io::ErrorKind::Interrupted.into()) } else { Ok(()) }
    });
    assert!(result.is_ok());
    assert_eq!(calls, 3);

    let mut calls = 0;
    let result = super::retry_interrupted(|| {
        calls += 1;
        Err(std::io::ErrorKind::PermissionDenied.into())
    });
    assert_eq!(result.map_err(|error| error.kind()), Err(std::io::ErrorKind::PermissionDenied));
    assert_eq!(calls, 1);
}

type Hook = Box<dyn FnOnce() -> Result<(), PlatformError> + Send>;

/// Store that runs a one-shot hook after its next successful load, standing in
/// for another process acting between this one's pre-lock Keychain read and
/// its locked write.
struct HookStore {
    inner: std::sync::Arc<MapStore>,
    after_load: Mutex<Option<Hook>>,
}

impl HookStore {
    fn new(inner: std::sync::Arc<MapStore>, hook: Hook) -> Self {
        Self { inner, after_load: Mutex::new(Some(hook)) }
    }
}

impl MasterKeyStore for HookStore {
    fn store_master_key(&self, id: &str, key: &KeyBytes) -> Result<(), PlatformError> {
        self.inner.store_master_key(id, key)
    }

    fn load_master_key(&self, id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        let loaded = self.inner.load_master_key(id)?;
        let hook = self.after_load.lock().map_err(|_| PlatformError::MemoryPoisoned)?.take();
        if let Some(hook) = hook {
            hook()?;
        }
        Ok(loaded)
    }

    fn delete_master_key(&self, id: &str) -> Result<(), PlatformError> {
        self.inner.delete_master_key(id)
    }
}

/// Deletes the shared root item, then has another writer (with its own,
/// uncached view of the Keychain) save `project` into the now-empty file,
/// which mints a replacement root.
fn delete_root_and_save(
    shared: &std::sync::Arc<MapStore>,
    path: &Path,
    project: &'static str,
    key: KeyBytes,
) -> Hook {
    let shared = std::sync::Arc::clone(shared);
    let path = path.to_path_buf();
    Box::new(move || {
        // The hook models another process acting while this one holds no
        // lock. If it fires under the lock, fail instead of deadlocking on it.
        let probe = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(path.with_extension("lock"))?;
        if matches!(probe.try_lock(), Err(fs::TryLockError::WouldBlock)) {
            return Err(PlatformError::Io(std::io::Error::other(
                "the Keychain read ran under the wrapped-key lock",
            )));
        }
        drop(probe);
        shared.delete_master_key(super::ROOT_KEK_ACCOUNT)?;
        WrappedMasterKeyStore::new(path, std::sync::Arc::clone(&shared), MapStore::default())
            .store_master_key(project, &key)
    })
}

fn current_root_unwraps_every_entry(
    shared: &std::sync::Arc<MapStore>,
    path: &Path,
    expected: &[(&str, KeyBytes)],
) -> TestResult {
    let reader = WrappedMasterKeyStore::new(
        path.to_path_buf(),
        std::sync::Arc::clone(shared),
        MapStore::default(),
    );
    assert_eq!(entry_ids(path)?.len(), expected.len());
    for (project, key) in expected {
        assert_eq!(*reader.load_master_key(project)?, *key, "{project} is orphaned");
    }
    Ok(())
}

#[test]
fn a_root_replaced_after_the_pre_lock_read_is_never_used_to_wrap() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    let shared = std::sync::Arc::new(MapStore::with(&[(super::ROOT_KEK_ACCOUNT, [0x51; KEY_LEN])]));
    let store = WrappedMasterKeyStore::new(
        path.clone(),
        HookStore::new(
            std::sync::Arc::clone(&shared),
            delete_root_and_save(&shared, &path, "lk_proj_b", [2; KEY_LEN]),
        ),
        MapStore::default(),
    );
    store.store_master_key("lk_proj_a", &[1; KEY_LEN])?;
    assert_ne!(*shared.load_master_key(super::ROOT_KEK_ACCOUNT)?, [0x51; KEY_LEN]);
    current_root_unwraps_every_entry(
        &shared,
        &path,
        &[("lk_proj_a", [1; KEY_LEN]), ("lk_proj_b", [2; KEY_LEN])],
    )
}

#[test]
fn a_root_deleted_after_the_pre_lock_read_is_recreated_not_reused() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    let shared = std::sync::Arc::new(MapStore::with(&[(super::ROOT_KEK_ACCOUNT, [0x51; KEY_LEN])]));
    let deleting = std::sync::Arc::clone(&shared);
    let store = WrappedMasterKeyStore::new(
        path.clone(),
        HookStore::new(
            std::sync::Arc::clone(&shared),
            Box::new(move || deleting.delete_master_key(super::ROOT_KEK_ACCOUNT)),
        ),
        MapStore::default(),
    );
    store.store_master_key("lk_proj_a", &[1; KEY_LEN])?;
    current_root_unwraps_every_entry(&shared, &path, &[("lk_proj_a", [1; KEY_LEN])])
}

#[test]
fn a_batch_cached_root_replaced_mid_migration_is_revalidated() -> TestResult {
    use crate::{LegacyKeyMigrationStatus, with_cached_root_kek};

    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    let shared = std::sync::Arc::new(MapStore::with(&[(super::ROOT_KEK_ACCOUNT, [0x51; KEY_LEN])]));
    // The root is read (and cached) before any legacy read; the replacement
    // happens during the first legacy read, while the file is still empty.
    let legacy = HookStore::new(
        std::sync::Arc::new(MapStore::with(&[
            ("lk_proj_l1", [0x11; KEY_LEN]),
            ("lk_proj_l2", [0x12; KEY_LEN]),
        ])),
        delete_root_and_save(&shared, &path, "lk_proj_b", [2; KEY_LEN]),
    );
    let store = WrappedMasterKeyStore::new(path.clone(), std::sync::Arc::clone(&shared), legacy);
    let report = with_cached_root_kek(|| {
        store.migrate_legacy_keys(&["lk_proj_l1".to_owned(), "lk_proj_l2".to_owned()])
    })?;
    assert_eq!(report.count(LegacyKeyMigrationStatus::Migrated), 2, "{report:?}");
    current_root_unwraps_every_entry(
        &shared,
        &path,
        &[
            ("lk_proj_b", [2; KEY_LEN]),
            ("lk_proj_l1", [0x11; KEY_LEN]),
            ("lk_proj_l2", [0x12; KEY_LEN]),
        ],
    )
}

#[test]
fn keychain_report_scopes_restore_and_merge_into_the_outer_scope() -> TestResult {
    use crate::{KeychainAccessReport, with_keychain_access_report};

    let dir = tempfile::tempdir()?;
    let store = WrappedMasterKeyStore::new(
        wrapped_file(dir.path()),
        MapStore::with(&[(super::ROOT_KEK_ACCOUNT, [9; KEY_LEN])]),
        MapStore::with(&[("lk_proj_a", [1; KEY_LEN]), ("lk_proj_b", [2; KEY_LEN])]),
    );
    let (outcome, outer_counts) = with_keychain_access_report(|| {
        // Outer-only call before and after the inner scope.
        store.load_master_key("lk_proj_a").map(|_| ())?;
        let inner = with_keychain_access_report(|| store.load_master_key("lk_proj_b").map(|_| ()));
        store.load_master_key("lk_proj_a").map(|_| ())?;
        Ok::<_, PlatformError>(inner)
    });
    let (inner, inner_counts) = outcome?;
    inner?;
    let one_lazy_migration =
        KeychainAccessReport { root_reads: 1, root_creates: 0, legacy_reads: 1, migrated: 1 };
    assert_eq!(inner_counts, one_lazy_migration);
    // a: lazy migration into the empty file (legacy, then the root before and
    // again under the lock), b: the inner scope, a again: root only.
    assert_eq!(
        outer_counts,
        KeychainAccessReport { root_reads: 4, root_creates: 0, legacy_reads: 2, migrated: 2 }
    );
    Ok(())
}

#[test]
fn failed_root_writes_and_legacy_writes_are_not_root_creates() -> TestResult {
    use crate::storage::keychain_access::{CountingKeychainStore, KeychainItem};
    use crate::{MockMasterKeyStore, MockMasterKeyStoreFailure, with_keychain_access_report};

    let refusing = MockMasterKeyStore::default();
    refusing.set_store_failure(Some(MockMasterKeyStoreFailure::KeyringInteractionRequired))?;
    let dir = tempfile::tempdir()?;
    let store = WrappedMasterKeyStore::new(wrapped_file(dir.path()), refusing, MapStore::default());
    let (result, counts) =
        with_keychain_access_report(|| store.store_master_key("lk_proj_a", &[1; KEY_LEN]));
    assert!(matches!(result, Err(PlatformError::KeyringInteractionRequired)));
    assert_eq!(counts.root_creates, 0);
    assert!(!wrapped_file(dir.path()).exists());

    let legacy = CountingKeychainStore::new(MapStore::default(), KeychainItem::Legacy);
    let (result, counts) =
        with_keychain_access_report(|| legacy.store_master_key("lk_proj_a", &[1; KEY_LEN]));
    result?;
    assert_eq!(counts.root_creates, 0);
    assert!(legacy.inner().contains("lk_proj_a"));
    Ok(())
}

#[test]
fn the_cached_root_is_dropped_when_its_scope_ends() -> TestResult {
    use crate::{with_cached_root_kek, with_keychain_access_report};

    let dir = tempfile::tempdir()?;
    let store = WrappedMasterKeyStore::new(
        wrapped_file(dir.path()),
        MapStore::with(&[(super::ROOT_KEK_ACCOUNT, [9; KEY_LEN])]),
        MapStore::default(),
    );
    store.store_master_key("lk_proj_a", &[1; KEY_LEN])?;
    let (loaded, inside) = with_keychain_access_report(|| {
        with_cached_root_kek(|| -> Result<(), PlatformError> {
            store.load_master_key("lk_proj_a")?;
            store.load_master_key("lk_proj_a")?;
            Ok(())
        })
    });
    loaded?;
    assert_eq!(inside.root_reads, 1);
    // Outside the scope the root is read from the Keychain again.
    let (loaded, after) = with_keychain_access_report(|| store.load_master_key("lk_proj_a"));
    assert_eq!(*loaded?, [1; KEY_LEN]);
    assert_eq!(after.root_reads, 1, "the root wrapping key outlived its cache scope");
    Ok(())
}

#[test]
fn an_unreadable_wrapped_file_is_an_error_not_an_empty_file() -> TestResult {
    let dir = tempfile::tempdir()?;
    let path = wrapped_file(dir.path());
    // A directory at the file path fails to read with an error other than NotFound.
    fs::create_dir(&path)?;
    let store = WrappedMasterKeyStore::new(
        path.clone(),
        MapStore::with(&[(super::ROOT_KEK_ACCOUNT, [9; KEY_LEN])]),
        MapStore::with(&[("lk_proj_a", [1; KEY_LEN])]),
    );
    assert!(matches!(store.wrapped_project_ids(), Err(PlatformError::Io(_))));
    assert!(matches!(store.load_master_key("lk_proj_a"), Err(PlatformError::Io(_))));
    assert!(matches!(
        store.store_master_key("lk_proj_b", &[2; KEY_LEN]),
        Err(PlatformError::Io(_))
    ));
    assert!(path.is_dir());
    Ok(())
}

#[test]
fn an_empty_prune_keeps_the_dry_run_flag() -> TestResult {
    let dir = tempfile::tempdir()?;
    let store = WrappedMasterKeyStore::new(
        wrapped_file(dir.path()),
        MapStore::default(),
        MapStore::default(),
    );
    let report = store.prune_verified_legacy_keys(true)?;
    assert!(report.dry_run);
    assert_eq!(report.verified_wrapped, 0);
    assert!(!store.prune_verified_legacy_keys(false)?.dry_run);
    Ok(())
}

#[test]
fn migration_status_labels_are_stable() {
    use crate::LegacyKeyMigrationStatus;

    assert_eq!(LegacyKeyMigrationStatus::Migrated.as_str(), "migrated");
    assert_eq!(LegacyKeyMigrationStatus::AlreadyWrapped.as_str(), "already_wrapped");
    assert_eq!(LegacyKeyMigrationStatus::MissingLegacy.as_str(), "missing_legacy");
    assert_eq!(LegacyKeyMigrationStatus::Failed.as_str(), "failed");
}

#[test]
fn wrapped_stores_expose_their_migration_hooks() -> TestResult {
    let dir = tempfile::tempdir()?;
    let wrapped = WrappedMasterKeyStore::new(
        wrapped_file(dir.path()),
        MapStore::default(),
        MapStore::default(),
    );
    assert!(wrapped.legacy_migration().is_some());
    let shared = std::sync::Arc::new(wrapped);
    assert!(shared.legacy_migration().is_some());

    let keyring = super::KeyringMasterKeyStore::in_data_dir(dir.path());
    let hooks = keyring.legacy_migration().ok_or("no migration hooks")?;
    // Reads only the (absent) file; never the Keychain.
    assert!(hooks.wrapped_project_ids()?.is_empty());
    let debug = format!("{keyring:?}");
    assert!(debug.starts_with("KeyringMasterKeyStore"), "{debug}");
    assert!(debug.contains(WRAPPED_MASTER_KEYS_FILE), "{debug}");
    assert!(super::MemoryMasterKeyStore::default().legacy_migration().is_none());
    Ok(())
}

#[test]
fn each_keychain_interaction_phrase_is_recognized_on_its_own() {
    use super::is_keyring_interaction_error;

    for phrase in [
        "User interaction is not allowed.",
        "interaction not allowed",
        "User canceled the operation.",
        "user cancelled",
        "failed (-25308)",
        "failed (-128)",
    ] {
        assert!(is_keyring_interaction_error(phrase, false), "{phrase}");
        assert!(is_keyring_interaction_error(phrase, true), "{phrase}");
    }
    for phrase in [
        "The user name or passphrase you entered",
        "is not correct",
        "failed (-25293)",
        "authorization denied",
        "keychain failure",
        "item is locked",
    ] {
        assert!(is_keyring_interaction_error(phrase, true), "{phrase}");
        assert!(!is_keyring_interaction_error(phrase, false), "{phrase}");
    }
    assert!(!is_keyring_interaction_error("disk full", true));
}
