use std::io;
use std::process::Command;

use keyring_core::{Entry, Error, mock};
use locket_crypto::KEY_LEN;

use crate::{KeyringMasterKeyStore, LocketInstance, MasterKeyStore, PlatformError};

const KEY: [u8; KEY_LEN] = [0x42; KEY_LEN];

#[test]
fn production_keyring_adapters_use_the_process_local_mock() -> Result<(), Box<dyn std::error::Error>>
{
    // The child owns keyring-core's process-global store. No other test sees
    // this mock or can install a host backend while these adapters are running.
    const CHILD: &str = "LOCKET_PLATFORM_MOCK_KEYRING_CHILD";
    if std::env::var_os(CHILD).is_none() {
        // Creating the root takes the instance-wide lock, so give the child
        // a sandbox home for that lock.
        let user_home = tempfile::tempdir()?;
        let output = sandboxed_home(&mut Command::new(std::env::current_exe()?), user_home.path())
            .args(["production_keyring_adapters_use_the_process_local_mock", "--nocapture"])
            .env(CHILD, "1")
            .env_remove("LOCKET_KEYRING_HOST_TEST")
            .env_remove("LOCKET_HOME")
            .output()?;
        let transcript = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{transcript}");
        assert!(transcript.contains("1 passed"), "{transcript}");
        return Ok(());
    }

    let data_dir = tempfile::tempdir()?;
    keyring_core::unset_default_store();
    assert!(matches!(
        KeyringMasterKeyStore::in_data_dir(data_dir.path()).load_master_key("missing-store"),
        Err(PlatformError::Keyring(Error::NoDefaultStore))
    ));
    keyring_core::set_default_store(mock::Store::new()?);
    exercise_master_adapter(data_dir.path())?;
    exercise_legacy_automation_key_deletion()?;
    #[cfg(target_os = "macos")]
    {
        // Constructing the native store only configures the login domain.
        // No credential is opened once the child installs the native store.
        crate::init_platform_keyring()?;
        let first = keyring_core::get_default_store()
            .ok_or_else(|| io::Error::other("native backend was not installed"))?;
        assert!(first.as_any().is::<apple_native_keyring_store::keychain::Store>());
        crate::init_platform_keyring()?;
        let second = keyring_core::get_default_store()
            .ok_or_else(|| io::Error::other("native backend disappeared"))?;
        assert!(std::sync::Arc::ptr_eq(&first, &second));
    }
    Ok(())
}

fn exercise_legacy_automation_key_deletion() -> Result<(), Box<dyn std::error::Error>> {
    use crate::delete_legacy_automation_client_key;

    let service = LocketInstance::current().keyring_service();
    let client = "lk_client_mock_provider";
    let account = "automation-client:lk_client_mock_provider";
    let entry = Entry::new(service, account)?;
    entry.set_password("synthetic-key")?;
    assert!(
        delete_legacy_automation_client_key(client, Some(service), Some("root:local-v1")).is_err()
    );
    assert_eq!(entry.get_password()?, "synthetic-key");
    assert!(delete_legacy_automation_client_key(client, Some(service), Some(account))?);
    assert!(!delete_legacy_automation_client_key(client, Some(service), Some(account))?);
    Ok(())
}

fn exercise_master_adapter(data_dir: &std::path::Path) -> Result<(), Box<dyn std::error::Error>> {
    let store = KeyringMasterKeyStore::in_data_dir(data_dir);
    let project = "lk_proj_mock_provider";
    let root_entry = Entry::new(LocketInstance::current().keyring_service(), "root:local-v1")?;
    let legacy_entry =
        Entry::new(LocketInstance::current().keyring_service(), "master:lk_proj_mock_provider")?;
    assert!(matches!(store.load_master_key(project), Err(PlatformError::MasterKeyNotFound)));

    let instance_lock = crate::instance_lock_dir()
        .ok_or_else(|| io::Error::other("no instance lock directory"))?
        .join(crate::ROOT_KEK_LOCK_FILE);
    let user_home = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("HOME")?);
    assert!(instance_lock.starts_with(&user_home), "{}", instance_lock.display());
    assert!(!instance_lock.exists());
    store.store_master_key(project, &KEY)?;
    // Creating the root took the instance-wide lock.
    assert!(instance_lock.is_file(), "{}", instance_lock.display());
    assert_eq!(store.wrapped_keys_file(), data_dir.join("master-keys.v1.json"));
    assert!(data_dir.join("master-keys.v1.json").is_file());
    assert_eq!(*store.load_master_key(project)?, KEY);
    assert!(matches!(store.load_master_key("another"), Err(PlatformError::MasterKeyNotFound)));
    // Master keys are wrapped under the single root:local-v1 Keychain item.
    assert_eq!(root_entry.get_secret()?.len(), 43);

    // Corrupting the root KEK causes unwrap to fail with InvalidMasterKey.
    let saved_root = root_entry.get_secret()?;
    root_entry.set_secret(&[0xff; 43])?;
    assert!(matches!(store.load_master_key(project), Err(PlatformError::InvalidMasterKey)));
    root_entry.set_secret(&saved_root)?;

    inject_access_denial(&root_entry)?;
    assert!(matches!(
        store.load_master_key(project),
        Err(PlatformError::Keyring(Error::NoStorageAccess(_)))
    ));
    inject_access_denial(&root_entry)?;
    assert!(matches!(
        store.store_master_key(project, &KEY),
        Err(PlatformError::Keyring(Error::NoStorageAccess(_)))
    ));

    store.delete_master_key(project)?;
    assert!(matches!(store.load_master_key(project), Err(PlatformError::MasterKeyNotFound)));
    inject_access_denial(&legacy_entry)?;
    assert!(matches!(
        store.delete_master_key(project),
        Err(PlatformError::Keyring(Error::NoStorageAccess(_)))
    ));
    assert!(matches!(
        store.delete_master_key(project),
        Err(PlatformError::Keyring(Error::NoEntry))
    ));
    Ok(())
}

#[test]
fn wrapped_keys_follow_locket_home_and_the_store_directory()
-> Result<(), Box<dyn std::error::Error>> {
    // A store under LOCKET_HOME must never write wrapped keys into the default
    // instance data directory. The child owns the process-global mock store and
    // its environment.
    const CHILD: &str = "LOCKET_PLATFORM_LOCKET_HOME_CHILD";
    if std::env::var_os(CHILD).is_none() {
        let home = tempfile::tempdir()?;
        let user_home = tempfile::tempdir()?;
        let output = sandboxed_home(&mut Command::new(std::env::current_exe()?), user_home.path())
            .args(["wrapped_keys_follow_locket_home_and_the_store_directory", "--nocapture"])
            .env(CHILD, "1")
            .env("LOCKET_HOME", home.path())
            .env_remove("LOCKET_KEYRING_HOST_TEST")
            .output()?;
        let transcript = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{transcript}");
        assert!(transcript.contains("1 passed"), "{transcript}");
        assert!(home.path().join("master-keys.v1.json").is_file(), "{transcript}");
        return Ok(());
    }

    keyring_core::set_default_store(mock::Store::new()?);
    let home = std::path::PathBuf::from(
        std::env::var_os("LOCKET_HOME").ok_or_else(|| io::Error::other("LOCKET_HOME unset"))?,
    );
    let default_dir =
        LocketInstance::current().project_dirs().map(|dirs| dirs.data_dir().to_path_buf());
    let default_file = default_dir.map(|dir| dir.join("master-keys.v1.json"));
    let default_before =
        default_file.as_ref().map(|file| std::fs::metadata(file).ok().map(|m| m.len()));

    let store = KeyringMasterKeyStore::default_location()
        .ok_or_else(|| io::Error::other("no default data directory"))?;
    assert_eq!(store.wrapped_keys_file(), home.join("master-keys.v1.json"));
    store.store_master_key("lk_proj_locket_home", &KEY)?;
    assert!(home.join("master-keys.v1.json").is_file());
    assert_eq!(*store.load_master_key("lk_proj_locket_home")?, KEY);

    // A store path selects its own directory regardless of LOCKET_HOME.
    let other = tempfile::tempdir()?;
    let beside = KeyringMasterKeyStore::beside_store(&other.path().join("store.db"));
    beside.store_master_key("lk_proj_beside_store", &KEY)?;
    assert!(other.path().join("master-keys.v1.json").is_file());

    let default_after =
        default_file.as_ref().map(|file| std::fs::metadata(file).ok().map(|m| m.len()));
    assert_eq!(default_before, default_after, "default instance data directory was written");
    Ok(())
}

/// Redirects the child's home, XDG directories and Windows test lock home.
fn sandboxed_home<'a>(command: &'a mut Command, user_home: &std::path::Path) -> &'a mut Command {
    #[cfg(windows)]
    command.env(crate::instance::TEST_INSTANCE_LOCK_HOME_ENV, user_home);
    command
        .env("HOME", user_home)
        .env("XDG_DATA_HOME", user_home.join(".local/share"))
        .env("XDG_CONFIG_HOME", user_home.join(".config"))
        .env("XDG_CACHE_HOME", user_home.join(".cache"))
        .env("XDG_STATE_HOME", user_home.join(".local/state"))
        .env("XDG_RUNTIME_DIR", user_home.join("run"))
}

/// The instance-wide root creation lock is in the same place whatever
/// `LOCKET_HOME` and `XDG_RUNTIME_DIR` say, so the default home and every
/// side-by-side home take the same lock.
#[test]
fn the_instance_lock_dir_ignores_locket_home_and_the_runtime_dir()
-> Result<(), Box<dyn std::error::Error>> {
    const CHILD: &str = "LOCKET_PLATFORM_INSTANCE_LOCK_DIR_CHILD";
    if let Some(probe) = std::env::var_os(CHILD) {
        let dir = crate::instance_lock_dir().ok_or("no instance lock dir")?;
        std::fs::write(probe, dir.as_os_str().as_encoded_bytes())?;
        return Ok(());
    }
    let sandbox = tempfile::tempdir()?;
    let user_home = sandbox.path().join("user");
    std::fs::create_dir_all(&user_home)?;
    let probe = |name: &str, locket_home: Option<&str>, runtime: Option<&str>| {
        let path = sandbox.path().join(name);
        let mut command = Command::new(std::env::current_exe()?);
        sandboxed_home(&mut command, &user_home)
            .args([
                "--exact",
                "storage::keyring_tests::the_instance_lock_dir_ignores_locket_home_and_the_runtime_dir",
                "--nocapture",
            ])
            .env(CHILD, &path)
            .env_remove("LOCKET_HOME")
            .env_remove("XDG_RUNTIME_DIR");
        // This child only reports a path. On Windows, exercise the OS profile
        // lookup without redirecting the lock or creating it.
        #[cfg(windows)]
        command.env_remove(crate::instance::TEST_INSTANCE_LOCK_HOME_ENV);
        if let Some(home) = locket_home {
            command.env("LOCKET_HOME", sandbox.path().join(home));
        }
        if let Some(runtime) = runtime {
            command.env("XDG_RUNTIME_DIR", sandbox.path().join(runtime));
        }
        let output = command.output()?;
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stdout));
        Ok::<_, Box<dyn std::error::Error>>(std::path::PathBuf::from(std::fs::read_to_string(
            path,
        )?))
    };
    let plain = probe("plain", None, None)?;
    #[cfg(windows)]
    let base = directories::BaseDirs::new().ok_or("no Windows profile directory")?;
    #[cfg(windows)]
    let expected_home = base.home_dir();
    #[cfg(not(windows))]
    let expected_home = user_home.as_path();
    assert!(plain.starts_with(expected_home), "{}", plain.display());
    assert_eq!(probe("side", Some("side-home"), None)?, plain);
    assert_eq!(probe("runtime", None, Some("run-a"))?, plain);
    assert_eq!(probe("both", Some("other-home"), Some("run-b"))?, plain);
    Ok(())
}

fn inject_access_denial(entry: &Entry) -> io::Result<()> {
    let credential = entry
        .as_any()
        .downcast_ref::<mock::Cred>()
        .ok_or_else(|| io::Error::other("expected mock credential"))?;
    credential.set_error(Error::NoStorageAccess(Box::new(io::Error::from(
        io::ErrorKind::PermissionDenied,
    ))));
    Ok(())
}

#[test]
fn concurrent_processes_keep_every_wrapped_entry() -> Result<(), Box<dyn std::error::Error>> {
    // Each child owns its own process-local mock keyring holding the same
    // root wrapping key; all children write one shared master-keys.v1.json.
    const CHILD: &str = "LOCKET_RACE_CHILD";
    const DIR: &str = "LOCKET_RACE_DIR";
    const PROCS: usize = 6;
    const PER: usize = 40;
    if let Some(index) = std::env::var_os(CHILD) {
        let index: usize = index.to_string_lossy().parse()?;
        let dir = std::path::PathBuf::from(std::env::var_os(DIR).ok_or("dir")?);
        keyring_core::unset_default_store();
        keyring_core::set_default_store(mock::Store::new()?);
        let root = Entry::new(LocketInstance::current().keyring_service(), "root:local-v1")?;
        root.set_secret(crate::storage::master_key::encode_key(&[0x11; KEY_LEN]).as_bytes())?;
        let store = KeyringMasterKeyStore::in_data_dir(&dir);
        for n in 0..PER {
            store.store_master_key(&format!("lk_proj_p{index}_{n}"), &KEY)?;
        }
        return Ok(());
    }
    let dir = tempfile::tempdir()?;
    let mut children = Vec::new();
    for index in 0..PROCS {
        children.push(
            Command::new(std::env::current_exe()?)
                .args(["concurrent_processes_keep_every_wrapped_entry", "--nocapture"])
                .env(CHILD, index.to_string())
                .env(DIR, dir.path())
                .env_remove("LOCKET_KEYRING_HOST_TEST")
                .spawn()?,
        );
    }
    for mut child in children {
        assert!(child.wait()?.success());
    }
    let doc: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(dir.path().join("master-keys.v1.json"))?)?;
    assert_eq!(doc["entries"].as_object().map_or(0, serde_json::Map::len), PROCS * PER);
    Ok(())
}

/// The CLI (`RuntimeContext`) and the agent (`for_canonical_store`) both
/// build their store with `beside_store` on the runtime store path. Under a
/// side-by-side `LOCKET_HOME` that store must read no legacy item; under a
/// `LOCKET_HOME` equal to the default data directory it keeps the fallback.
/// Children run with `HOME` and the XDG directories in a sandbox and own a
/// process-local mock keyring.
#[cfg(unix)]
#[test]
fn beside_store_turns_the_legacy_fallback_off_only_in_a_side_by_side_home()
-> Result<(), Box<dyn std::error::Error>> {
    const CHILD: &str = "LOCKET_PLATFORM_SIDE_BY_SIDE_CHILD";
    const PROBE: &str = "LOCKET_PLATFORM_SIDE_BY_SIDE_PROBE";
    const NAME: &str = "beside_store_turns_the_legacy_fallback_off_only_in_a_side_by_side_home";
    let legacy_key = data_encoding::BASE64URL_NOPAD.encode(&[0x5a; KEY_LEN]);
    if let Some(mode) = std::env::var_os(CHILD) {
        if let Some(probe) = std::env::var_os(PROBE) {
            let default = crate::default_data_dir().ok_or("no default data dir")?;
            std::fs::write(probe, default.as_os_str().as_encoded_bytes())?;
            return Ok(());
        }
        keyring_core::set_default_store(mock::Store::new()?);
        let service = LocketInstance::current().keyring_service();
        let legacy = Entry::new(service, "master:lk_proj_side")?;
        legacy.set_secret(legacy_key.as_bytes())?;
        let home = std::path::PathBuf::from(std::env::var_os("LOCKET_HOME").ok_or("unset")?);
        let store = KeyringMasterKeyStore::beside_store(&home.join("store.db"));
        if mode == "side" {
            assert_eq!(store.side_by_side_home(), Some(home.as_path()));
            assert!(matches!(
                store.load_master_key("lk_proj_side"),
                Err(PlatformError::MasterKeyNotFound)
            ));
            assert!(!home.join("master-keys.v1.json").exists(), "the legacy key was copied");
            assert_eq!(legacy.get_secret()?, legacy_key.as_bytes(), "the legacy item changed");
        } else {
            assert_eq!(store.side_by_side_home(), None);
            assert_eq!(*store.load_master_key("lk_proj_side")?, [0x5a; KEY_LEN]);
        }
        return Ok(());
    }

    let sandbox = tempfile::tempdir()?;
    let user_home = sandbox.path().join("user");
    std::fs::create_dir_all(&user_home)?;
    let child =
        |mode: &str, locket_home: Option<&std::path::Path>, probe: Option<&std::path::Path>| {
            let mut command = Command::new(std::env::current_exe()?);
            command
                .args(["--exact", &format!("storage::keyring_tests::{NAME}"), "--nocapture"])
                .env(CHILD, mode)
                .env("HOME", &user_home)
                .env("XDG_DATA_HOME", user_home.join(".local/share"))
                .env("XDG_CONFIG_HOME", user_home.join(".config"))
                .env_remove("LOCKET_KEYRING_HOST_TEST")
                .env_remove("LOCKET_HOME");
            if let Some(home) = locket_home {
                command.env("LOCKET_HOME", home);
            }
            if let Some(probe) = probe {
                command.env(PROBE, probe);
            }
            let output = command.output()?;
            let transcript = String::from_utf8_lossy(&output.stdout).into_owned();
            assert!(output.status.success(), "{mode}: {transcript}");
            assert!(transcript.contains("1 passed"), "{mode}: {transcript}");
            Ok::<_, Box<dyn std::error::Error>>(())
        };

    let probe = sandbox.path().join("default-dir");
    child("probe", None, Some(&probe))?;
    let default_dir = std::path::PathBuf::from(std::fs::read_to_string(&probe)?);
    assert!(default_dir.starts_with(&user_home), "{}", default_dir.display());
    std::fs::create_dir_all(&default_dir)?;

    let side = sandbox.path().join("side-home");
    std::fs::create_dir_all(&side)?;
    child("side", Some(&side), None)?;
    child("default", Some(&default_dir), None)?;
    Ok(())
}
