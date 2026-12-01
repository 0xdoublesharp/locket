//! Platform integration layer for Locket.

// rand 0.9 transitively brings rand_core 0.6 and 0.9 via other deps,
// triggering this lint. Cannot be fixed without upgrading all crates.
#![allow(clippy::multiple_crate_versions)]

mod error;
mod hardening;
mod instance;
mod ipc;
mod session;
mod storage;
#[doc(hidden)]
pub mod test_isolation;
mod verification;

pub(crate) use hardening::{core_dumps, memory_lock};
pub(crate) use ipc::{agent_pipe, process};
pub(crate) use storage::{
    device_private_key, fs_helpers, keychain_access, legacy_keychain_items, locked_vault_audit,
    master_key, passphrase, recovery,
};
#[cfg(target_os = "linux")]
pub(crate) use verification::{linux_local_authentication, linux_user_verifier};
#[cfg(target_os = "macos")]
pub(crate) use verification::{macos_local_authentication, macos_user_verifier};
pub(crate) use verification::{passkey, user_verification};
#[cfg(target_os = "windows")]
pub(crate) use verification::{windows_local_authentication, windows_user_verifier};

pub use agent_pipe::{
    AGENT_PIPE_PREFIX, agent_pipe_dacl_sddl_for_sid, agent_pipe_name_for_instance,
    agent_pipe_name_for_sid,
};
#[cfg(target_os = "macos")]
pub use core_dumps::disable_debugger_attach;
pub use core_dumps::{CoreDumpHardening, core_dump_hardening_state, disable_core_dumps};
pub use device_private_key::{
    DEVICE_PRIVATE_KEY_SCHEMA_VERSION, LocalDevicePrivateKeyStorage, MemoryDevicePrivateKeyStorage,
    PrivateKeyBytes, WrappedLocalFileDevicePrivateKeyStorage,
};
pub use error::PlatformError;
pub use fs_helpers::{publish_new_file, secure_directory, write_user_only_file};
pub use instance::{
    INSTANCE_ENV, LocketHomeSelection, LocketInstance, default_data_dir, instance_lock_dir,
    locket_home_override, locket_home_selection, same_directory, side_by_side_locket_home,
};
pub use keychain_access::{
    CountingKeychainStore, KeychainAccessReport, KeychainItem, with_keychain_access_report,
};
pub use legacy_keychain_items::{
    KeychainAccountLister, LegacyKeychainInventory, NativeKeychainAccountLister,
    legacy_keychain_inventory, native_keychain_installed,
};
pub use locked_vault_audit::{
    DEGRADED_AUDIT_LOG_FILENAME, DEGRADED_AUDIT_LOG_MAX_ROTATIONS, DEGRADED_AUDIT_LOG_ROTATE_BYTES,
    DEGRADED_AUDIT_LOG_SCHEMA_VERSION, LockedVaultAuditLogger, LockedVaultDenialRow,
    permission_mode as locked_vault_audit_permission_mode,
};
pub use master_key::{
    KeyringMasterKeyStore, LegacyItemDeleteReport, LegacyKeyMigrationOutcome,
    LegacyKeyMigrationReport, LegacyKeyMigrationStatus, LegacyKeyPruneReport,
    LegacyKeychainMigration, MasterKeyStore, MemoryMasterKeyStore, MockMasterKeyStore,
    MockMasterKeyStoreFailure, ROOT_KEK_ITEM, ROOT_KEK_LOCK_FILE, WRAPPED_MASTER_KEYS_FILE,
    WRAPPED_MASTER_KEYS_LOCK_FILE, WrappedKeysLocationStatus, WrappedKeysRelocation,
    WrappedMasterKeyStore, legacy_migration_keychain_reads_bound, relocate_wrapped_keys_file,
    side_by_side_missing_key_message, windows_wrapped_keys_locations, with_cached_root_kek,
    wrapped_entries_marked_from_legacy, wrapped_keys_location_status,
};
pub use memory_lock::{
    LockedBytes, MemoryLockHardening, lock_process_memory, memory_lock_hardening_state,
};
pub use passkey::{
    DefaultPlatformPasskeyRegistrar, MemoryPlatformPasskeyOutcome, MemoryPlatformPasskeyRegistrar,
    PasskeyAssertionContext, PasskeyCeremonyContext, PasskeyCeremonyPurpose, PasskeyRegistration,
    PlatformPasskeyRegistrar, UnavailablePlatformPasskeyRegistrar,
    default_platform_passkey_registrar,
};
pub use passphrase::PassphraseFallbackMasterKeyStore;
pub use process::{
    ProcessBinding, ancestor_process_ids, current_process_binding, parent_process_id,
    process_binding_for_pid, process_binding_matches_live_process,
};
#[cfg(target_os = "windows")]
pub use process::{terminate_windows_process, windows_process_is_live};
pub use recovery::{
    RECOVERY_KDF_TOML_VERSION, RecoveryEnvelope, RecoveryEnvelopeEntry, RecoveryKdfToml,
    decode_recovery_state, load_recovery_envelope, load_recovery_kdf_toml, load_recovery_state,
    save_recovery_envelope, save_recovery_state,
};
pub use session::{
    NativeSessionEvent, NativeSessionNotification, SessionObserver, run_with_native_session_loop,
};
pub use storage::automation_client_key::delete_legacy_automation_client_key;
#[cfg(target_os = "macos")]
pub use storage::clipboard::{clear_if_unchanged, write_concealed_secret, write_plain_text};
pub use storage::file_lock::{
    ExclusiveFileLock, LockedTextFile, read_optional_text, sibling_lock_path,
};
pub use storage::fs_helpers::open_regular_file;
pub use storage::policy_file::{
    PolicyFileDocument, PolicyFileError, SECRET_FILE_IGNORE_PATTERNS, ensure_secret_file_ignores,
    missing_secret_file_ignores,
};
#[cfg(windows)]
pub use storage::windows_directory::create_user_only_windows_directory;
pub use user_verification::{
    LocalUserVerification, LocalUserVerificationMethod, LocalUserVerificationRequest,
    LocalUserVerifier, MemoryLocalUserVerifier, UnavailableLocalUserVerifier,
    local_auth_test_overrides_enabled,
};

#[cfg(target_os = "linux")]
pub use linux_local_authentication::{
    LocalAuthError as LinuxLocalAuthError, evaluate_local_user as linux_evaluate_local_user,
};
#[cfg(target_os = "linux")]
pub use linux_user_verifier::LinuxLocalUserVerifier;

#[cfg(target_os = "macos")]
pub use macos_local_authentication::{LocalAuthError, evaluate_local_user};
#[cfg(target_os = "macos")]
pub use macos_user_verifier::MacosLocalUserVerifier;

#[cfg(target_os = "windows")]
pub use agent_pipe::{create_agent_pipe_server_with_sddl, open_verified_agent_pipe_client};
#[cfg(target_os = "windows")]
pub use agent_pipe::{current_user_sid_string, default_agent_pipe_name};
#[cfg(target_os = "windows")]
pub use windows_local_authentication::{
    LocalAuthError as WindowsLocalAuthError, evaluate_local_user as windows_evaluate_local_user,
};
#[cfg(target_os = "windows")]
pub use windows_user_verifier::WindowsLocalUserVerifier;

// Re-exports of crate-private helpers used by `tests.rs`.
#[cfg(test)]
pub(crate) use master_key::{decode_key, encode_key, master_key_account};

/// Returns the current platform name used in diagnostics.
#[must_use]
pub const fn platform_name() -> &'static str {
    std::env::consts::OS
}

#[cfg(target_os = "macos")]
static MACOS_KEYCHAIN_INTERACTION_STATE: std::sync::Mutex<MacosKeychainInteractionState> =
    std::sync::Mutex::new(MacosKeychainInteractionState { depth: 0, previous_allowed: true });

#[cfg(target_os = "macos")]
struct MacosKeychainInteractionState {
    depth: usize,
    previous_allowed: bool,
}

#[cfg(target_os = "macos")]
struct KeychainInteractionGuard;

#[cfg(target_os = "macos")]
impl Drop for KeychainInteractionGuard {
    fn drop(&mut self) {
        if let Ok(mut state) = MACOS_KEYCHAIN_INTERACTION_STATE.lock() {
            state.depth = state.depth.saturating_sub(1);
            if state.depth == 0 && state.previous_allowed && !keyring_prompts_disabled() {
                set_macos_keychain_interaction_allowed(true);
            }
        }
    }
}

thread_local! {
    /// Depth of [`without_keyring_prompts`] scopes on this thread.
    static SILENT_KEYRING_DEPTH: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// Returns whether OS keychain prompts are disabled: by `LOCKET_NO_PROMPT`, or
/// on this thread by a [`without_keyring_prompts`] scope.
#[must_use]
pub fn keyring_prompts_disabled() -> bool {
    SILENT_KEYRING_DEPTH.with(|depth| depth.get() > 0) || no_prompt_env()
}

/// Runs `operation` with OS keychain prompts disabled on this thread.
///
/// As with `LOCKET_NO_PROMPT=1`, an item that would need a dialog fails with
/// [`PlatformError::KeyringInteractionRequired`] instead of showing one.
pub fn without_keyring_prompts<T>(operation: impl FnOnce() -> T) -> T {
    struct Reset;
    impl Drop for Reset {
        fn drop(&mut self) {
            SILENT_KEYRING_DEPTH.with(|depth| depth.set(depth.get().saturating_sub(1)));
        }
    }
    // The scope ends before the interaction guard drops, so that guard can
    // allow keychain interaction again.
    without_keyring_user_interaction(|| {
        SILENT_KEYRING_DEPTH.with(|depth| depth.set(depth.get() + 1));
        let _reset = Reset;
        operation()
    })
}

fn no_prompt_env() -> bool {
    std::env::var("LOCKET_NO_PROMPT").is_ok_and(|value| {
        let normalized = value.trim();
        !normalized.is_empty()
            && !normalized.eq_ignore_ascii_case("0")
            && !normalized.eq_ignore_ascii_case("false")
            && !normalized.eq_ignore_ascii_case("no")
            && !normalized.eq_ignore_ascii_case("off")
    })
}

/// Controls whether OS keychain operations in this process may show modal UI dialogs.
///
/// On macOS this invokes `SecKeychainSetUserInteractionAllowed` so non-interactive
/// invocations fail immediately with `errSecInteractionNotAllowed` instead of blocking
/// on a hidden Keychain ACL dialog. On other platforms this is a no-op.
#[cfg(target_os = "macos")]
pub fn set_keyring_user_interaction_allowed(allowed: bool) {
    if let Ok(mut state) = MACOS_KEYCHAIN_INTERACTION_STATE.lock() {
        state.previous_allowed = allowed;
        if state.depth == 0 {
            set_macos_keychain_interaction_allowed(allowed);
        }
    }
}

/// Controls whether OS keychain operations in this process may show modal UI dialogs.
///
/// On macOS this invokes `SecKeychainSetUserInteractionAllowed`. On this
/// platform it is a no-op.
#[cfg(not(target_os = "macos"))]
pub const fn set_keyring_user_interaction_allowed(_allowed: bool) {}

/// Runs `operation` with OS keychain UI dialogs disabled for the duration of the call.
///
/// Re-entrant and panic-safe: on macOS this calls
/// `SecKeychainSetUserInteractionAllowed(false)` before running `operation` without
/// holding any lock across `operation`, and restores the prior setting once the
/// outermost guard drops (unless `LOCKET_NO_PROMPT` is set).
pub fn without_keyring_user_interaction<T>(operation: impl FnOnce() -> T) -> T {
    #[cfg(target_os = "macos")]
    {
        let _guard = {
            if let Ok(mut state) = MACOS_KEYCHAIN_INTERACTION_STATE.lock() {
                if state.depth == 0 {
                    state.previous_allowed = macos_keychain_interaction_allowed();
                    set_macos_keychain_interaction_allowed(false);
                }
                state.depth += 1;
            }
            KeychainInteractionGuard
        };
        operation()
    }
    #[cfg(not(target_os = "macos"))]
    {
        operation()
    }
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn macos_keychain_interaction_allowed() -> bool {
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainGetUserInteractionAllowed(state: *mut u8) -> i32;
    }
    let mut allowed: u8 = 1;
    // SAFETY: `allowed` is a valid, aligned, writable `Boolean` (`u8`) out-pointer.
    let status = unsafe { SecKeychainGetUserInteractionAllowed(&raw mut allowed) };
    status != 0 || allowed != 0
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn set_macos_keychain_interaction_allowed(allowed: bool) {
    #[link(name = "Security", kind = "framework")]
    unsafe extern "C" {
        fn SecKeychainSetUserInteractionAllowed(state: u8) -> i32;
    }
    // SAFETY: `SecKeychainSetUserInteractionAllowed` takes a macOS `Boolean` (`0` or `1`).
    let _status = unsafe { SecKeychainSetUserInteractionAllowed(u8::from(allowed)) };
}

/// Installs the OS credential store as `keyring-core`'s default backend.
///
/// `keyring-core` 1.0 split the per-platform credential store out of the
/// `keyring` crate into separate provider crates. `Entry::new` returns
/// `NoDefaultStore` until a store has been registered. The first successful
/// call installs the store; subsequent calls are no-ops. Failed calls do
/// not poison the store, so callers may retry after a transient backend
/// failure (for example, Secret Service becoming available later).
///
/// # Errors
///
/// Returns [`PlatformError::Keyring`] if the platform store cannot be
/// constructed (for example, when Secret Service is unavailable on Linux).
/// On targets without a supported credential backend this is a no-op.
pub fn init_platform_keyring() -> Result<(), PlatformError> {
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicBool, Ordering};
    static INSTALLED: AtomicBool = AtomicBool::new(false);
    static GUARD: Mutex<()> = Mutex::new(());

    if keyring_prompts_disabled() {
        set_keyring_user_interaction_allowed(false);
    }

    if INSTALLED.load(Ordering::Acquire) {
        return Ok(());
    }
    let _lock = GUARD.lock().map_err(|_| PlatformError::MemoryPoisoned)?;
    if INSTALLED.load(Ordering::Acquire) {
        return Ok(());
    }
    install_default_credential_store().map_err(PlatformError::Keyring)?;
    INSTALLED.store(true, Ordering::Release);
    Ok(())
}

#[cfg(target_os = "macos")]
fn install_default_credential_store() -> Result<(), keyring_core::Error> {
    let store = apple_native_keyring_store::keychain::Store::new()?;
    keyring_core::set_default_store(store);
    Ok(())
}

#[cfg(target_os = "linux")]
fn install_default_credential_store() -> Result<(), keyring_core::Error> {
    let store = zbus_secret_service_keyring_store::Store::new()?;
    keyring_core::set_default_store(store);
    Ok(())
}

#[cfg(target_os = "windows")]
fn install_default_credential_store() -> Result<(), keyring_core::Error> {
    let store = windows_native_keyring_store::Store::new()?;
    keyring_core::set_default_store(store);
    Ok(())
}

#[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
const fn install_default_credential_store() -> Result<(), keyring_core::Error> {
    Ok(())
}

/// Returns the default [`LocalUserVerifier`] for the current target.
///
/// On macOS this returns [`MacosLocalUserVerifier`], which delegates to
/// `LocalAuthentication.framework` (`docs/specs/crypto.md:192-218`).
/// On Linux this returns [`LinuxLocalUserVerifier`], which delegates to
/// Secret Service through the platform keyring
/// (`linux_local_authentication.rs`).
/// On Windows this returns [`WindowsLocalUserVerifier`], which delegates
/// to Windows Hello `UserConsentVerifier`
/// (`windows_local_authentication.rs`).
/// On every other target this returns [`UnavailableLocalUserVerifier`]
/// so callers fail closed until a platform backend ships.
#[must_use]
pub fn default_local_user_verifier() -> std::sync::Arc<dyn LocalUserVerifier + Send + Sync> {
    #[cfg(target_os = "macos")]
    {
        std::sync::Arc::new(MacosLocalUserVerifier::new())
    }
    #[cfg(target_os = "linux")]
    {
        std::sync::Arc::new(LinuxLocalUserVerifier::new())
    }
    #[cfg(target_os = "windows")]
    {
        std::sync::Arc::new(WindowsLocalUserVerifier::new())
    }
    #[cfg(not(any(target_os = "macos", target_os = "linux", target_os = "windows")))]
    {
        std::sync::Arc::new(UnavailableLocalUserVerifier)
    }
}

/// Returns the local machine's hostname for default device naming.
///
/// Checks `HOSTNAME` and `COMPUTERNAME` environment variables first, then
/// falls back to the OS kernel hostname (`uname`) on Unix so GUI apps launched
/// without a shell environment (such as macOS desktop apps) still resolve a
/// meaningful hostname instead of `"local-device"`.
#[must_use]
pub fn local_hostname() -> Option<String> {
    for var in ["HOSTNAME", "COMPUTERNAME"] {
        if let Ok(value) = std::env::var(var) {
            let trimmed = value.trim();
            if !trimmed.is_empty() {
                return Some(trimmed.strip_suffix(".local").unwrap_or(trimmed).to_owned());
            }
        }
    }
    #[cfg(unix)]
    {
        let nodename = rustix::system::uname().nodename().to_string_lossy().into_owned();
        let trimmed = nodename.trim();
        if !trimmed.is_empty() {
            return Some(trimmed.strip_suffix(".local").unwrap_or(trimmed).to_owned());
        }
    }
    None
}

#[cfg(test)]
#[path = "tests.rs"]
mod tests;
