//! Local agent state, dispatcher, and Unix-domain-socket server.
//!
//! The request dispatcher and shared state are used by every local
//! transport. Unix additionally owns the per-user socket accept loop
//! and peer-credential checks in this module; Windows named-pipe
//! construction lives in `windows_pipe`.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
#[cfg(any(unix, target_os = "windows"))]
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use locket_crypto::KeyBytes;
use locket_platform::{
    KeychainAccessReport, KeyringMasterKeyStore, LocalUserVerificationMethod,
    LocalUserVerificationRequest, LocalUserVerifier, MasterKeyStore,
    PassphraseFallbackMasterKeyStore, PlatformError,
};
use locket_store::{Store, StoreError};
use tokio::io::{AsyncWrite, AsyncWriteExt};
#[cfg(unix)]
use tokio::net::{UnixListener, UnixStream};
use tokio::sync::{Mutex, Notify};
use zeroize::{Zeroize, Zeroizing};

use crate::DEFAULT_MAX_MESSAGE_SIZE;
use crate::envelope::{ErrorEnvelope, RequestEnvelope, ResponseEnvelope, SuccessEnvelope};
use crate::error::ProtocolError;
use crate::framing::decode_request_frame;
use crate::framing::encode_frame;
use crate::grant::PolicyRevision;
use crate::handlers::team_sync;
use crate::keys::{
    KeyError, StoreFileIdentity, StoreIdentityError, cached_master_key, master_key_array,
    open_verified_store, open_verified_store_for_state, open_verified_store_with,
    unwrap_audit_key_with_master,
};
use crate::method::AgentMethod;
use crate::peer_cred::PeerIdentity;
use crate::session_lock::{
    LastLockStatus, LockEvent, LockObserver, SessionLockAudit, SessionLockOutcome,
    SessionLockSource, append_lock_audit,
};
use crate::status::{LockState, RecentAuditStatus, StatusPayload};
use crate::status_stream::StatusHub;
use crate::unlock_cache::{UnlockAuditContext, UnlockEntry, UnlockMethod};

#[cfg(all(test, unix))]
type PeerCredentialValidator =
    dyn Fn(&UnixStream, u32, u64) -> Result<PeerIdentity, SocketServerError> + Send + Sync;

/// Directory name for passphrase-fallback envelopes beside `store.db`.
/// Matches the CLI's `RuntimeContext`, which keeps both in the instance
/// data directory.
const PASSPHRASE_FALLBACK_DIR: &str = "passphrase-fallback";

/// Process-private scratch directory for the passphrase-fallback store of
/// states built without a canonical store (tests and in-process fixtures).
/// It lives under the system temp dir so those states never resolve the
/// instance's data directory, and it is created only when a passphrase
/// envelope is actually written. The start time keeps a reused PID from
/// seeing an earlier process's envelopes.
fn scratch_passphrase_fallback_dir() -> PathBuf {
    static DIR: OnceLock<PathBuf> = OnceLock::new();
    DIR.get_or_init(|| {
        let started = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |elapsed| elapsed.as_nanos());
        std::env::temp_dir().join(format!(
            "locket-agent-{}-{started}-{PASSPHRASE_FALLBACK_DIR}",
            std::process::id()
        ))
    })
    .clone()
}

/// Passphrase-fallback store used by states built without a canonical store.
fn scratch_passphrase_store() -> Arc<PassphraseFallbackMasterKeyStore> {
    Arc::new(PassphraseFallbackMasterKeyStore::new(scratch_passphrase_fallback_dir()))
}

/// In-memory master-key store used by states built without a canonical
/// store, so `seed_master_key` writes never reach the OS Keychain or a
/// `master-keys.v1.json` file.
fn memory_master_key_store() -> Arc<dyn MasterKeyStore + Send + Sync> {
    Arc::new(locket_platform::MemoryMasterKeyStore::default())
}

#[cfg(unix)]
fn current_daemon_uid() -> u32 {
    crate::peer_cred::current_process_uid()
}

#[cfg(not(unix))]
const fn current_daemon_uid() -> u32 {
    0
}

/// Permissions for a freshly bound agent socket — owner-only.
#[cfg(unix)]
const SOCKET_PERMISSIONS_MODE: u32 = 0o600;
/// Permissions for the parent directory that holds the socket — also
/// owner-only so peers can't list/probe it.
#[cfg(unix)]
const SOCKET_PARENT_PERMISSIONS_MODE: u32 = 0o700;

/// Outcome of a single accepted connection's handle loop.
#[cfg(unix)]
#[derive(Debug)]
pub enum ConnectionOutcome {
    /// Client closed the stream cleanly.
    PeerClosed,
    /// We answered one or more requests, then hit an error reading.
    Errored,
    /// The connection was rejected at accept time without a response,
    /// most commonly because the peer's UID did not match the
    /// daemon's.
    Rejected {
        /// Why the connection was dropped.
        reason: SocketServerError,
    },
}

#[cfg(unix)]
impl PartialEq for ConnectionOutcome {
    fn eq(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (Self::PeerClosed, Self::PeerClosed)
                | (Self::Errored, Self::Errored)
                | (Self::Rejected { .. }, Self::Rejected { .. })
        )
    }
}

#[cfg(unix)]
impl Eq for ConnectionOutcome {}

/// Errors returned by the agent socket server.
#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
pub enum SocketServerError {
    /// The configured socket path is already in use by a live owner.
    /// Maps to `LocketError::AgentSocketInUse` (exit 81) at the CLI
    /// boundary.
    #[error("agent socket already bound: {path}")]
    AgentSocketInUse {
        /// Path the second daemon attempted to bind.
        path: PathBuf,
    },
    /// An existing path on the bind chain has wider Unix permissions
    /// than the agent allows. We refuse to silently tighten user
    /// directories because that could mask hostile creation by another
    /// principal; the operator has to fix the perms first.
    #[error("agent socket path {path} has mode {mode:#o}; expected at most {expected:#o}")]
    SocketPathTooWide {
        /// Path whose mode bits are too permissive.
        path: PathBuf,
        /// Mode bits found on disk (lower 9 bits).
        mode: u32,
        /// Maximum allowed mode bits (e.g., `0o700` for parents).
        expected: u32,
    },
    /// The connecting peer's effective UID did not match the daemon's
    /// UID. Maps to [`locket_core::LocketError::AccessDenied`] (exit
    /// 70) at the CLI boundary.
    #[error(
        "agent peer UID {peer_uid} does not match daemon UID {daemon_uid}; refusing cross-user connection"
    )]
    PeerCredentialDenied {
        /// UID reported by the kernel for the connecting peer.
        peer_uid: u32,
        /// UID of the running daemon process.
        daemon_uid: u32,
    },
    /// `bind`/`accept`/permission tweak failed for an OS reason.
    #[error("agent socket I/O error: {0}")]
    Io(#[from] io::Error),
}

/// Configuration for [`bind_socket_listener`].
#[cfg(unix)]
#[derive(Clone, Debug)]
pub struct AgentSocketConfig {
    /// Filesystem path the listener should bind. Parent directory is
    /// created with `0o700` if missing.
    pub path: PathBuf,
    /// Agent version reported on `Status` responses.
    pub agent_version: String,
}

#[cfg(unix)]
impl AgentSocketConfig {
    /// Convenience constructor for tests and direct callers.
    #[must_use]
    pub fn new(path: PathBuf, agent_version: impl Into<String>) -> Self {
        Self { path, agent_version: agent_version.into() }
    }
}

/// Binds the agent's Unix domain socket and tightens permissions.
///
/// Returns [`SocketServerError::AgentSocketInUse`] when a previous
/// listener still owns the path. The caller (the spec-described
/// `locket agent start`) reaps stale sockets and retries; the bare
/// helper here treats `EADDRINUSE` as an in-use error so the caller
/// can decide what to do. This slice does not yet implement the
/// stale-socket cleanup; that lives in the upcoming agent CLI work.
///
/// If the parent directory already exists with mode bits wider than
/// `0o700`, this function refuses to bind with
/// [`SocketServerError::SocketPathTooWide`] rather than silently
/// tightening another principal's directory.
///
/// # Errors
///
/// Returns [`SocketServerError`] when binding, parent-directory
/// creation, or permission tightening fails, or when the parent
/// directory's existing permissions are wider than the agent allows.
#[cfg(unix)]
pub fn bind_socket_listener(config: &AgentSocketConfig) -> Result<UnixListener, SocketServerError> {
    if let Some(parent) = config.path.parent()
        && !parent.as_os_str().is_empty()
    {
        prepare_parent_directory(parent)?;
    }
    reject_socket_symlink(&config.path)?;

    let listener = match UnixListener::bind(&config.path) {
        Ok(listener) => listener,
        Err(error) if error.kind() == io::ErrorKind::AddrInUse => {
            return Err(SocketServerError::AgentSocketInUse { path: config.path.clone() });
        }
        Err(error) => return Err(error.into()),
    };
    std::fs::set_permissions(
        &config.path,
        std::fs::Permissions::from_mode(SOCKET_PERMISSIONS_MODE),
    )?;
    let socket_mode = std::fs::metadata(&config.path)?.permissions().mode() & 0o777;
    if socket_mode & !SOCKET_PERMISSIONS_MODE != 0 {
        return Err(SocketServerError::SocketPathTooWide {
            path: config.path.clone(),
            mode: socket_mode,
            expected: SOCKET_PERMISSIONS_MODE,
        });
    }
    Ok(listener)
}

/// Ensures the socket's parent directory exists and is owner-only.
///
/// If the directory does not exist, it is created with `0o700`. If it
/// already exists with mode bits beyond `0o700`, the bind is refused
/// rather than silently tightened — that prevents an agent start from
/// quietly clamping down a user-owned directory whose wider mode might
/// be intentional (or hostile).
#[cfg(unix)]
fn prepare_parent_directory(parent: &Path) -> Result<(), SocketServerError> {
    let mut prefix = PathBuf::new();
    for component in parent.components() {
        prefix.push(component);
        if prefix == parent {
            reject_socket_symlink(&prefix)?;
        } else {
            reject_untrusted_ancestor_symlink(&prefix)?;
        }
    }
    match std::fs::symlink_metadata(parent) {
        Ok(metadata) => {
            let mode = metadata.permissions().mode() & 0o777;
            if mode & !SOCKET_PARENT_PERMISSIONS_MODE != 0 {
                return Err(SocketServerError::SocketPathTooWide {
                    path: parent.to_path_buf(),
                    mode,
                    expected: SOCKET_PARENT_PERMISSIONS_MODE,
                });
            }
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            std::fs::create_dir_all(parent)?;
            std::fs::set_permissions(
                parent,
                std::fs::Permissions::from_mode(SOCKET_PARENT_PERMISSIONS_MODE),
            )?;
        }
        Err(error) => return Err(error.into()),
    }
    Ok(())
}

#[cfg(unix)]
fn reject_socket_symlink(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!("agent socket path contains a symlink: {}", path.display()),
        )),
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn reject_untrusted_ancestor_symlink(path: &Path) -> io::Result<()> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            if is_root_system_symlink(path, &metadata) {
                Ok(())
            } else {
                Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("agent socket path contains a symlink: {}", path.display()),
                ))
            }
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error),
    }
}

#[cfg(unix)]
fn is_root_system_symlink(path: &Path, metadata: &std::fs::Metadata) -> bool {
    let is_os_compat_path = matches!(path.to_str(), Some("/tmp" | "/var" | "/etc" | "/var/run"));
    if !is_os_compat_path || metadata.uid() != 0 {
        return false;
    }
    let Some(parent) = path.parent() else {
        return false;
    };
    std::fs::symlink_metadata(parent).is_ok_and(|parent_meta| {
        !parent_meta.file_type().is_symlink()
            && parent_meta.uid() == 0
            && (parent_meta.permissions().mode() & 0o022) == 0
    })
}

#[derive(Clone, serde::Serialize)]
pub struct UserVerificationAudit {
    required: bool,
    satisfied: bool,
    verified: bool,
    method: Option<LocalUserVerificationMethod>,
    #[serde(skip_serializing_if = "Option::is_none")]
    verified_at_unix_nanos: Option<i64>,
}

impl UserVerificationAudit {
    pub const fn not_required() -> Self {
        Self {
            required: false,
            satisfied: false,
            verified: false,
            method: None,
            verified_at_unix_nanos: None,
        }
    }
}

/// State shared across every accepted connection.
#[derive(Clone)]
pub struct AgentSocketState {
    /// Agent version string reported on `Status` responses.
    pub agent_version: String,
    /// UID of the running daemon process, used to validate peer
    /// credentials on every accept.
    pub daemon_uid: u32,
    #[cfg(any(unix, target_os = "windows"))]
    connections: Arc<AtomicU64>,
    canonical_store_path: Option<PathBuf>,
    canonical_store_identity: Arc<OnceLock<StoreFileIdentity>>,
    pub(crate) enforce_daemon_user_verification: bool,
    user_verifier: Arc<dyn LocalUserVerifier + Send + Sync>,
    user_config_path: Option<PathBuf>,
    unlock_config_path: Option<PathBuf>,
    /// Per-project unlock-key cache populated by `Unlock` and cleared
    /// by `Lock`. Status responses derive `lock_state` and
    /// `unlock_ttl_seconds` from the live entries here.
    pub unlock_cache: Arc<Mutex<crate::unlock_cache::UnlockCache>>,
    /// Live process-bound grant records. `RequestGrant` inserts new
    /// rows, `RevokeGrant` and `ExpireGrant` remove them, and
    /// `Status` responses surface `live_grant_count` from this table.
    pub grants: Arc<Mutex<crate::grant::GrantTable>>,
    /// Single-use `RUN_POLICY` audit reservations. They survive unlock TTL
    /// expiry so long runs still record their outcome, and are discarded by
    /// explicit and session locks.
    pub run_audits: Arc<Mutex<crate::mutations::RunAuditReservations>>,
    /// Metadata-only runtime session snapshots used by desktop views.
    pub runtime_sessions: Arc<Mutex<Vec<crate::runtime_sessions::RuntimeSessionSnapshot>>>,
    /// Metadata-only saved command policy snapshots used by desktop views.
    pub command_policies: Arc<Mutex<Vec<crate::policies::CommandPolicySnapshot>>>,
    /// Compact tray/status counters that are produced by agent activity
    /// and do not contain names or values.
    status_metrics: Arc<Mutex<StatusMetrics>>,
    /// Native session observer availability, metadata only.
    session_monitoring: Arc<Mutex<Option<String>>>,
    /// TTL-bound, names-only IDE env-session registry populated by
    /// `RegisterIdeEnvSession` and consumed by `IdeEnvSession` lookups.
    /// Values never enter this map: only the env-name allow-list and
    /// TTL.
    pub ide_env_sessions: Arc<Mutex<crate::ide_env_session::IdeEnvSessionRegistry>>,
    /// OS keychain (or test-injected) master-key store. The agent
    /// unwraps client-less unlocks against this store; the unwrapped
    /// key is then cached via `unlock_cache`.
    pub master_key_store: Arc<dyn MasterKeyStore + Send + Sync>,
    /// Passphrase-fallback envelope store consulted when the keychain
    /// returns `MasterKeyNotFound` and the client supplied a passphrase.
    pub passphrase_store: Arc<PassphraseFallbackMasterKeyStore>,
    /// Server-side fan-out hub for `SubscribeStatus` streams.
    pub status_hub: StatusHub,
    renewal_status_pending: Arc<std::sync::atomic::AtomicBool>,
    /// In-band shutdown notification used by daemon transports.
    pub shutdown: Arc<Notify>,
    /// Serializes native session transitions with key/grant creation. Each
    /// block reason remains active until its matching OS resume notification.
    pub(crate) session_gate: Arc<Mutex<BTreeSet<&'static str>>>,
    /// Serialize configuration, disconnect, sync, and reconciliation per project.
    /// Disconnect waits for the active sync worker before clearing the backend.
    pub(crate) team_sync_locks: Arc<Mutex<BTreeMap<String, Arc<Mutex<()>>>>>,
    /// Why and when each project was last locked, metadata only. A later lock
    /// of the same project replaces its record.
    last_locks: Arc<Mutex<BTreeMap<String, LastLockStatus>>>,
    /// Daemon callback run on lock events, such as the `agent.log` writer.
    lock_observer: Option<LockObserver>,
    /// Counts expiry work for deterministic idle-work regression checks.
    #[cfg(test)]
    pub(crate) expiry_checks: Arc<std::sync::atomic::AtomicUsize>,
    #[cfg(test)]
    pub(crate) test_expiry_clock_offset: Arc<std::sync::atomic::AtomicI64>,
    /// Test hook overriding the heartbeat cadence so unit tests can run
    /// with millisecond cadence rather than 30-second waits.
    #[cfg(all(test, unix))]
    pub test_heartbeat_interval: Arc<Mutex<Option<std::time::Duration>>>,
    /// Test hook that lets socket tests inject spoofed peer UIDs
    /// without requiring root or a second local user.
    #[cfg(all(test, unix))]
    peer_credential_validator: Arc<PeerCredentialValidator>,
}

impl AgentSocketState {
    /// Builds the daemon state for the canonical store at `store_path`.
    ///
    /// This is the only default that wires persistent key storage: project
    /// master keys use the OS Keychain with wrapped keys in
    /// `master-keys.v1.json` beside `store.db`, passphrase-fallback
    /// envelopes live in `passphrase-fallback/` beside `store.db`, and the
    /// daemon refuses requests for any other store. `locket agent serve`
    /// uses it; tests use [`Self::locked`] or [`Self::with_stores`].
    #[must_use]
    pub fn for_canonical_store(agent_version: impl Into<String>, store_path: &Path) -> Self {
        let data_dir = store_path.parent().unwrap_or_else(|| Path::new(""));
        Self::with_stores(
            agent_version,
            current_daemon_uid(),
            Arc::new(KeyringMasterKeyStore::beside_store(store_path)),
            Arc::new(PassphraseFallbackMasterKeyStore::new(data_dir.join(PASSPHRASE_FALLBACK_DIR))),
        )
        .with_canonical_store_path(store_path.to_path_buf())
    }

    /// Builds a locked state with an empty unlock cache and no persistent
    /// key storage.
    ///
    /// Master keys live in memory and passphrase-fallback envelopes in a
    /// process-private directory under the system temp dir, so tests and
    /// in-process fixtures never touch the OS Keychain or the instance's
    /// data directory. The daemon UID is captured from the live process.
    /// Daemons use [`Self::for_canonical_store`].
    #[must_use]
    pub fn locked(agent_version: impl Into<String>) -> Self {
        Self::with_daemon_uid(agent_version, current_daemon_uid())
    }

    /// Same as [`Self::locked`] with an explicit daemon UID. Tests use
    /// this to drive the peer-validation rejection path without running
    /// as a different user.
    #[must_use]
    pub fn with_daemon_uid(agent_version: impl Into<String>, daemon_uid: u32) -> Self {
        Self::with_stores(
            agent_version,
            daemon_uid,
            memory_master_key_store(),
            scratch_passphrase_store(),
        )
    }

    /// Builds an initial state with explicit master-key and passphrase
    /// fallback stores. [`Self::for_canonical_store`] injects the OS
    /// Keychain and the passphrase fallback beside `store.db`; tests
    /// inject in-memory stores and temp directories.
    #[must_use]
    pub fn with_stores(
        agent_version: impl Into<String>,
        daemon_uid: u32,
        master_key_store: Arc<dyn MasterKeyStore + Send + Sync>,
        passphrase_store: Arc<PassphraseFallbackMasterKeyStore>,
    ) -> Self {
        let agent_version = agent_version.into();
        let status_hub = StatusHub::new(StatusPayload::locked(agent_version.clone()));
        Self {
            agent_version,
            daemon_uid,
            #[cfg(any(unix, target_os = "windows"))]
            connections: Arc::new(AtomicU64::new(1)),
            canonical_store_path: None,
            canonical_store_identity: Arc::new(OnceLock::new()),
            enforce_daemon_user_verification: false,
            user_verifier: Arc::new(locket_platform::UnavailableLocalUserVerifier),
            user_config_path: None,
            unlock_config_path: None,
            unlock_cache: Arc::new(Mutex::new(crate::unlock_cache::UnlockCache::default())),
            grants: Arc::new(Mutex::new(crate::grant::GrantTable::default())),
            run_audits: Arc::new(Mutex::new(crate::mutations::RunAuditReservations::default())),
            runtime_sessions: Arc::new(Mutex::new(Vec::new())),
            command_policies: Arc::new(Mutex::new(Vec::new())),
            status_metrics: Arc::new(Mutex::new(StatusMetrics::default())),
            session_monitoring: Arc::new(Mutex::new(None)),
            ide_env_sessions: crate::ide_env_session::new_registry(),
            master_key_store,
            passphrase_store,
            status_hub,
            renewal_status_pending: Arc::default(),
            shutdown: Arc::new(Notify::new()),
            session_gate: Arc::new(Mutex::new(BTreeSet::new())),
            team_sync_locks: Arc::new(Mutex::new(BTreeMap::new())),
            last_locks: Arc::new(Mutex::new(BTreeMap::new())),
            lock_observer: None,
            #[cfg(test)]
            expiry_checks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            #[cfg(test)]
            test_expiry_clock_offset: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            #[cfg(all(test, unix))]
            test_heartbeat_interval: Arc::new(Mutex::new(None)),
            #[cfg(all(test, unix))]
            peer_credential_validator: Arc::new(crate::peer_cred::validate_peer_stream),
        }
    }

    /// Test-only constructor that lets tests inject a shared unlock
    /// cache so they can pre-populate entries before driving the
    /// dispatcher.
    #[cfg(test)]
    pub fn for_tests(
        agent_version: impl Into<String>,
        daemon_uid: u32,
        cache: Arc<Mutex<crate::unlock_cache::UnlockCache>>,
    ) -> Self {
        let agent_version = agent_version.into();
        let status_hub = StatusHub::new(StatusPayload::locked(agent_version.clone()));
        Self {
            agent_version,
            daemon_uid,
            #[cfg(any(unix, target_os = "windows"))]
            connections: Arc::new(AtomicU64::new(1)),
            canonical_store_path: None,
            canonical_store_identity: Arc::new(OnceLock::new()),
            enforce_daemon_user_verification: false,
            user_verifier: Arc::new(locket_platform::UnavailableLocalUserVerifier),
            user_config_path: None,
            unlock_config_path: None,
            unlock_cache: cache,
            grants: Arc::new(Mutex::new(crate::grant::GrantTable::default())),
            run_audits: Arc::new(Mutex::new(crate::mutations::RunAuditReservations::default())),
            runtime_sessions: Arc::new(Mutex::new(Vec::new())),
            command_policies: Arc::new(Mutex::new(Vec::new())),
            status_metrics: Arc::new(Mutex::new(StatusMetrics::default())),
            session_monitoring: Arc::new(Mutex::new(None)),
            ide_env_sessions: crate::ide_env_session::new_registry(),
            master_key_store: memory_master_key_store(),
            passphrase_store: scratch_passphrase_store(),
            status_hub,
            renewal_status_pending: Arc::default(),
            shutdown: Arc::new(Notify::new()),
            session_gate: Arc::new(Mutex::new(BTreeSet::new())),
            team_sync_locks: Arc::new(Mutex::new(BTreeMap::new())),
            last_locks: Arc::new(Mutex::new(BTreeMap::new())),
            lock_observer: None,
            expiry_checks: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            test_expiry_clock_offset: Arc::new(std::sync::atomic::AtomicI64::new(0)),
            #[cfg(unix)]
            test_heartbeat_interval: Arc::new(Mutex::new(None)),
            #[cfg(unix)]
            peer_credential_validator: Arc::new(crate::peer_cred::validate_peer_stream),
        }
    }

    /// Restricts requests to the configured store. If it does not exist yet, pin
    /// its identity on first use after the CLI initializes it.
    #[must_use]
    pub fn with_canonical_store_path(mut self, path: PathBuf) -> Self {
        let identity = OnceLock::new();
        if let Ok((_, captured)) = StoreFileIdentity::capture(&path) {
            let _ = identity.set(captured);
        }
        self.canonical_store_path = Some(path);
        self.canonical_store_identity = Arc::new(identity);
        self
    }

    pub(crate) fn canonical_store_path(&self) -> Option<&Path> {
        self.canonical_store_path.as_deref()
    }

    /// Supplies the trusted verifier used for daemon-side user approval.
    #[must_use]
    pub fn with_user_verifier(
        mut self,
        verifier: Arc<dyn LocalUserVerifier + Send + Sync>,
    ) -> Self {
        self.user_verifier = verifier;
        self
    }

    /// Runs `observer` on each lock event that cleared a vault or grant, and
    /// on every explicit lock. The daemon passes its `agent.log` writer.
    #[must_use]
    pub fn with_lock_observer(mut self, observer: LockObserver) -> Self {
        self.lock_observer = Some(observer);
        self
    }

    /// Requires fresh platform verification for sensitive local authorization.
    #[must_use]
    pub const fn with_daemon_user_verification(mut self, enforce: bool) -> Self {
        self.enforce_daemon_user_verification = enforce;
        self
    }

    /// Supplies the daemon's trusted user configuration path.
    #[must_use]
    pub fn with_user_config_path(mut self, path: PathBuf) -> Self {
        self.user_config_path = Some(path);
        self
    }

    /// Supplies the daemon's trusted config file for unlock limits.
    #[must_use]
    pub fn with_unlock_config_path(mut self, path: PathBuf) -> Self {
        self.unlock_config_path = Some(path);
        self
    }

    pub(crate) fn open_store(
        &self,
        requested: &Path,
        project_pin: Option<&StoreFileIdentity>,
        read_only: bool,
    ) -> Result<(Store, StoreFileIdentity), StoreIdentityError> {
        let (path, identity) = self.validate_store_path(requested)?;
        if project_pin.is_some_and(|pin| pin != &identity) {
            return Err(StoreIdentityError::Mismatch);
        }
        open_verified_store_with(&path, Some(&identity), read_only)
    }

    pub(crate) fn user_config_path(&self) -> Option<&Path> {
        self.user_config_path.as_deref()
    }

    pub(crate) fn verification_required(
        &self,
        store: Option<&Store>,
        project_id: &str,
        actions: &[&str],
    ) -> Result<bool, ()> {
        if self.enforce_daemon_user_verification {
            return Ok(true);
        }
        crate::config::requires_user_verification(
            self.user_config_path.as_deref(),
            store,
            project_id,
            actions,
        )
        .map_err(|_| ())
    }

    pub(crate) async fn verify_local_user(
        &self,
        request: &RequestEnvelope,
        action: &'static str,
        reason: impl Into<String>,
    ) -> Result<UserVerificationAudit, ResponseEnvelope> {
        let verifier = Arc::clone(&self.user_verifier);
        let ceremony = LocalUserVerificationRequest::new(action, reason);
        let result = tokio::task::spawn_blocking(move || verifier.verify_user(&ceremony)).await;
        let message = match result {
            Ok(Ok(verification)) => {
                return Ok(UserVerificationAudit {
                    required: true,
                    satisfied: true,
                    verified: true,
                    method: Some(verification.method),
                    verified_at_unix_nanos: Some(
                        i64::try_from(current_unix_nanos()).unwrap_or(i64::MAX),
                    ),
                });
            }
            Ok(Err(PlatformError::LocalUserVerificationUnavailable)) => {
                "local user verification is unavailable on this machine (configure Touch ID, Windows Hello, or polkit)"
            }
            _ => "fresh local user verification failed or timed out",
        };
        Err(error_response(request, "UserVerificationFailed", message))
    }

    fn validate_store_path(&self, path: &Path) -> io::Result<(PathBuf, StoreFileIdentity)> {
        let captured = StoreFileIdentity::capture(path)?;
        if let Some(configured) = &self.canonical_store_path {
            let (trusted_path, current) = StoreFileIdentity::capture(configured)?;
            let pinned = self.canonical_store_identity.get_or_init(|| current.clone());
            if *pinned != current || *pinned != captured.1 {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "store identity mismatch",
                ));
            }
            return Ok((trusted_path, current));
        }
        Ok(captured)
    }

    /// Test-only helper that writes `master_key` into the agent's
    /// master-key store under `project_id`. Lets tests drive the
    /// `Unlock` RPC without ever touching the real OS keychain.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError`] when the injected master-key store
    /// cannot persist the test key.
    #[cfg(test)]
    pub fn seed_master_key(
        &self,
        project_id: &str,
        master_key: &locket_crypto::KeyBytes,
    ) -> Result<(), PlatformError> {
        self.master_key_store.store_master_key(project_id, master_key)
    }

    /// Test-only override for peer credential validation. The live
    /// socket is still used, but the peer UID passed into the policy is
    /// supplied by the test so cross-user outcomes are deterministic.
    #[cfg(all(test, unix))]
    #[must_use]
    pub fn with_test_peer_uid(mut self, peer_uid: u32) -> Self {
        self.peer_credential_validator = Arc::new(move |_stream, daemon_uid, connection_id| {
            crate::peer_cred::validate_peer_uid(peer_uid, daemon_uid)?;
            Ok(PeerIdentity::new(peer_uid, None, connection_id))
        });
        self
    }

    /// Test-only override for the heartbeat cadence. Setting this
    /// before a `SubscribeStatus` connection is accepted lets unit
    /// tests run with millisecond cadence rather than 30-second waits.
    #[cfg(all(test, unix))]
    pub async fn set_test_heartbeat_interval(&self, interval: std::time::Duration) {
        *self.test_heartbeat_interval.lock().await = Some(interval);
    }

    /// Test-only seed for metadata-only runtime session snapshots.
    #[cfg(test)]
    pub async fn set_runtime_sessions_for_tests(
        &self,
        sessions: Vec<crate::runtime_sessions::RuntimeSessionSnapshot>,
    ) {
        *self.runtime_sessions.lock().await = sessions;
    }

    /// Test-only seed for metadata-only command policy snapshots.
    #[cfg(test)]
    pub async fn set_command_policies_for_tests(
        &self,
        policies: Vec<crate::policies::CommandPolicySnapshot>,
    ) {
        *self.command_policies.lock().await = policies;
    }

    /// Builds the metadata-only `Status` payload from the current
    /// unlock-cache state. The reported `unlock_ttl_seconds` is the
    /// time until the first vault locks. The agent reports `Locked` when
    /// no live entry remains.
    pub async fn status_snapshot(&self, now_unix_nanos: i128) -> StatusPayload {
        self.status_snapshot_inner(now_unix_nanos, false).await
    }

    async fn status_snapshot_inner(&self, now_unix_nanos: i128, publish: bool) -> StatusPayload {
        let mut cache = self.unlock_cache.lock().await;
        let expiry = self.expire_cached_unlocks(&mut cache, now_unix_nanos).await;
        let snapshot = self.snapshot_from_cache(&cache, now_unix_nanos).await;
        drop(cache);
        if publish && matches!(expiry, Ok(0)) {
            self.status_hub.publish(snapshot.clone()).await;
        }
        snapshot
    }

    async fn snapshot_from_cache(
        &self,
        cache: &crate::unlock_cache::UnlockCache,
        now_unix_nanos: i128,
    ) -> StatusPayload {
        let summary = live_unlock_status(cache);
        let grant_count = {
            let grants = self.grants.lock().await;
            grants.live_count(None, now_unix_nanos)
        };
        let running_session_count = {
            let sessions = self.runtime_sessions.lock().await;
            sessions.iter().filter(|session| session.ended_at.is_none()).count()
        };
        let last_lock = if summary.is_some() {
            None
        } else {
            self.last_locks
                .lock()
                .await
                .values()
                .max_by_key(|record| record.locked_at_unix)
                .cloned()
        };
        let metrics = self.status_metrics.lock().await;
        StatusPayload {
            lock_state: if summary.is_some() { LockState::Unlocked } else { LockState::Locked },
            project_id: None,
            profile_name: None,
            live_grant_count: u32::try_from(grant_count).unwrap_or(u32::MAX),
            agent_version: self.agent_version.clone(),
            session_monitoring: self.session_monitoring.lock().await.clone(),
            core_dump_hardening: Some(locket_platform::core_dump_hardening_state().to_string()),
            unlock_ttl_seconds: summary.as_ref().map(|entry| entry.remaining_seconds),
            unlock_idle_seconds: summary.as_ref().and_then(|entry| entry.idle_seconds),
            unlock_max_seconds: summary.as_ref().map(|entry| entry.max_seconds),
            unlocked_until_unix: summary.map(|entry| unix_seconds(entry.expires_at)),
            last_lock,
            running_session_count: u32::try_from(running_session_count).unwrap_or(u32::MAX),
            scan_warning_count: metrics.scan_warning_count,
            scan_warning_count_known: true,
            recent_audit_status: metrics.recent_audit_status,
            pinned_reference_warning_count: metrics.pinned_reference_warning_count,
        }
    }

    /// Records whether the daemon is receiving native session-lock events.
    pub async fn set_session_monitoring_status(&self, status: impl Into<String>) {
        *self.session_monitoring.lock().await = Some(status.into());
        self.publish_status_snapshot(current_unix_nanos()).await;
    }

    /// Builds project-scoped health without borrowing another project's unlock.
    /// Profile labels are resolved by the caller against local project metadata.
    pub async fn status_snapshot_for_project(&self, project_id: &str, now: i128) -> StatusPayload {
        let mut snapshot = self.status_snapshot(now).await;
        snapshot.project_id = Some(project_id.to_owned());
        let unlock = {
            let cache = self.unlock_cache.lock().await;
            cache
                .lookup(project_id)
                .map(|entry| LiveUnlockStatus::new(entry, tokio::time::Instant::now()))
        };
        snapshot.lock_state =
            if unlock.is_some() { LockState::Unlocked } else { LockState::Locked };
        snapshot.unlock_ttl_seconds = unlock.as_ref().map(|entry| entry.remaining_seconds);
        snapshot.unlock_idle_seconds = unlock.as_ref().and_then(|entry| entry.idle_seconds);
        snapshot.unlock_max_seconds = unlock.as_ref().map(|entry| entry.max_seconds);
        snapshot.unlocked_until_unix = unlock.as_ref().map(|entry| unix_seconds(entry.expires_at));
        snapshot.last_lock = if unlock.is_some() { None } else { self.last_lock(project_id).await };
        snapshot.live_grant_count =
            u32::try_from(self.grants.lock().await.live_count(Some(project_id), now))
                .unwrap_or(u32::MAX);
        snapshot.running_session_count = u32::try_from(
            self.runtime_sessions
                .lock()
                .await
                .iter()
                .filter(|session| session.project_id == project_id && session.ended_at.is_none())
                .count(),
        )
        .unwrap_or(u32::MAX);
        // These metrics are global; unknown is more accurate than presenting a
        // different project's audit/scan result as this project's health.
        // Preserve the global warning signal for the application tray, but mark
        // it unknown for project-specific summaries.
        snapshot.scan_warning_count_known = false;
        snapshot.recent_audit_status = RecentAuditStatus::Unknown;
        snapshot.pinned_reference_warning_count = 0;
        snapshot
    }

    pub(crate) async fn publish_status_snapshot(&self, now_unix_nanos: i128) -> StatusPayload {
        self.status_snapshot_inner(now_unix_nanos, true).await
    }

    /// Records the latest unresolved scan-warning count for compact
    /// status/tray clients. A zero-count scan clears the warning state.
    pub(crate) async fn record_scan_warning_count(&self, count: u32) {
        let mut metrics = self.status_metrics.lock().await;
        metrics.scan_warning_count = count;
        metrics.recent_audit_status = RecentAuditStatus::Ok;
    }

    /// Clears unlocked key material, grants, and IDE sessions for a lock event.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] when a cached project has audit context
    /// and its `LOCK` row cannot be appended.
    pub async fn lock_for_session_event(
        &self,
        source: SessionLockSource,
        now_unix_nanos: i128,
    ) -> Result<SessionLockOutcome, StoreError> {
        let gate = self.session_gate.lock().await;
        let outcome = self.lock_projects(None, source, now_unix_nanos).await;
        drop(gate);
        outcome
    }

    // Called while holding the session gate to serialize eviction with unlock
    // and IDE session registration.
    async fn lock_projects(
        &self,
        project: Option<&str>,
        source: SessionLockSource,
        now: i128,
    ) -> Result<SessionLockOutcome, StoreError> {
        let entries = {
            let mut cache = self.unlock_cache.lock().await;
            match project {
                Some(project) => cache
                    .evict(project)
                    .map(|entry| (project.to_owned(), entry))
                    .into_iter()
                    .collect(),
                None => cache.drain(),
            }
        };
        let cached_keys_cleared = entries.len();
        let material = lock_audit_material(&entries);
        self.record_last_locks(source, now, &entries).await;
        drop(entries);
        let live_grants_revoked = {
            let mut grants = self.grants.lock().await;
            if let Some(project) = project {
                grants.revoke_for_project(project)
            } else {
                let count = grants.len();
                grants.clear();
                count
            }
        };
        {
            let mut sessions = self.ide_env_sessions.lock().await;
            match project {
                Some(project) => sessions.revoke_project(project),
                None => sessions.clear(),
            };
        }
        {
            let mut run_audits = self.run_audits.lock().await;
            match project {
                Some(project) => {
                    run_audits.revoke_for_project(project);
                }
                None => run_audits.clear(),
            }
        }
        let outcome = SessionLockOutcome { cached_keys_cleared, live_grants_revoked };
        if outcome.changed() {
            self.publish_status_snapshot(now).await;
        }
        if outcome.changed() || source == SessionLockSource::Explicit {
            self.notify_lock_observer(source, outcome, now);
        }
        append_lock_audits(source, now, outcome, &material)?;
        Ok(outcome)
    }

    /// Dates expiry records at the vault's own deadline.
    async fn record_last_locks(
        &self,
        source: SessionLockSource,
        now: i128,
        entries: &[(String, UnlockEntry)],
    ) {
        if entries.is_empty() {
            return;
        }
        let mut last_locks = self.last_locks.lock().await;
        for (project_id, entry) in entries {
            let locked_at =
                if matches!(source, SessionLockSource::IdleExpired | SessionLockSource::TtlExpired)
                {
                    entry.expires_at_unix_nanos()
                } else {
                    now
                };
            last_locks.insert(
                project_id.clone(),
                LastLockStatus {
                    source,
                    locked_at_unix: unix_seconds(locked_at),
                    unlocked_at_unix: Some(unix_seconds(entry.unlocked_at_unix_nanos())),
                    ttl_seconds: Some(entry.ttl().as_secs()),
                },
            );
        }
    }

    // Runs before the audit append, which can fail: the log line matters most then.
    fn notify_lock_observer(
        &self,
        source: SessionLockSource,
        outcome: SessionLockOutcome,
        now: i128,
    ) {
        if let Some(observer) = &self.lock_observer {
            observer(&LockEvent {
                source,
                vaults_cleared: outcome.cached_keys_cleared,
                live_grants_revoked: outcome.live_grants_revoked,
                timestamp_unix_nanos: now,
            });
        }
    }

    /// When the agent's live unlock of `project_id` expires, in Unix nanoseconds.
    async fn unlock_expiry(&self, project_id: &str) -> Option<i128> {
        self.unlock_cache.lock().await.lookup(project_id).map(UnlockEntry::expires_at_unix_nanos)
    }

    /// Why and when `project_id` was last locked, if the agent locked it since starting.
    pub async fn last_lock(&self, project_id: &str) -> Option<LastLockStatus> {
        self.last_locks.lock().await.get(project_id).cloned()
    }

    /// Blocks new unlocks/grants throughout a native locked or suspended session.
    /// Resuming clears any old state before permitting new authorization.
    ///
    /// # Errors
    /// Returns an audit error after key erasure and grant revocation.
    pub async fn lock_for_native_session_event(
        &self,
        source: SessionLockSource,
        session_blocked: bool,
        now: i128,
    ) -> Result<SessionLockOutcome, StoreError> {
        let mut gate = self.session_gate.lock().await;
        if session_blocked {
            gate.insert(source.as_str());
        } else {
            gate.remove(source.as_str());
        }
        let outcome = self.lock_projects(None, source, now).await;
        drop(gate);
        outcome
    }

    /// Revokes one project's cached authorization after a team security change.
    /// Serializes with complete unlock/grant requests so in-flight issuance is
    /// removed before returning, while other projects retain their authorization.
    ///
    /// # Errors
    /// Returns an audit storage error after key and grant removal has completed.
    pub(crate) async fn lock_for_team_sync_event(
        &self,
        project: &str,
        now: i128,
    ) -> Result<SessionLockOutcome, StoreError> {
        let gate = self.session_gate.lock().await;
        let outcome =
            self.lock_projects(Some(project), SessionLockSource::TeamSyncInvalidated, now).await;
        drop(gate);
        outcome
    }

    // Wall time is used for lock observations and audit metadata only.
    #[allow(clippy::unused_self)]
    fn expiry_now(&self) -> i128 {
        let now = current_unix_nanos();
        #[cfg(test)]
        let now = now
            + i128::from(self.test_expiry_clock_offset.load(std::sync::atomic::Ordering::Relaxed));
        now
    }

    /// Evicts expired project keys, revokes grants, and publishes the resulting status.
    ///
    /// # Errors
    /// Returns an audit storage error after key and grant removal has completed.
    pub async fn expire_unlocks(&self, now: i128) -> Result<usize, StoreError> {
        let mut cache = self.unlock_cache.lock().await;
        self.expire_cached_unlocks(&mut cache, now).await
    }

    // Keep eviction, revocation and expiry audit ordered with new unlocks.
    async fn expire_cached_unlocks(
        &self,
        cache: &mut crate::unlock_cache::UnlockCache,
        now: i128,
    ) -> Result<usize, StoreError> {
        #[cfg(test)]
        self.expiry_checks.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let (idle, hard): (Vec<_>, Vec<_>) = cache
            .drain_expired(tokio::time::Instant::now())
            .into_iter()
            .partition(|(_, entry)| entry.expiry_source() == SessionLockSource::IdleExpired);
        let count = idle.len() + hard.len();
        let mut result = Ok(count);
        for (source, entries) in
            [(SessionLockSource::IdleExpired, idle), (SessionLockSource::TtlExpired, hard)]
        {
            if entries.is_empty() {
                continue;
            }
            let material = lock_audit_material(&entries);
            let mut grants = self.grants.lock().await;
            let mut sessions = self.ide_env_sessions.lock().await;
            let live_grants_revoked = entries
                .iter()
                .map(|(project, _)| {
                    sessions.revoke_project(project);
                    grants.revoke_for_project(project)
                })
                .sum();
            drop(grants);
            drop(sessions);
            let outcome =
                SessionLockOutcome { cached_keys_cleared: entries.len(), live_grants_revoked };
            self.record_last_locks(source, now, &entries).await;
            drop(entries);
            self.notify_lock_observer(source, outcome, now);
            for material in material {
                if let Err(error) =
                    append_lock_audits(source, material.expiry, outcome, &[material])
                {
                    result = Err(error);
                }
            }
        }
        if count > 0 {
            // Publish while the cache is still locked, even if recording the audit failed.
            let snapshot = self.snapshot_from_cache(cache, now).await;
            self.status_hub.publish(snapshot).await;
        }
        result
    }

    // Called after an in-process handoff or successful transport write.
    fn renew_after_delivery(
        &self,
        cache: &mut crate::unlock_cache::UnlockCache,
        delivery: &SecretDelivery,
        delivered_at: tokio::time::Instant,
    ) {
        if !cache.renew_after_delivery(delivery.projects(), delivered_at) {
            return;
        }
        if !self.renewal_status_pending.swap(true, std::sync::atomic::Ordering::AcqRel) {
            let state = self.clone();
            tokio::spawn(async move {
                tokio::time::sleep(Duration::from_millis(100)).await;
                state.renewal_status_pending.store(false, std::sync::atomic::Ordering::Release);
                state.publish_status_snapshot(current_unix_nanos()).await;
            });
        }
    }

    /// Runs daemon-owned key expiry independently of status subscribers.
    #[must_use]
    pub fn spawn_unlock_expiry(&self) -> tokio::task::JoinHandle<()> {
        let state = self.clone();
        tokio::spawn(async move {
            let changed = state.unlock_cache.lock().await.change_notification();
            loop {
                let deadline = state.unlock_cache.lock().await.next_expiry();
                let wait_for_expiry = async {
                    if let Some(deadline) = deadline {
                        tokio::time::sleep_until(deadline).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                };
                tokio::select! {
                    () = state.shutdown.notified() => break,
                    () = changed.notified() => continue,
                    () = wait_for_expiry => {}
                }
                let now = state.expiry_now();
                let _ = state.expire_unlocks(now).await;
            }
        })
    }
}

/// The authorizing vault sessions for a response built by a delivery RPC.
pub struct SecretDelivery {
    projects: Vec<(String, u64)>,
    reference: Option<ReferenceDeliveryAuthorization>,
}

/// Durable policy and store that authorized a prepared reference response.
pub struct ReferenceDeliveryAuthorization {
    pub project_id: String,
    pub revision: PolicyRevision,
    pub store_path: PathBuf,
    pub store_identity: StoreFileIdentity,
}

impl SecretDelivery {
    /// Captures only the vaults that authorized the returned plaintext.
    pub fn authorize(
        request: &RequestEnvelope,
        cache: &crate::unlock_cache::UnlockCache,
        project: &str,
        shared: Option<&str>,
    ) -> Option<Self> {
        if !matches!(request.method(), Ok(AgentMethod::Reveal | AgentMethod::Copy)) {
            return None;
        }
        let projects = Self::capture_projects(cache, project, shared)?;
        Some(Self { projects, reference: None })
    }

    pub(crate) fn authorize_reference(
        cache: &crate::unlock_cache::UnlockCache,
        shared: Option<&str>,
        reference: ReferenceDeliveryAuthorization,
    ) -> Option<Self> {
        let projects = Self::capture_projects(cache, &reference.project_id, shared)?;
        Some(Self { projects, reference: Some(reference) })
    }

    fn capture_projects(
        cache: &crate::unlock_cache::UnlockCache,
        project: &str,
        shared: Option<&str>,
    ) -> Option<Vec<(String, u64)>> {
        std::iter::once(project)
            .chain(shared.filter(|shared| *shared != project))
            .map(|id| cache.lookup(id).map(|entry| (id.to_owned(), entry.unlock_generation())))
            .collect()
    }

    fn projects(&self) -> impl Iterator<Item = &str> + Clone {
        self.projects.iter().map(|(id, _)| id.as_str())
    }

    fn deadline(&self, cache: &crate::unlock_cache::UnlockCache) -> Option<tokio::time::Instant> {
        let mut deadline = None;
        for (project, generation) in &self.projects {
            let entry =
                cache.lookup(project).filter(|entry| entry.unlock_generation() == *generation)?;
            let expiry = entry.deadline();
            deadline = Some(
                deadline.map_or(expiry, |earliest: tokio::time::Instant| earliest.min(expiry)),
            );
        }
        deadline
    }

    fn checked_deadline(
        &self,
        envelope: &RequestEnvelope,
        state: &AgentSocketState,
        cache: &crate::unlock_cache::UnlockCache,
    ) -> Result<tokio::time::Instant, ResponseEnvelope> {
        let deadline =
            self.deadline(cache).ok_or_else(|| unlock_required_for_delivery(envelope))?;
        if let Some(reference) = &self.reference {
            let (store, _) = state
                .open_store(&reference.store_path, Some(&reference.store_identity), true)
                .map_err(|error| store_open_error(envelope, &error))?;
            let current = crate::resolve::approved_policy_document(
                &store,
                &reference.project_id,
                &reference.revision.name,
            );
            if !current.is_ok_and(|policy| policy.revision == reference.revision) {
                return Err(error_response(
                    envelope,
                    "GrantRequired",
                    "policy approval changed before reference delivery. Request a new grant.",
                ));
            }
        }
        if deadline <= tokio::time::Instant::now() {
            return Err(unlock_required_for_delivery(envelope));
        }
        Ok(deadline)
    }
}

struct LockAuditMaterial {
    project_id: String,
    profile_id: Option<String>,
    store_path: PathBuf,
    store_identity: Option<StoreFileIdentity>,
    master_key: zeroize::Zeroizing<Vec<u8>>,
    expiry: i128,
}

fn lock_audit_material(
    entries: &[(String, crate::unlock_cache::UnlockEntry)],
) -> Vec<LockAuditMaterial> {
    entries
        .iter()
        .filter_map(|(project_id, entry)| {
            let context = entry.audit_context()?;
            Some(LockAuditMaterial {
                project_id: project_id.clone(),
                profile_id: context.profile_id.clone(),
                store_path: context.store_path.clone(),
                store_identity: entry.store_identity.clone(),
                master_key: zeroize::Zeroizing::new(entry.key_bytes().to_vec()),
                expiry: entry.expires_at_unix_nanos(),
            })
        })
        .collect()
}

fn append_lock_audits(
    source: SessionLockSource,
    now_unix_nanos: i128,
    outcome: SessionLockOutcome,
    audit_material: &[LockAuditMaterial],
) -> Result<(), StoreError> {
    let timestamp = i64::try_from(now_unix_nanos).unwrap_or(i64::MAX);
    for material in audit_material {
        let (mut store, _) =
            open_verified_store(&material.store_path, material.store_identity.as_ref())?;
        let key_error = || StoreError::AuditIntegrity {
            sequence: 0,
            reason: "project audit key unavailable during lock".into(),
        };
        let master_key = master_key_array(&material.master_key).map_err(|_| key_error())?;
        let audit_key = unwrap_audit_key_with_master(&store, &material.project_id, &master_key)
            .map_err(|_| key_error())?;
        append_lock_audit(
            &mut store,
            &SessionLockAudit {
                project_id: &material.project_id,
                profile_id: material.profile_id.as_deref(),
                audit_key: audit_key.as_ref(),
                source,
                outcome,
                timestamp,
            },
        )?;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
struct StatusMetrics {
    scan_warning_count: u32,
    recent_audit_status: RecentAuditStatus,
    pinned_reference_warning_count: u32,
}

struct LiveUnlockStatus {
    remaining_seconds: u64,
    idle_seconds: Option<u64>,
    max_seconds: u64,
    expires_at: i128,
}

fn live_unlock_status(cache: &crate::unlock_cache::UnlockCache) -> Option<LiveUnlockStatus> {
    let now = tokio::time::Instant::now();
    cache
        .entries_for_status()
        .filter(|entry| !entry.is_expired(now))
        .min_by_key(|entry| entry.deadline())
        .map(|entry| LiveUnlockStatus::new(entry, now))
}

impl LiveUnlockStatus {
    fn new(entry: &UnlockEntry, now: tokio::time::Instant) -> Self {
        let remaining = entry.deadline().saturating_duration_since(now);
        Self {
            remaining_seconds: remaining.as_secs() + u64::from(remaining.subsec_nanos() != 0),
            idle_seconds: entry.idle_timeout().map(|duration| duration.as_secs()),
            max_seconds: entry.ttl().as_secs(),
            expires_at: entry.expires_at_unix_nanos(),
        }
    }
}

/// Handles a single accepted connection.
///
/// Validates peer credentials, reads framed requests, dispatches the
/// appropriate handler, and writes framed responses until the peer closes or
/// a read error occurs.
///
/// A peer whose effective UID does not match the daemon's UID is
/// dropped immediately without any response, so the existence and
/// state of the daemon are not exposed to other principals on the
/// host. Same-user connections are allowed through; the rejection is
/// surfaced through [`ConnectionOutcome::Rejected`] for tests and
/// future audit wiring.
#[cfg(unix)]
pub async fn handle_connection(
    mut stream: UnixStream,
    state: AgentSocketState,
) -> ConnectionOutcome {
    let Some(connection_id) = state.next_connection_id() else {
        return ConnectionOutcome::Errored;
    };
    let peer = match validate_connection_peer(&stream, &state, connection_id) {
        Ok(peer) => peer,
        Err(reason) => return ConnectionOutcome::Rejected { reason },
    };
    let mut buffer = Zeroizing::new(Vec::with_capacity(FRAME_READ_CHUNK_SIZE));
    loop {
        match read_one_frame(&mut stream, &mut buffer).await {
            Ok(None) => return ConnectionOutcome::PeerClosed,
            Ok(Some(envelope)) => {
                if matches!(envelope.method(), Ok(AgentMethod::SubscribeStatus))
                    && envelope.payload.get("auth").is_none()
                {
                    return stream_status(stream, state, envelope.id.clone(), buffer).await;
                }
                if dispatch_and_write(&envelope, &state, peer, &mut stream).await.is_err() {
                    return ConnectionOutcome::Errored;
                }
            }
            Err(_) => return ConnectionOutcome::Errored,
        }
    }
}

#[cfg(any(unix, target_os = "windows"))]
impl AgentSocketState {
    pub(crate) fn next_connection_id(&self) -> Option<u64> {
        self.connections
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |id| id.checked_add(1))
            .ok()
    }
}

#[cfg(unix)]
fn validate_connection_peer(
    stream: &UnixStream,
    state: &AgentSocketState,
    connection_id: u64,
) -> Result<PeerIdentity, SocketServerError> {
    #[cfg(test)]
    {
        (state.peer_credential_validator)(stream, state.daemon_uid, connection_id)
    }
    #[cfg(not(test))]
    {
        crate::peer_cred::validate_peer_stream(stream, state.daemon_uid, connection_id)
    }
}

/// Streams metadata-only status events for the lifetime of a
/// `SubscribeStatus` request.
///
/// Reads from the peer in parallel with the hub: the only request
/// allowed mid-stream is `CancelSubscription`, which closes the
/// connection cleanly. Any other framed request is answered with a
/// redacted `ProtocolError` and then the connection is dropped.
#[cfg(unix)]
async fn stream_status(
    mut stream: UnixStream,
    state: AgentSocketState,
    request_id: String,
    mut buffer: Zeroizing<Vec<u8>>,
) -> ConnectionOutcome {
    let mut subscriber = state.status_hub.subscribe().await;
    #[cfg(test)]
    let heartbeat =
        state.test_heartbeat_interval.lock().await.unwrap_or(std::time::Duration::from_secs(
            crate::status::STATUS_HEARTBEAT_INTERVAL_SECS,
        ));
    #[cfg(not(test))]
    let heartbeat = std::time::Duration::from_secs(crate::status::STATUS_HEARTBEAT_INTERVAL_SECS);

    loop {
        tokio::select! {
            event = subscriber.next_event_with_heartbeat(heartbeat) => {
                let Some(mut event) = event else { return ConnectionOutcome::Errored; };
                if event.is_heartbeat() || event.sequence == 1 {
                    let _ = state.expire_unlocks(current_unix_nanos()).await;
                    if event.status.lock_state == LockState::Unlocked {
                        let cache = state.unlock_cache.lock().await;
                        let summary = live_unlock_status(&cache);
                        drop(cache);
                        event.status.unlock_ttl_seconds = summary.as_ref().map(|entry| entry.remaining_seconds);
                        event.status.unlock_idle_seconds = summary.as_ref().and_then(|entry| entry.idle_seconds);
                        event.status.unlock_max_seconds = summary.as_ref().map(|entry| entry.max_seconds);
                        event.status.unlocked_until_unix = summary.map(|entry| unix_seconds(entry.expires_at));
                    }
                }
                let Ok(payload) = serde_json::to_value(&event) else {
                    return ConnectionOutcome::Errored;
                };
                let response = ResponseEnvelope::Success(SuccessEnvelope::new(
                    request_id.clone(),
                    payload,
                ));
                if !write_response(&mut stream, &response).await {
                    return ConnectionOutcome::Errored;
                }
            }
            read = read_one_frame(&mut stream, &mut buffer) => {
                match read {
                    Ok(None) => return ConnectionOutcome::PeerClosed,
                    Ok(Some(envelope)) => {
                        if matches!(envelope.method(), Ok(AgentMethod::CancelSubscription))
                            && envelope.payload.get("auth").is_none()
                        {
                            return ConnectionOutcome::PeerClosed;
                        }
                        let response = error_response(
                            &envelope,
                            "ProtocolError",
                            "only CancelSubscription is allowed mid-stream",
                        );
                        let _ = write_response(&mut stream, &response).await;
                        return ConnectionOutcome::Errored;
                    }
                    Err(_) => return ConnectionOutcome::Errored,
                }
            }
        }
    }
}

pub(super) const FRAME_READ_CHUNK_SIZE: usize = 16 * 1024;

// Shared by Unix sockets and Windows pipes. Reads are cancellation-safe:
// an incomplete frame stays in the caller's buffer between polls.
pub(super) async fn read_one_frame<R: tokio::io::AsyncRead + Unpin>(
    stream: &mut R,
    buffer: &mut Zeroizing<Vec<u8>>,
) -> Result<Option<RequestEnvelope>, io::Error> {
    loop {
        let read_limit = if let Some(prefix) = buffer.first_chunk::<4>() {
            let length = u32::from_le_bytes(*prefix) as usize;
            if length > DEFAULT_MAX_MESSAGE_SIZE {
                let error =
                    ProtocolError::MessageTooLarge { length, maximum: DEFAULT_MAX_MESSAGE_SIZE };
                return Err(io::Error::new(io::ErrorKind::InvalidData, error));
            }
            let total_len = 4 + length;
            if buffer.len() >= total_len {
                let decoded = decode_request_frame(buffer, DEFAULT_MAX_MESSAGE_SIZE)
                    .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error));
                // Wipe both the consumed bytes and any duplicate tail left
                // by compacting queued bytes towards the start of the buffer.
                buffer[..total_len].zeroize();
                let remaining = buffer.len() - total_len;
                buffer.copy_within(total_len.., 0);
                buffer[remaining..].zeroize();
                buffer.truncate(remaining);
                return decoded.map(|(envelope, _)| Some(envelope));
            }
            let missing = total_len - buffer.len();
            if buffer.capacity() < total_len {
                // Move the incomplete frame into a pre-sized buffer. Dropping
                // the previous wrapper wipes the old allocation before freeing it.
                let mut reserved = Zeroizing::new(Vec::with_capacity(total_len));
                reserved.extend_from_slice(buffer);
                *buffer = reserved;
            }
            missing.min(FRAME_READ_CHUNK_SIZE)
        } else {
            FRAME_READ_CHUNK_SIZE.min(buffer.capacity() - buffer.len())
        };
        let read = std::future::poll_fn(|cx| {
            // Keep the scratch array on the polling stack. A pending read
            // retains only the bytes already appended to the connection buffer.
            let mut chunk = Zeroizing::new([0_u8; FRAME_READ_CHUNK_SIZE]);
            let mut read_buf = tokio::io::ReadBuf::new(&mut chunk[..read_limit]);
            std::task::ready!(std::pin::Pin::new(&mut *stream).poll_read(cx, &mut read_buf))?;
            let bytes = read_buf.filled();
            buffer.extend_from_slice(bytes);
            std::task::Poll::Ready(Ok::<_, io::Error>(bytes.len()))
        })
        .await?;
        if read == 0 {
            return Ok(None);
        }
    }
}

/// Wire payload for the `Unlock` RPC. The agent owns the unwrap path:
/// it pulls the master key from the OS keychain when `passphrase` is
/// `None`, and from the passphrase-fallback envelope when one is
/// supplied. Clients never send raw key bytes; the cached entry's
/// `UnlockMethod` is determined server-side by which path succeeded.
#[derive(serde::Deserialize)]
struct UnlockPayload {
    project_id: String,
    #[serde(default, deserialize_with = "deserialize_unlock_passphrase")]
    passphrase: Option<Zeroizing<String>>,
    #[serde(default)]
    reuse_cached: bool,
    #[serde(default)]
    verify_user: bool,
    #[serde(default)]
    reason_detail: Option<String>,
    #[serde(default)]
    unlock_reason: Option<String>,
    #[serde(default)]
    ttl_seconds: Option<u64>,
    #[serde(default, alias = "idle_timeout_seconds")]
    idle_seconds: Option<u64>,
    /// Hint from the client for forward-compatibility. The agent
    /// derives the actual cached method from the path it took during
    /// unwrap; this field is currently ignored.
    #[serde(default)]
    #[allow(dead_code)]
    method: Option<crate::unlock_cache::UnlockMethod>,
    #[serde(default)]
    audit: Option<UnlockAuditPayload>,
}

#[derive(serde::Deserialize)]
struct UnlockBatchPayload {
    projects: Vec<UnlockPayload>,
    #[serde(default)]
    verify_user: bool,
    reason_detail: Option<String>,
    #[serde(default)]
    unlock_reason: Option<String>,
    /// Set by `locket unlock --all`: accepts up to `MAX_UNLOCK_ALL_PROJECTS`
    /// vaults under one root wrapping-key read, and skips vaults that have no
    /// OS Keychain key instead of failing the batch.
    #[serde(default)]
    all: bool,
}

fn deserialize_unlock_passphrase<'de, D>(
    deserializer: D,
) -> Result<Option<Zeroizing<String>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::Deserialize;

    Option::<&str>::deserialize(deserializer)
        .map(|value| value.map(|value| Zeroizing::new(value.to_owned())))
}

#[derive(serde::Deserialize)]
struct UnlockAuditPayload {
    store_path: PathBuf,
    #[serde(default)]
    profile_id: Option<String>,
}

#[derive(Default, serde::Deserialize)]
struct LockPayload {
    #[serde(default)]
    source: SessionLockSource,
    #[serde(default)]
    project_id: Option<String>,
}

/// Returns the current Unix wall-clock time in nanoseconds, clamped to
/// the positive `i64` range so downstream arithmetic stays in `i128`.
pub fn current_unix_nanos() -> i128 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| {
        let max = u128::from(u64::try_from(i64::MAX).unwrap_or(0));
        let clamped = d.as_nanos().min(max);
        i128::from(i64::try_from(clamped).unwrap_or(0))
    })
}

/// Whole Unix seconds for a Unix-nanosecond timestamp, saturating at `i64`.
fn unix_seconds(nanos: i128) -> i64 {
    i64::try_from(nanos.div_euclid(1_000_000_000)).unwrap_or(i64::MAX)
}

pub fn error_response(envelope: &RequestEnvelope, error: &str, message: &str) -> ResponseEnvelope {
    ResponseEnvelope::Error(ErrorEnvelope::new(envelope.id.clone(), error, message, false))
}

pub fn store_open_error(
    envelope: &RequestEnvelope,
    error: &StoreIdentityError,
) -> ResponseEnvelope {
    if error.is_identity_error() {
        error_response(envelope, "AccessDenied", "request store does not match the pinned vault")
    } else {
        error_response(envelope, "CorruptDb", "could not open the vault database")
    }
}

/// Error code for a request bound to another client version.
pub const AGENT_VERSION_MISMATCH: &str = "AgentVersionMismatch";

/// Dispatches one validated agent request envelope against shared
/// daemon state and returns a framed-response payload.
pub async fn dispatch(envelope: &RequestEnvelope, state: &AgentSocketState) -> ResponseEnvelope {
    dispatch_with_peer(envelope, state, None).await
}

/// Dispatches a request for an in-process caller with a kernel-observed identity.
pub async fn dispatch_with_peer(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    peer: Option<PeerIdentity>,
) -> ResponseEnvelope {
    let mut delivery = None;
    let response = dispatch_prepared(envelope, state, peer, &mut delivery).await;
    if let Some(delivery) = delivery {
        let mut cache = state.unlock_cache.lock().await;
        if let Err(error) = delivery.checked_deadline(envelope, state, &cache) {
            return error;
        }
        state.renew_after_delivery(&mut cache, &delivery, tokio::time::Instant::now());
        drop(cache);
    }
    response
}

pub async fn dispatch_and_write(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    peer: PeerIdentity,
    stream: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    let mut delivery = None;
    let response = dispatch_prepared(envelope, state, Some(peer), &mut delivery).await;
    let Some(delivery) = delivery else { return write_rpc_response(stream, &response).await };
    write_prepared_delivery(envelope, state, &response, &delivery, stream).await
}

async fn write_prepared_delivery(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    response: &ResponseEnvelope,
    delivery: &SecretDelivery,
    stream: &mut (impl AsyncWrite + Unpin),
) -> io::Result<()> {
    // Reveal and copy can serialize before taking the cache lock. A reference
    // success is only framed once its approval has been checked again.
    let frame = if delivery.reference.is_none() { Some(response_frame(response)?) } else { None };
    let mut cache = state.unlock_cache.lock().await;
    let deadline = match delivery.checked_deadline(envelope, state, &cache) {
        Ok(deadline) => deadline,
        Err(error) => {
            drop(cache);
            return write_rpc_response(stream, &error).await;
        }
    };
    let frame = match frame {
        Some(frame) => frame,
        None => response_frame(response)?,
    };
    // A stalled peer gets a short window to accept the frame so it cannot
    // hold up a concurrent lock.
    let now = tokio::time::Instant::now();
    let deadline = deadline.min(now + Duration::from_millis(100));
    if deadline <= now {
        drop(cache);
        return write_rpc_response(stream, &unlock_required_for_delivery(envelope)).await;
    }
    tokio::time::timeout_at(deadline, write_frame(stream, &frame)).await??;
    state.renew_after_delivery(&mut cache, delivery, tokio::time::Instant::now());
    drop(cache);
    Ok(())
}

fn unlock_required_for_delivery(envelope: &RequestEnvelope) -> ResponseEnvelope {
    error_response(envelope, "UnlockRequired", "unlock expired before secret delivery")
}

#[allow(clippy::too_many_lines)]
async fn dispatch_prepared(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    peer: Option<PeerIdentity>,
    delivery: &mut Option<SecretDelivery>,
) -> ResponseEnvelope {
    // A write bound to a client version runs only on that agent version, so a
    // version check the CLI made cannot be outlived by an agent restart.
    let method = envelope.method();
    if envelope.client_version.as_deref().is_some_and(|client| {
        client != crate::BUILD_VERSION
            && !(client == crate::envelope::EXECUTION_UNLOCK_CLIENT_VERSION
                && method.as_ref().is_ok_and(|method| {
                    crate::envelope::is_execution_unlock(*method, &envelope.payload)
                }))
    }) {
        return error_response(
            envelope,
            AGENT_VERSION_MISMATCH,
            concat!(
                "the running agent (",
                env!("CARGO_PKG_VERSION"),
                ") is not the version this request was checked against; restart the agent"
            ),
        );
    }
    // A legacy signed request must never fall through to local authorization.
    if envelope.payload.get("auth").is_some() {
        return error_response(envelope, "AccessDenied", "automation clients were removed in 0.4");
    }
    // Keep store validation and key insertion ordered with session locks.
    let unlock_session = if matches!(method, Ok(AgentMethod::Unlock | AgentMethod::UnlockBatch)) {
        Some(state.session_gate.lock().await)
    } else {
        None
    };
    let grant_id = envelope.payload.get("grant_id").and_then(serde_json::Value::as_str);
    if let Some(grant_id) = grant_id
        && !matches!(method, Ok(AgentMethod::TeamSyncStatus))
    {
        let revoking = matches!(method, Ok(AgentMethod::RevokeGrant | AgentMethod::ExpireGrant));
        let grants = state.grants.lock().await;
        if !grants.permits_peer(grant_id, peer, revoking) {
            return error_response(
                envelope,
                "GrantRequired",
                "grant belongs to a different process",
            );
        }
    }
    if let Some(session) = unlock_session {
        return if matches!(method, Ok(AgentMethod::UnlockBatch)) {
            match handle_unlock_batch(envelope, state, session).await {
                Ok(payload) => {
                    ResponseEnvelope::Success(SuccessEnvelope::new(envelope.id.clone(), payload))
                }
                Err(response) => response,
            }
        } else {
            handle_unlock(envelope, state, session).await
        };
    }
    drop(unlock_session);
    match method {
        Ok(AgentMethod::TeamSyncStatus) => {
            crate::handlers::team_sync::handle_team_sync_status(envelope, state).await
        }
        Ok(AgentMethod::TeamSyncConfigure) => {
            crate::handlers::team_sync::handle_team_sync_configure(envelope, state).await
        }
        Ok(AgentMethod::TeamSyncClear) => {
            crate::handlers::team_sync::handle_team_sync_clear(envelope, state).await
        }
        Ok(AgentMethod::TeamSyncNow) => {
            crate::handlers::team_sync::handle_team_sync_now(envelope, state).await
        }
        Ok(AgentMethod::TeamSyncTestRemote) => {
            crate::handlers::team_sync::handle_team_sync_test_remote(envelope, state).await
        }
        Ok(
            method @ (AgentMethod::CreateJoinInvite
            | AgentMethod::ListJoinInvites
            | AgentMethod::CancelJoinInvite
            | AgentMethod::ApproveJoin),
        ) => {
            if peer.is_none() {
                return error_response(
                    envelope,
                    "AccessDenied",
                    "team pairing requires a local peer",
                );
            }
            match method {
                AgentMethod::CreateJoinInvite => {
                    team_sync::handle_create_join_invite(envelope, state).await
                }
                AgentMethod::ListJoinInvites => {
                    team_sync::handle_list_join_invites(envelope, state).await
                }
                AgentMethod::CancelJoinInvite => {
                    team_sync::handle_cancel_join_invite(envelope, state).await
                }
                _ => team_sync::handle_approve_join(envelope, state).await,
            }
        }
        Ok(AgentMethod::TeamSyncReconcile) => {
            crate::handlers::team_sync::handle_team_sync_reconcile(envelope, state).await
        }
        Ok(AgentMethod::Status) => {
            let now = current_unix_nanos();
            let snapshot = match envelope.payload.get("project_id") {
                Some(serde_json::Value::String(project_id)) if !project_id.trim().is_empty() => {
                    state.status_snapshot_for_project(project_id, now).await
                }
                Some(serde_json::Value::Null) | None => state.status_snapshot(now).await,
                _ => return error_response(envelope, "ProtocolError", "invalid Status project_id"),
            };
            let payload = serde_json::to_value(snapshot).unwrap_or(serde_json::Value::Null);
            ResponseEnvelope::Success(SuccessEnvelope::new(envelope.id.clone(), payload))
        }
        Ok(AgentMethod::Lock) => {
            let payload = match serde::Deserialize::deserialize(&envelope.payload) {
                Ok(Some(payload)) => payload,
                Ok(None) => LockPayload::default(),
                Err(_) => return error_response(envelope, "ProtocolError", "invalid Lock payload"),
            };
            if payload.project_id.as_deref().is_some_and(|project| project.trim().is_empty()) {
                return error_response(envelope, "MetadataInvalid", "project_id must not be empty");
            }
            let gate = state.session_gate.lock().await;
            let result = state
                .lock_projects(payload.project_id.as_deref(), payload.source, current_unix_nanos())
                .await;
            drop(gate);
            if result.is_err() {
                return error_response(envelope, "CorruptDb", "failed to append LOCK audit row");
            }
            ResponseEnvelope::Success(SuccessEnvelope::new(
                envelope.id.clone(),
                serde_json::Value::Null,
            ))
        }
        Ok(AgentMethod::Shutdown) => {
            let payload: LockPayload = match serde_json::from_value(envelope.payload.clone()) {
                Ok(payload) => payload,
                Err(_) => {
                    return error_response(envelope, "ProtocolError", "invalid Shutdown payload");
                }
            };
            let now = current_unix_nanos();
            if state.lock_for_session_event(payload.source, now).await.is_err() {
                return error_response(envelope, "CorruptDb", "failed to append LOCK audit row");
            }
            state.shutdown.notify_waiters();
            ResponseEnvelope::Success(SuccessEnvelope::new(
                envelope.id.clone(),
                serde_json::Value::Null,
            ))
        }
        Ok(AgentMethod::RequestGrant) => handle_request_grant(envelope, state, peer).await,
        Ok(AgentMethod::RequestGrantBatch) => {
            crate::grant_batch::handle_request_grant_batch(envelope, state, peer).await
        }
        Ok(AgentMethod::RevokeGrant) => handle_revoke_grant(envelope, state).await,
        Ok(AgentMethod::ExpireGrant) => handle_expire_grant(envelope, state).await,
        Ok(AgentMethod::Reveal) => {
            crate::reveal::prepare_reveal(envelope, state, current_unix_nanos(), delivery).await
        }
        Ok(AgentMethod::Copy) => {
            crate::reveal::prepare_copy(envelope, state, current_unix_nanos(), delivery).await
        }
        Ok(AgentMethod::ScanKnownValues) => {
            crate::scan::handle_scan(envelope, state, current_unix_nanos()).await
        }
        Ok(AgentMethod::ListRuntimeSessions) => handle_list_runtime_sessions(envelope, state).await,
        Ok(AgentMethod::ListPolicies) => handle_list_policies(envelope, state).await,
        Ok(AgentMethod::ListDeviceMembers) => handle_list_device_members(envelope, state).await,
        Ok(AgentMethod::RegisterCommandPolicies) => {
            handle_register_command_policies(envelope, state).await
        }
        Ok(AgentMethod::PolicyDoctor) => {
            crate::policies::handle_policy_doctor(envelope, state, current_unix_nanos()).await
        }
        Ok(AgentMethod::ExportBundle) => crate::backup::handle_export_bundle(envelope, state).await,
        Ok(AgentMethod::ImportBundle) => crate::backup::handle_import_bundle(envelope, state).await,
        Ok(AgentMethod::VerifyBundle) => crate::backup::handle_verify_bundle(envelope, state).await,
        Ok(AgentMethod::RecoveryRotate) => {
            crate::backup::handle_recovery_rotate(envelope, state).await
        }
        Ok(AgentMethod::ResolveReference) => {
            crate::resolve::prepare_resolve(envelope, state, current_unix_nanos(), delivery).await
        }
        Ok(AgentMethod::PrepareExec) => prepare_exec_dispatch(envelope, state, peer).await,
        Ok(AgentMethod::ListSecrets) => handle_list_secrets(envelope, state).await,
        Ok(AgentMethod::ListSharedUsages) => {
            crate::shared_links::handle_list_shared_usages(envelope, state)
        }
        Ok(AgentMethod::ListDuplicates) => {
            crate::shared_links::handle_list_duplicates(envelope, state)
        }
        Ok(AgentMethod::ListProjects) => crate::discovery::handle_list_projects(envelope, state),
        Ok(AgentMethod::DiscoverSecrets) => {
            crate::discovery::handle_discover_secrets(envelope, state)
        }
        Ok(AgentMethod::ListVersions) => handle_list_versions(envelope, state).await,
        Ok(AgentMethod::ImportDotenv) => {
            crate::mutations::handle_import_dotenv(envelope, state, current_unix_nanos()).await
        }
        Ok(AgentMethod::CompareDotenv) => {
            crate::mutations::handle_compare_dotenv(envelope, state, current_unix_nanos()).await
        }
        Ok(AgentMethod::RecordEnvArchive) => {
            crate::mutations::handle_record_env_archive(envelope, state, current_unix_nanos()).await
        }
        Ok(AgentMethod::ReserveRunAudit) => {
            crate::mutations::handle_reserve_run_audit(envelope, state, peer, current_unix_nanos())
                .await
        }
        Ok(AgentMethod::RecordRunPolicy) => {
            crate::mutations::handle_record_run_policy(envelope, state, peer, current_unix_nanos())
                .await
        }
        Ok(AgentMethod::ObserveRunChild) => {
            crate::mutations::handle_observe_run_child(envelope, state, peer, current_unix_nanos())
                .await
        }
        Ok(AgentMethod::ApplyPolicy) => {
            crate::mutations::handle_apply_policy(envelope, state, current_unix_nanos()).await
        }
        Ok(AgentMethod::ApproveCommandPolicies) => {
            crate::mutations::handle_approve_command_policies(envelope, state, current_unix_nanos())
                .await
        }
        Ok(
            method @ (AgentMethod::CreateProfile
            | AgentMethod::DeleteSecret
            | AgentMethod::CopySecretToShared
            | AgentMethod::LinkSecret
            | AgentMethod::UnlinkSecret),
        ) => {
            crate::mutations::handle_desktop_crud(method, envelope, state, current_unix_nanos())
                .await
        }
        Ok(AgentMethod::SetSecret) => {
            crate::set_secret::handle_set_secret(envelope, state, current_unix_nanos()).await
        }
        Ok(AgentMethod::SetActiveProfile) => {
            crate::profile::handle_set_active_profile(envelope, state, current_unix_nanos(), peer)
                .await
        }
        Ok(AgentMethod::VerifyAudit) => handle_verify_audit(envelope, state).await,
        Ok(AgentMethod::ListAudit) => handle_list_audit(envelope, state).await,
        Ok(AgentMethod::ReadConfig) => crate::config::handle_read_config(envelope, state).await,
        Ok(AgentMethod::WriteConfig) => {
            crate::config::handle_write_config(envelope, state, peer).await
        }
        Ok(method @ (AgentMethod::RegisterIdeEnvSession | AgentMethod::IdeEnvSession)) => {
            ide_env_session_dispatch(method, envelope, state).await
        }
        Ok(method) => ResponseEnvelope::Error(ErrorEnvelope::new(
            envelope.id.clone(),
            "ProtocolError",
            format!("method {} is not implemented in this build", method.as_str()),
            false,
        )),
        Err(_) => {
            let message = if matches!(
                envelope.kind.as_str(),
                "ClientHello" | "RegisterClient" | "RevokeClient"
            ) {
                "automation clients were removed in 0.4"
            } else {
                "unknown agent method"
            };
            ResponseEnvelope::Error(ErrorEnvelope::new(
                envelope.id.clone(),
                "ProtocolError",
                message,
                false,
            ))
        }
    }
}

async fn prepare_exec_dispatch(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    peer: Option<PeerIdentity>,
) -> ResponseEnvelope {
    let session = state.session_gate.lock().await;
    if !session.is_empty() {
        return error_response(envelope, "UnlockRequired", "OS session is locked or suspended");
    }
    let response = crate::prepare_exec::handle_prepare_exec_with_peer(
        envelope,
        state,
        current_unix_nanos(),
        peer,
    )
    .await;
    drop(session);
    response
}

async fn ide_env_session_dispatch(
    method: AgentMethod,
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let now = current_unix_nanos();
    if matches!(method, AgentMethod::RegisterIdeEnvSession) {
        let session = state.session_gate.lock().await;
        if !session.is_empty() {
            return error_response(envelope, "UnlockRequired", "OS session is locked or suspended");
        }
        let response = crate::ide_env_session::handle_register_ide_env_session(
            envelope,
            state,
            current_unix_nanos(),
        )
        .await;
        drop(session);
        response
    } else {
        crate::ide_env_session::handle_ide_env_session(envelope, state, now).await
    }
}

const AGENT_UNLOCK_CLIENT_KIND: &str = "agent";
const AGENT_UNLOCK_COMMAND: &str = "unlock";
use crate::handlers::config::MAX_UNLOCK_TTL_SECONDS;
const MAX_UNLOCK_BATCH_PROJECTS: usize = 8;
const MAX_UNLOCK_ALL_PROJECTS: usize = 256;

fn validate_unlock_ttl(envelope: &RequestEnvelope, seconds: u64) -> Result<(), ResponseEnvelope> {
    if !(1..=MAX_UNLOCK_TTL_SECONDS).contains(&seconds) {
        return Err(error_response(
            envelope,
            "MetadataInvalid",
            "unlock TTL must be between 1 and 86400 seconds",
        ));
    }
    Ok(())
}

fn apply_unlock_limits(
    envelope: &RequestEnvelope,
    payload: &mut UnlockPayload,
    (maximum, idle): (u64, Option<u64>),
) -> Result<(), ResponseEnvelope> {
    let requested_max = payload.ttl_seconds.unwrap_or(maximum);
    validate_unlock_ttl(envelope, requested_max)?;
    if let Some(requested_idle) = payload.idle_seconds {
        if !(1..=MAX_UNLOCK_TTL_SECONDS).contains(&requested_idle) {
            return Err(error_response(
                envelope,
                "MetadataInvalid",
                "unlock idle timeout must be between 1 and 86400 seconds",
            ));
        }
        payload.idle_seconds =
            Some(idle.map_or(requested_idle, |configured| configured.min(requested_idle)));
    } else {
        payload.idle_seconds = idle;
    }
    payload.ttl_seconds = Some(requested_max);
    Ok(())
}

fn configured_unlock_limits(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> Result<(u64, Option<u64>), ResponseEnvelope> {
    let path = state.unlock_config_path.as_deref().or(state.user_config_path.as_deref());
    crate::handlers::config::unlock_limits(path).map_err(|_| {
        error_response(
            envelope,
            "MetadataInvalid",
            "could not read agent unlock limits from user config",
        )
    })
}

/// Server-side `Unlock` handler. The agent never trusts the client to
/// supply key bytes; it pulls the master key from the OS keychain or
/// the passphrase-fallback envelope itself, then derives the per-project
/// audit key, writes the `UNLOCK` audit row, and finally caches the
/// unwrapped master key so subsequent RPCs can reuse it.
#[allow(clippy::too_many_lines)]
async fn handle_unlock(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    session: tokio::sync::MutexGuard<'_, BTreeSet<&'static str>>,
) -> ResponseEnvelope {
    if !session.is_empty() {
        return error_response(envelope, "UnlockRequired", "OS session is locked or suspended");
    }
    let now = current_unix_nanos();
    let mut payload: UnlockPayload = match serde::Deserialize::deserialize(&envelope.payload) {
        Ok(payload) => payload,
        Err(_) => return error_response(envelope, "ProtocolError", "invalid Unlock payload"),
    };
    let explicit_reason = match validate_explicit_unlock_reason(
        envelope,
        payload.unlock_reason.as_deref(),
        payload.reason_detail.is_some(),
        false,
    ) {
        Ok(reason) => reason,
        Err(response) => return response,
    };

    let limits = match configured_unlock_limits(envelope, state) {
        Ok(limits) => limits,
        Err(response) => return response,
    };
    if let Err(response) = apply_unlock_limits(envelope, &mut payload, limits) {
        return response;
    }

    let unlock_store = match open_unlock_store(envelope, state, &payload, now).await {
        Ok(pinned) => pinned,
        Err(message) => return error_response(envelope, "AccessDenied", message),
    };

    if state.expire_unlocks(now).await.is_err() {
        return error_response(envelope, "CorruptDb", "failed to audit expired unlock");
    }

    // Execution reuses an existing authorization without re-prompting or extending
    // its lifetime. An explicit unlock still authenticates through the key store.
    let cached_expiry = state.unlock_expiry(&payload.project_id).await;
    if payload.reuse_cached
        && !payload.verify_user
        && payload.reason_detail.is_none()
        && explicit_reason.is_none()
        && payload.passphrase.is_none()
        && let Some(expires_at) = cached_expiry
    {
        return ResponseEnvelope::Success(SuccessEnvelope::new(
            envelope.id.clone(),
            unlock_response(KeychainAccessReport::default(), expires_at),
        ));
    }

    let reason = match unlock_verification_reason(
        envelope,
        state,
        &payload,
        unlock_store.as_ref(),
        explicit_reason.as_deref(),
    ) {
        Ok(reason) => reason,
        Err(response) => return response,
    };
    let verification = if let Some(reason) = reason {
        match state.verify_local_user(envelope, "unlock", reason).await {
            Ok(verification) => verification,
            Err(response) => return response,
        }
    } else {
        UserVerificationAudit::not_required()
    };
    let keys = state.key_sources();
    let passphrase = payload.passphrase.take();
    let project_id = payload.project_id.clone();
    // The session gate stays held across the load, so a session lock still
    // orders after this unlock; the unlock cache is not held here.
    let loaded = load_keys_off_runtime(envelope, move || {
        let (resolved, keychain) = locket_platform::with_keychain_access_report(|| {
            resolve_master_key(&keys, false, passphrase.as_deref().map(String::as_str), &project_id)
        });
        resolved.map(|key| (key, keychain))
    })
    .await;
    let (key, keychain) = match loaded {
        Ok(loaded) => loaded,
        Err(error) => return error,
    };

    let mut cache = state.unlock_cache.lock().await;
    let now = current_unix_nanos();
    if state.expire_cached_unlocks(&mut cache, now).await.is_err() {
        return error_response(envelope, "CorruptDb", "failed to audit expired unlock");
    }
    let audit_context = if let Some(mut opened) = unlock_store {
        if let Err(response) = append_unlock_audit_row(
            envelope,
            &mut opened.store,
            &payload,
            opened.context.profile_id.as_deref(),
            &key,
            now,
            &verification,
            None,
        ) {
            return response;
        }
        Some((opened.identity, opened.context))
    } else {
        None
    };
    let entry = key.into_cache_entry(now, &payload, audit_context);
    let expires_at = entry.expires_at_unix_nanos();
    cache.insert(payload.project_id, entry);
    drop(cache);
    drop(session);
    state.publish_status_snapshot(now).await;
    ResponseEnvelope::Success(SuccessEnvelope::new(
        envelope.id.clone(),
        unlock_response(keychain, expires_at),
    ))
}

/// `Unlock` success payload: the Keychain calls this agent made for the
/// request, and when the unlock expires (`expires_at` in Unix nanoseconds,
/// as `UnlockBatch` reports it, and `unlocked_until_unix` in seconds).
fn unlock_response(keychain: KeychainAccessReport, expires_at: i128) -> serde_json::Value {
    serde_json::json!({
        "keychain": keychain,
        "expires_at": expires_at,
        "unlocked_until_unix": unix_seconds(expires_at),
    })
}

struct PreparedBatchUnlock {
    payload: UnlockPayload,
    context: UnlockAuditContext,
    key: ResolvedMasterKey,
}

struct PreparedUnlockBatch {
    projects: Vec<PreparedBatchUnlock>,
    skipped: Vec<serde_json::Value>,
    keychain: KeychainAccessReport,
    store: Store,
    identity: StoreFileIdentity,
    verification_reason: Option<String>,
    early_verification: Option<UserVerificationAudit>,
}

async fn handle_unlock_batch(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    session: tokio::sync::MutexGuard<'_, BTreeSet<&'static str>>,
) -> Result<serde_json::Value, ResponseEnvelope> {
    if !session.is_empty() {
        return Err(error_response(
            envelope,
            "UnlockRequired",
            "OS session is locked or suspended",
        ));
    }
    let mut batch = prepare_unlock_batch(envelope, state).await?;
    let skipped = std::mem::take(&mut batch.skipped);
    let keychain = batch.keychain;
    if batch.projects.is_empty() {
        drop(session);
        return Ok(serde_json::json!({
            "batch_size": 0,
            "unlocked": [],
            "skipped": skipped,
            "keychain": keychain,
        }));
    }
    let verification = if let Some(verification) = batch.early_verification.take() {
        verification
    } else if let Some(reason) = batch.verification_reason.as_deref() {
        state.verify_local_user(envelope, "unlock_batch", reason).await.map_err(|response| {
            if let ResponseEnvelope::Error(error) = response {
                error_response(envelope, "UnlockRequired", &error.message)
            } else {
                response
            }
        })?
    } else {
        UserVerificationAudit::not_required()
    };
    let now = current_unix_nanos();
    let mut cache = state.unlock_cache.lock().await;
    state
        .expire_cached_unlocks(&mut cache, now)
        .await
        .map_err(|_| error_response(envelope, "CorruptDb", "failed to audit expired unlock"))?;
    let unlocked = commit_unlock_batch(envelope, batch, now, &verification, &mut cache)?;
    drop(cache);
    drop(session);
    state.publish_status_snapshot(now).await;
    let unlocked_until_unix = unlocked
        .iter()
        .filter_map(|item| item.get("unlocked_until_unix").and_then(serde_json::Value::as_i64))
        .min();
    Ok(serde_json::json!({
        "batch_size": unlocked.len(),
        "unlocked": unlocked,
        "skipped": skipped,
        "keychain": keychain,
        "unlocked_until_unix": unlocked_until_unix,
    }))
}

async fn prepare_unlock_batch(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> Result<PreparedUnlockBatch, ResponseEnvelope> {
    let mut request: UnlockBatchPayload = serde::Deserialize::deserialize(&envelope.payload)
        .map_err(|_| error_response(envelope, "ProtocolError", "invalid UnlockBatch payload"))?;
    validate_unlock_batch(envelope, &request)?;
    let explicit_reason = validate_explicit_unlock_reason(
        envelope,
        request.unlock_reason.as_deref(),
        request.reason_detail.is_some(),
        request.all,
    )?;
    let batch_size = request.projects.len();
    let limits = configured_unlock_limits(envelope, state)?;
    for project in &mut request.projects {
        apply_unlock_limits(envelope, project, limits)?;
    }

    let now = current_unix_nanos();
    let mut pending_items = Vec::with_capacity(batch_size);
    let mut batch_store = None;
    for mut payload in request.projects {
        let opened = batch_unlock_store(envelope, state, &payload, now).await?;
        let required = batch_unlock_project(envelope, state, &opened, &payload.project_id)?;
        let label = if request.reason_detail.is_some() {
            execution_unlock_label(envelope, &opened, &payload.project_id)?
        } else {
            format_unlock_vault_label(
                Some(&opened.store),
                &payload.project_id,
                opened.context.profile_id.as_deref(),
            )
        };
        let passphrase = payload.passphrase.take();
        if let Some((_, identity)) = &batch_store {
            if identity != &opened.identity {
                return Err(error_response(
                    envelope,
                    "AccessDenied",
                    "unlock batch paths must select the same vault database",
                ));
            }
        } else {
            batch_store = Some((opened.store, opened.identity));
        }
        let required = required || payload.verify_user;
        pending_items.push((payload, opened.context, passphrase, label, required));
    }
    // Verify operation-specific prompts before starting any Keychain load.
    let early_verification =
        if let Some(detail) = request.reason_detail.as_deref().or(explicit_reason.as_deref()) {
            let labels =
                pending_items.iter().map(|(_, _, _, label, _)| label.clone()).collect::<Vec<_>>();
            let reason = if explicit_reason.is_some() {
                format!("{} — {detail}", batch_unlock_reason(&labels))
            } else {
                execution_unlock_reason(&labels, detail)
            };
            Some(state.verify_local_user(envelope, "unlock_batch", reason).await?)
        } else {
            None
        };
    let keys = state.key_sources();
    let all = request.all;
    let (prepared, keychain) = load_keys_off_runtime(envelope, move || {
        let (prepared, keychain) = locket_platform::with_keychain_access_report(|| {
            resolve_batch_keys(&keys, all, pending_items)
        });
        prepared.map(|prepared| (prepared, keychain))
    })
    .await?;
    let ResolvedBatchKeys { projects, skipped, labels, verification_required } = prepared;
    let verification_required = verification_required || request.verify_user;
    let Some((store, identity)) = batch_store else {
        return Err(error_response(
            envelope,
            "MetadataInvalid",
            "unlock batch requires a vault database",
        ));
    };

    Ok(PreparedUnlockBatch {
        projects,
        skipped,
        keychain,
        store,
        identity,
        verification_reason: verification_required.then(|| batch_unlock_reason(&labels)),
        early_verification,
    })
}

fn validate_unlock_batch(
    envelope: &RequestEnvelope,
    request: &UnlockBatchPayload,
) -> Result<(), ResponseEnvelope> {
    let batch_size = request.projects.len();
    let limit = if request.all { MAX_UNLOCK_ALL_PROJECTS } else { MAX_UNLOCK_BATCH_PROJECTS };
    if !(1..=limit).contains(&batch_size) {
        return Err(error_response(
            envelope,
            "MetadataInvalid",
            if request.all {
                "unlock --all accepts 1 to 256 vaults"
            } else {
                "unlock batch requires 1 to 8 vaults"
            },
        ));
    }
    if let Some(detail) = request.reason_detail.as_deref() {
        if request.all || batch_size > 2 {
            return Err(error_response(
                envelope,
                "MetadataInvalid",
                "execution unlock requires explicit vaults",
            ));
        }
        if sanitize_unlock_text(detail, 224).trim().is_empty() {
            return Err(error_response(
                envelope,
                "MetadataInvalid",
                "execution unlock requires a nonempty reason detail",
            ));
        }
    }
    let mut project_ids = BTreeSet::new();
    for project in &request.projects {
        if project.reason_detail.is_some() || project.unlock_reason.is_some() {
            return Err(error_response(
                envelope,
                "MetadataInvalid",
                "unlock batch reason belongs to the batch",
            ));
        }
        if project.project_id.trim().is_empty() || !project_ids.insert(&project.project_id) {
            return Err(error_response(
                envelope,
                "MetadataInvalid",
                "unlock batch requires nonempty, unique project IDs",
            ));
        }
        if request.all && project.passphrase.is_some() {
            return Err(error_response(
                envelope,
                "MetadataInvalid",
                "unlock --all does not accept passphrases",
            ));
        }
    }
    Ok(())
}

fn validate_explicit_unlock_reason(
    envelope: &RequestEnvelope,
    reason: Option<&str>,
    has_execution_detail: bool,
    all: bool,
) -> Result<Option<String>, ResponseEnvelope> {
    let Some(reason) = reason else { return Ok(None) };
    let invalid = |message| error_response(envelope, "MetadataInvalid", message);
    if has_execution_detail {
        return Err(invalid("unlock_reason and reason_detail are mutually exclusive"));
    }
    if all {
        return Err(invalid("unlock --all does not accept unlock_reason"));
    }
    let sanitized = sanitize_unlock_text(reason, 224);
    let reason = sanitized.trim();
    if reason.is_empty() {
        return Err(invalid("unlock_reason must be nonempty"));
    }
    Ok(Some(reason.to_owned()))
}

/// A batch vault awaiting key resolution: payload, audit context, passphrase,
/// verification label, and whether its policy requires verification.
type PendingBatchUnlock =
    (UnlockPayload, UnlockAuditContext, Option<Zeroizing<String>>, String, bool);

struct ResolvedBatchKeys {
    projects: Vec<PreparedBatchUnlock>,
    skipped: Vec<serde_json::Value>,
    labels: Vec<String>,
    verification_required: bool,
}

/// Resolves every batch key inside one root wrapping-key scope, so a request
/// reads `root:local-v1` at most once however many vaults it names. In `all`
/// mode a vault without an OS Keychain key is skipped instead of failing.
fn resolve_batch_keys(
    keys: &KeySources,
    all: bool,
    pending_items: Vec<PendingBatchUnlock>,
) -> Result<ResolvedBatchKeys, KeyLoadError> {
    locket_platform::with_cached_root_kek(|| {
        let mut resolved = ResolvedBatchKeys {
            projects: Vec::with_capacity(pending_items.len()),
            skipped: Vec::new(),
            labels: Vec::with_capacity(pending_items.len()),
            verification_required: false,
        };
        for (payload, context, passphrase, label, required) in pending_items {
            let key = if all {
                match keys.master.load_master_key(&payload.project_id) {
                    Ok(bytes) => ResolvedMasterKey { bytes, method: UnlockMethod::OsKeychain },
                    Err(PlatformError::MasterKeyNotFound) => {
                        let reason = keys.master.side_by_side_home().map_or_else(
                            || "no master key in the OS keychain; unlock it on its own with its passphrase".to_owned(),
                            |home| locket_platform::side_by_side_missing_key_message(&payload.project_id, home),
                        );
                        resolved.skipped.push(serde_json::json!({
                            "project_id": payload.project_id,
                            "reason": reason,
                        }));
                        continue;
                    }
                    Err(error) => {
                        return Err(KeyLoadError::new(
                            classify_platform_error(&error),
                            master_key_store_error_message(&error),
                        ));
                    }
                }
            } else {
                resolve_master_key(
                    keys,
                    true,
                    passphrase.as_ref().map(|value| value.as_str()),
                    &payload.project_id,
                )?
            };
            resolved.verification_required |= required;
            resolved.labels.push(label);
            resolved.projects.push(PreparedBatchUnlock { payload, context, key });
        }
        Ok(resolved)
    })
}

async fn batch_unlock_store(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &UnlockPayload,
    now: i128,
) -> Result<OpenUnlockStore, ResponseEnvelope> {
    open_unlock_store(envelope, state, payload, now)
        .await
        .map_err(|message| error_response(envelope, "AccessDenied", message))?
        .ok_or_else(|| {
            error_response(envelope, "AccessDenied", "unlock batch requires a vault database")
        })
}

fn batch_unlock_project(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    opened: &OpenUnlockStore,
    project_id: &str,
) -> Result<bool, ResponseEnvelope> {
    let store = &opened.store;
    let corrupt =
        || error_response(envelope, "CorruptDb", "could not read unlock batch vault metadata");
    store.get_project(project_id).map_err(|_| corrupt())?.ok_or_else(|| {
        error_response(envelope, "ProjectNotFound", "unlock batch vault was not found")
    })?;
    if let Some(profile_id) = &opened.context.profile_id
        && !store
            .list_profiles(project_id)
            .map_err(|_| corrupt())?
            .iter()
            .any(|profile| &profile.id == profile_id)
    {
        return Err(error_response(
            envelope,
            "ProfileNotFound",
            "unlock audit profile does not belong to the vault",
        ));
    }
    state.verification_required(Some(store), project_id, &["unlock"]).map_err(|()| {
        error_response(envelope, "AccessDenied", "could not read unlock verification policy")
    })
}

fn unlock_verification_reason(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &UnlockPayload,
    opened: Option<&OpenUnlockStore>,
    explicit_reason: Option<&str>,
) -> Result<Option<String>, ResponseEnvelope> {
    let verification_required = state
        .verification_required(opened.map(|opened| &opened.store), &payload.project_id, &["unlock"])
        .map_err(|()| {
            error_response(envelope, "AccessDenied", "could not read unlock verification policy")
        })?;
    if let Some(detail) = payload.reason_detail.as_deref() {
        if sanitize_unlock_text(detail, 224).trim().is_empty() {
            return Err(error_response(
                envelope,
                "MetadataInvalid",
                "execution unlock requires a nonempty reason detail",
            ));
        }
        let opened = opened.ok_or_else(|| {
            error_response(envelope, "AccessDenied", "execution unlock requires a vault database")
        })?;
        let label = execution_unlock_label(envelope, opened, &payload.project_id)?;
        return Ok(Some(execution_unlock_reason(&[label], detail)));
    }
    if explicit_reason.is_some() && opened.is_none() {
        return Err(error_response(
            envelope,
            "AccessDenied",
            "unlock_reason requires a vault database",
        ));
    }
    if !payload.verify_user && !verification_required && explicit_reason.is_none() {
        return Ok(None);
    }
    let label = format_unlock_vault_label(
        opened.map(|opened| &opened.store),
        &payload.project_id,
        opened.and_then(|opened| opened.context.profile_id.as_deref()),
    );
    let mut reason = format!("unlock the Locket vault {label}");
    if let Some(detail) = explicit_reason {
        reason.push_str(" — ");
        reason.push_str(detail);
    }
    Ok(Some(reason))
}

/// Names a vault and any selected profile for user verification.
pub fn format_unlock_vault_label(
    store: Option<&Store>,
    project_id: &str,
    profile_id: Option<&str>,
) -> String {
    let shared = is_shared_unlock_vault(project_id);
    let vault = if shared {
        "Global Vault (@shared)".to_owned()
    } else {
        let project = store.and_then(|store| store.get_project(project_id).ok().flatten());
        sanitize_unlock_text(project.as_ref().map_or(project_id, |project| &project.name), 48)
    };
    let profile = store.zip(profile_id).and_then(|(store, profile_id)| {
        store.list_profiles(project_id).ok()?.into_iter().find(|profile| profile.id == profile_id)
    });
    let Some(profile) = profile else { return vault };
    let name = sanitize_unlock_text(&profile.name, 32);
    if profile.dangerous {
        format!("{vault} (DANGEROUS profile {name})")
    } else if !shared {
        format!("{vault} ({name})")
    } else if profile.name == "default" {
        vault
    } else {
        format!("Global Vault (@shared, profile {name})")
    }
}

fn is_shared_unlock_vault(project_id: &str) -> bool {
    project_id == "@shared" || project_id.starts_with("lk_proj_shared_")
}

/// Resolve the vault and profile in the pinned store. A caller-supplied
/// reason can describe the recipient, but cannot choose the vault's label.
fn execution_unlock_label(
    envelope: &RequestEnvelope,
    opened: &OpenUnlockStore,
    project_id: &str,
) -> Result<String, ResponseEnvelope> {
    let corrupt =
        || error_response(envelope, "CorruptDb", "could not read execution unlock metadata");
    let project =
        opened.store.get_project(project_id).map_err(|_| corrupt())?.ok_or_else(|| {
            error_response(envelope, "ProjectNotFound", "execution unlock vault was not found")
        })?;
    let profile = opened
        .store
        .list_profiles(project_id)
        .map_err(|_| corrupt())?
        .into_iter()
        .find(|profile| Some(&profile.id) == opened.context.profile_id.as_ref())
        .ok_or_else(|| {
            error_response(envelope, "ProfileNotFound", "execution unlock requires a vault profile")
        })?;
    if profile.dangerous {
        return Err(error_response(
            envelope,
            "UnlockRequired",
            "dangerous profiles require an explicit unlock",
        ));
    }
    let vault = if is_shared_unlock_vault(project_id) {
        "Global Vault".to_owned()
    } else {
        sanitize_unlock_text(&project.name, 48)
    };
    Ok(format!("{vault} ({})", sanitize_unlock_text(&profile.name, 32)))
}

fn execution_unlock_reason(labels: &[String], detail: &str) -> String {
    let names = labels.join(", ");
    let detail = sanitize_unlock_text(detail, 224);
    let (vaults, secrets) = if labels.len() == 1 { ("vault", "its") } else { ("vaults", "their") };
    format!("unlock the Locket {vaults} {names} and give {secrets} secrets to {detail}")
}

fn sanitize_unlock_text(value: &str, limit: usize) -> String {
    let mut chars = value.chars().filter_map(|character| {
        if matches!(character, '\n' | '\r' | '\t') {
            Some(' ')
        } else if character.is_control()
            || matches!(
                character,
                '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
            )
        {
            None
        } else {
            Some(character)
        }
    });
    let mut text: String = chars.by_ref().take(limit).collect();
    if chars.next().is_some() {
        text.push_str("...");
    }
    text
}

#[cfg(test)]
#[test]
fn execution_unlock_reason_names_the_targets_and_bounds_untrusted_detail() {
    let labels = vec!["app (dev)".to_owned(), "Global Vault (default)".to_owned()];
    let detail = format!("npm run dev\n\u{1b}\u{202e}{}", "é".repeat(300));
    let reason = execution_unlock_reason(&labels, &detail);
    assert!(reason.starts_with(
        "unlock the Locket vaults app (dev), Global Vault (default) and give their secrets to npm run dev é"
    ));
    assert!(!reason.chars().any(char::is_control));
    assert!(!reason.contains('\u{202e}'));
    assert_eq!(reason.chars().filter(|character| *character == 'é').count(), 212);
    assert!(reason.ends_with("..."));
}

fn batch_unlock_reason(labels: &[String]) -> String {
    let shown = labels.len().min(MAX_UNLOCK_BATCH_PROJECTS);
    let mut names = labels[..shown].join(", ");
    if labels.len() > shown {
        use std::fmt::Write as _;
        let _ = write!(names, ", ... (+{} more)", labels.len() - shown);
    }
    let vaults = if labels.len() == 1 { "vault" } else { "vaults" };
    format!("unlock {} Locket {vaults} ({names})", labels.len())
}

#[cfg(test)]
#[test]
fn batch_unlock_reason_names_eight_vaults_before_summarizing_the_rest() {
    let labels = std::iter::once(format_unlock_vault_label(None, "@shared", None))
        .chain(
            (2..=9).map(|n| format_unlock_vault_label(None, &format!("Vault\t\u{202e}{n}"), None)),
        )
        .collect::<Vec<_>>();
    assert_eq!(
        batch_unlock_reason(&labels),
        "unlock 9 Locket vaults (Global Vault (@shared), Vault 2, Vault 3, Vault 4, Vault 5, Vault 6, Vault 7, Vault 8, ... (+1 more))"
    );
}

fn commit_unlock_batch(
    envelope: &RequestEnvelope,
    batch: PreparedUnlockBatch,
    now: i128,
    verification: &UserVerificationAudit,
    cache: &mut crate::unlock_cache::UnlockCache,
) -> Result<Vec<serde_json::Value>, ResponseEnvelope> {
    let PreparedUnlockBatch { mut store, identity, projects, .. } = batch;
    if projects.iter().any(|vault| !identity.matches(&vault.context.store_path)) {
        return Err(error_response(
            envelope,
            "AccessDenied",
            "unlock batch store identity changed",
        ));
    }
    let transaction_error =
        || error_response(envelope, "CorruptDb", "failed to commit UNLOCK audit rows");
    // The store owns the connection, so dropping it rolls back on any early return.
    // Each append uses its normal savepoint inside the batch transaction.
    store.connection().execute_batch("BEGIN IMMEDIATE").map_err(|_| transaction_error())?;
    let batch_size = projects.len();
    let mut entries = Vec::with_capacity(batch_size);
    let mut unlocked = Vec::with_capacity(batch_size);
    for PreparedBatchUnlock { payload, context, key } in projects {
        append_unlock_audit_row(
            envelope,
            &mut store,
            &payload,
            context.profile_id.as_deref(),
            &key,
            now,
            verification,
            Some(batch_size),
        )?;
        let entry = key.into_cache_entry(now, &payload, Some((identity.clone(), context)));
        unlocked.push(serde_json::json!({
            "project_id": payload.project_id,
            "ttl_seconds": payload.ttl_seconds,
            "expires_at": entry.expires_at_unix_nanos(),
            "unlocked_until_unix": unix_seconds(entry.expires_at_unix_nanos()),
        }));
        entries.push((payload.project_id, entry));
    }
    store.connection().execute_batch("COMMIT").map_err(|_| transaction_error())?;
    for (project_id, entry) in entries {
        cache.insert(project_id, entry);
    }
    Ok(unlocked)
}

struct OpenUnlockStore {
    store: Store,
    identity: StoreFileIdentity,
    context: UnlockAuditContext,
}

async fn open_unlock_store(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &UnlockPayload,
    _now: i128,
) -> Result<Option<OpenUnlockStore>, &'static str> {
    let cache = state.unlock_cache.lock().await;
    let entry = cache.lookup(&payload.project_id);
    let previous_context = entry.and_then(UnlockEntry::audit_context);
    let request_path = envelope.payload.get("store_path").and_then(serde_json::Value::as_str);
    let store_path = payload
        .audit
        .as_ref()
        .map(|audit| audit.store_path.as_path())
        .or_else(|| request_path.map(Path::new))
        .or_else(|| previous_context.map(|context| context.store_path.as_path()))
        .or(state.canonical_store_path.as_deref());
    let Some(path) = store_path else { return Ok(None) };
    let pin = entry.and_then(|entry| entry.store_identity.as_ref());
    let (store, identity) =
        state.open_store(path, pin, false).map_err(|_| "could not verify unlock store identity")?;
    // The optional request-level selector must agree with the audit selector.
    if payload.audit.is_some()
        && let Some(request_path) = request_path
        && !identity.matches(Path::new(request_path))
    {
        return Err("unlock paths do not select the same vault");
    }
    let profile_id = payload
        .audit
        .as_ref()
        .and_then(|audit| audit.profile_id.clone())
        .or_else(|| previous_context.and_then(|context| context.profile_id.clone()));
    let context = UnlockAuditContext {
        store_path: state.canonical_store_path.as_deref().unwrap_or(path).to_path_buf(),
        profile_id,
    };
    drop(cache);
    Ok(Some(OpenUnlockStore { store, identity, context }))
}

struct ResolvedMasterKey {
    bytes: Zeroizing<KeyBytes>,
    method: UnlockMethod,
}

impl ResolvedMasterKey {
    fn into_cache_entry(
        self,
        now: i128,
        limits: &UnlockPayload,
        audit: Option<(StoreFileIdentity, UnlockAuditContext)>,
    ) -> UnlockEntry {
        let mut entry = UnlockEntry::new_zeroizing(
            Zeroizing::new(self.bytes.to_vec()),
            now,
            Duration::from_secs(
                limits.ttl_seconds.unwrap_or(crate::handlers::config::DEFAULT_UNLOCK_MAX_SECONDS),
            ),
            limits.idle_seconds.map(Duration::from_secs),
            self.method,
        );
        if let Some((identity, context)) = audit {
            entry.store_identity = Some(identity);
            entry = entry.with_audit_context(context);
        }
        entry
    }
}

/// The key stores a blocking key load reads, detached from the shared state so
/// the load can run on the blocking pool.
#[derive(Clone)]
struct KeySources {
    master: Arc<dyn MasterKeyStore + Send + Sync>,
    passphrase: Arc<PassphraseFallbackMasterKeyStore>,
}

impl AgentSocketState {
    fn key_sources(&self) -> KeySources {
        KeySources {
            master: Arc::clone(&self.master_key_store),
            passphrase: Arc::clone(&self.passphrase_store),
        }
    }
}

/// A key load failure, mapped to an error response once the load returns.
struct KeyLoadError {
    code: &'static str,
    message: std::borrow::Cow<'static, str>,
}

impl KeyLoadError {
    fn new(code: &'static str, message: impl Into<std::borrow::Cow<'static, str>>) -> Self {
        Self { code, message: message.into() }
    }
}

/// Runs a master-key load on the blocking pool. A Keychain read can wait on a
/// dialog for up to two minutes and the wrapped-keys file lock can block, so
/// neither may run on a runtime worker. Thread-scoped Keychain counters and
/// root-key caches must be set up inside `load`, on the thread that runs it.
async fn load_keys_off_runtime<T: Send + 'static>(
    envelope: &RequestEnvelope,
    load: impl FnOnce() -> Result<T, KeyLoadError> + Send + 'static,
) -> Result<T, ResponseEnvelope> {
    match tokio::task::spawn_blocking(load).await {
        Ok(Ok(loaded)) => Ok(loaded),
        Ok(Err(error)) => Err(error_response(envelope, error.code, &error.message)),
        Err(_) => {
            Err(error_response(envelope, "KeychainUnavailable", "master key load did not complete"))
        }
    }
}

/// Loads the master key for `project_id` from the OS keychain, falling
/// back to the passphrase envelope when a passphrase is supplied and the
/// keychain has no entry, or cannot serve one (no usable keychain, or a
/// missing root wrapping key) while the project has a passphrase envelope.
/// A keychain that refused interaction never falls back. Returns the
/// unwrapped key bytes plus the `UnlockMethod` that should be recorded on
/// the cached entry. Blocks; call it through [`load_keys_off_runtime`].
fn resolve_master_key(
    keys: &KeySources,
    batch: bool,
    passphrase: Option<&str>,
    project_id: &str,
) -> Result<ResolvedMasterKey, KeyLoadError> {
    match keys.master.load_master_key(project_id) {
        Ok(bytes) => Ok(ResolvedMasterKey { bytes, method: UnlockMethod::OsKeychain }),
        Err(error) if passphrase_envelope_may_unlock(&error, &keys.passphrase, project_id) => {
            let Some(passphrase) = passphrase else {
                if batch && keys.passphrase.contains_project(project_id).unwrap_or(false) {
                    return Err(KeyLoadError::new(
                        "UnlockRequired",
                        "unlock batch requires an interactive passphrase",
                    ));
                }
                if let (PlatformError::MasterKeyNotFound, Some(home), false) = (
                    &error,
                    keys.master.side_by_side_home(),
                    keys.passphrase.contains_project(project_id).unwrap_or(false),
                ) {
                    return Err(KeyLoadError::new(
                        "UnlockRequired",
                        locket_platform::side_by_side_missing_key_message(project_id, home),
                    ));
                }
                let reason = if matches!(error, PlatformError::MasterKeyNotFound) {
                    "no master key in OS keychain"
                } else {
                    "the OS keychain cannot provide the master key"
                };
                return Err(KeyLoadError::new(
                    "UnlockRequired",
                    format!("{reason}; supply a passphrase to unlock from the fallback envelope"),
                ));
            };
            match keys.passphrase.load_master_key(project_id, passphrase.as_bytes()) {
                Ok(bytes) => Ok(ResolvedMasterKey { bytes, method: UnlockMethod::Passphrase }),
                Err(PlatformError::MasterKeyNotFound) => Err(KeyLoadError::new(
                    "UnlockRequired",
                    "no passphrase fallback envelope is registered for this project",
                )),
                Err(PlatformError::InvalidPassphrase) => Err(KeyLoadError::new(
                    "UnlockRequired",
                    "passphrase did not authenticate the fallback envelope",
                )),
                Err(error) => Err(KeyLoadError::new(
                    classify_platform_error(&error),
                    "passphrase fallback unwrap failed",
                )),
            }
        }
        Err(error) => Err(KeyLoadError::new(
            classify_platform_error(&error),
            master_key_store_error_message(&error),
        )),
    }
}

/// Whether the passphrase envelope is worth trying after the keychain
/// returned `error`: always when it has no entry (the caller explains how to
/// supply a passphrase), and when it cannot serve one while the project has
/// an envelope. Never after a refused interaction.
fn passphrase_envelope_may_unlock(
    error: &PlatformError,
    passphrase: &PassphraseFallbackMasterKeyStore,
    project_id: &str,
) -> bool {
    match error {
        PlatformError::MasterKeyNotFound => true,
        PlatformError::RootWrappingKeyMissing => {
            passphrase.contains_project(project_id).unwrap_or(false)
        }
        other if other.is_keychain_unavailable() => {
            passphrase.contains_project(project_id).unwrap_or(false)
        }
        _ => false,
    }
}

/// Metadata-only message for a master-key load failure. A missing root
/// wrapping key keeps its recovery hint.
fn master_key_store_error_message(error: &PlatformError) -> String {
    match error {
        PlatformError::RootWrappingKeyMissing => error.to_string(),
        _ => "master key store unavailable".to_owned(),
    }
}

const fn classify_platform_error(error: &PlatformError) -> &'static str {
    match error {
        PlatformError::InvalidMasterKey
        | PlatformError::InvalidPassphraseFallback
        | PlatformError::InvalidRecoveryEnvelope(_)
        | PlatformError::RecoveryEnvelopeSchemaUnsupported(_) => "IntegrityFailure",
        _ => "KeychainUnavailable",
    }
}

#[allow(clippy::too_many_arguments)]
fn append_unlock_audit_row(
    envelope: &RequestEnvelope,
    store: &mut Store,
    payload: &UnlockPayload,
    profile_id: Option<&str>,
    key: &ResolvedMasterKey,
    now_unix_nanos: i128,
    verification: &UserVerificationAudit,
    batch_size: Option<usize>,
) -> Result<(), ResponseEnvelope> {
    let project_id = &payload.project_id;
    let audit_key = match unwrap_audit_key_with_master(store, project_id, &key.bytes) {
        Ok(key) => key,
        Err(_) if batch_size.is_none() && !verification.verified => return Ok(()),
        Err(_) => {
            return Err(error_response(
                envelope,
                "AuditIntegrityFailed",
                "unlock audit key unavailable",
            ));
        }
    };

    let timestamp = i64::try_from(now_unix_nanos).unwrap_or(i64::MAX);
    let unlock_method_str = match key.method {
        UnlockMethod::OsKeychain => "OsKeychain",
        UnlockMethod::Passphrase => "Passphrase",
        UnlockMethod::RecoveryEnvelope => "RecoveryEnvelope",
    };
    let mut metadata = serde_json::json!({
        "schema_version": if batch_size.is_some() { 2 } else { 1 },
        "action": "UNLOCK",
        "status": "SUCCESS",
        "command": AGENT_UNLOCK_COMMAND,
        "client_kind": AGENT_UNLOCK_CLIENT_KIND,
        "method": unlock_method_str,
        "agent_available": true,
        "cached_keys": true,
        "user_verification": verification,
        "grant_actions": [],
        "ttl_seconds": payload.ttl_seconds,
    });
    if let Some(batch_size) = batch_size {
        metadata["batch_size"] = serde_json::json!(batch_size);
    }
    let audit = locket_store::AuditWrite {
        project_id,
        profile_id,
        action: "UNLOCK",
        status: "SUCCESS",
        secret_name: None,
        command: Some(AGENT_UNLOCK_COMMAND),
        metadata_json: &metadata,
        timestamp,
    };
    if store.append_audit(audit_key.as_ref(), &audit).is_err() {
        return Err(error_response(envelope, "CorruptDb", "failed to append UNLOCK audit row"));
    }
    Ok(())
}

async fn handle_register_command_policies(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    crate::policies::handle_register_command_policies(envelope, state, current_unix_nanos()).await
}

async fn handle_list_policies(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let request: crate::policies::ListPoliciesRequest =
        match serde_json::from_value(envelope.payload.clone()) {
            Ok(request) => request,
            Err(_) => return crate::policies::invalid_payload_response(envelope),
        };
    let response = {
        let policies = state.command_policies.lock().await;
        crate::policies::list_policies_response(&request, &policies)
    };
    crate::policies::success_response(envelope, response)
}

async fn handle_list_runtime_sessions(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let request: crate::runtime_sessions::ListRuntimeSessionsRequest =
        match serde_json::from_value(envelope.payload.clone()) {
            Ok(request) => request,
            Err(_) => return crate::runtime_sessions::invalid_payload_response(envelope),
        };
    let response = {
        let sessions = state.runtime_sessions.lock().await;
        crate::runtime_sessions::list_runtime_sessions_response(&request, &sessions)
    };
    crate::runtime_sessions::success_response(envelope, response)
}

async fn handle_list_device_members(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let payload: crate::device_members::ListDeviceMembersRequest =
        match serde_json::from_value(envelope.payload.clone()) {
            Ok(payload) => payload,
            Err(_) => {
                return error_response(
                    envelope,
                    "ProtocolError",
                    "invalid ListDeviceMembers payload",
                );
            }
        };
    let Ok((store, _)) = crate::keys::open_verified_store_for_state_with(
        state,
        &payload.project_id,
        &payload.store_path,
        current_unix_nanos(),
        true,
    )
    .await
    else {
        return error_response(envelope, "AccessDenied", "could not verify metadata store");
    };
    match crate::device_members::list_device_members_from_store(&store, &payload) {
        Ok(response) => {
            let payload = serde_json::to_value(response).unwrap_or(serde_json::Value::Null);
            ResponseEnvelope::Success(SuccessEnvelope::new(envelope.id.clone(), payload))
        }
        Err(error) => {
            let locket_error = error.locket_error();
            ResponseEnvelope::Error(ErrorEnvelope::new(
                envelope.id.clone(),
                format!("{locket_error:?}"),
                error.to_string(),
                false,
            ))
        }
    }
}

async fn handle_list_secrets(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let payload: crate::secrets::ListSecretsRequest =
        match serde_json::from_value(envelope.payload.clone()) {
            Ok(payload) => payload,
            Err(_) => {
                return error_response(envelope, "ProtocolError", "invalid ListSecrets payload");
            }
        };
    let Ok((store, _)) = crate::keys::open_verified_store_for_state_with(
        state,
        &payload.project_id,
        &payload.store_path,
        current_unix_nanos(),
        true,
    )
    .await
    else {
        return error_response(envelope, "AccessDenied", "could not verify metadata store");
    };
    match crate::secrets::list_secrets_from_store(&store, &payload) {
        Ok(response) => {
            let payload = serde_json::to_value(response).unwrap_or(serde_json::Value::Null);
            ResponseEnvelope::Success(SuccessEnvelope::new(envelope.id.clone(), payload))
        }
        Err(error) => {
            let locket_error = error.locket_error();
            ResponseEnvelope::Error(ErrorEnvelope::new(
                envelope.id.clone(),
                format!("{locket_error:?}"),
                error.to_string(),
                false,
            ))
        }
    }
}

async fn handle_list_versions(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let payload: crate::versions::ListVersionsRequest =
        match serde_json::from_value(envelope.payload.clone()) {
            Ok(payload) => payload,
            Err(_) => {
                return error_response(envelope, "ProtocolError", "invalid ListVersions payload");
            }
        };
    let Ok((store, _)) = crate::keys::open_verified_store_for_state_with(
        state,
        &payload.project_id,
        &payload.store_path,
        current_unix_nanos(),
        true,
    )
    .await
    else {
        return error_response(envelope, "AccessDenied", "could not verify metadata store");
    };
    match crate::versions::list_versions_from_store(&store, &payload) {
        Ok(response) => {
            let payload = serde_json::to_value(response).unwrap_or(serde_json::Value::Null);
            ResponseEnvelope::Success(SuccessEnvelope::new(envelope.id.clone(), payload))
        }
        Err(error) => {
            let locket_error = error.locket_error();
            ResponseEnvelope::Error(ErrorEnvelope::new(
                envelope.id.clone(),
                format!("{locket_error:?}"),
                error.to_string(),
                false,
            ))
        }
    }
}

async fn handle_verify_audit(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let payload: crate::audit_verify::VerifyAuditRequest =
        match serde_json::from_value(envelope.payload.clone()) {
            Ok(payload) => payload,
            Err(_) => {
                return error_response(envelope, "ProtocolError", "invalid VerifyAudit payload");
            }
        };
    let response = verify_audit(&payload, state).await;
    match response {
        Ok(response) => {
            let payload = serde_json::to_value(response).unwrap_or(serde_json::Value::Null);
            ResponseEnvelope::Success(SuccessEnvelope::new(envelope.id.clone(), payload))
        }
        Err(error) => error_response(envelope, &error.error_name(), &error.to_string()),
    }
}

async fn handle_list_audit(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let payload: crate::audit::ListAuditRequest =
        match serde_json::from_value(envelope.payload.clone()) {
            Ok(payload) => payload,
            Err(_) => {
                return error_response(envelope, "ProtocolError", "invalid ListAudit payload");
            }
        };
    match list_audit(&payload, state).await {
        Ok(response) => {
            let payload = serde_json::to_value(response).unwrap_or(serde_json::Value::Null);
            ResponseEnvelope::Success(SuccessEnvelope::new(envelope.id.clone(), payload))
        }
        Err(error) => error_response(envelope, &error.error_name(), &error.to_string()),
    }
}

#[derive(Debug, thiserror::Error)]
enum AuditReadError {
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Store(#[from] StoreError),
    #[error(transparent)]
    StoreIdentity(#[from] StoreIdentityError),
}

impl AuditReadError {
    fn error_name(&self) -> String {
        match self {
            Self::Key(_) => "AuditIntegrityFailed".to_owned(),
            Self::StoreIdentity(_) => "AccessDenied".to_owned(),
            Self::Store(error) => format!("{:?}", error.locket_error()),
        }
    }
}

async fn verify_audit(
    payload: &crate::audit_verify::VerifyAuditRequest,
    state: &AgentSocketState,
) -> Result<crate::audit_verify::VerifyAuditResponse, AuditReadError> {
    let Some(master_key) =
        cached_master_key(state, &payload.project_id, current_unix_nanos()).await?
    else {
        return Ok(crate::audit_verify::VerifyAuditResponse::locked());
    };
    let (store, _) = open_verified_store_for_state(
        state,
        &payload.project_id,
        &payload.store_path,
        current_unix_nanos(),
    )
    .await?;
    let audit_key = unwrap_audit_key_with_master(&store, &payload.project_id, &master_key)?;
    Ok(crate::audit_verify::verify_audit(&store, payload, audit_key.as_ref())?)
}

async fn list_audit(
    payload: &crate::audit::ListAuditRequest,
    state: &AgentSocketState,
) -> Result<crate::audit::ListAuditResponse, AuditReadError> {
    let master_key = cached_master_key(state, &payload.project_id, current_unix_nanos()).await?;
    let (store, _) = open_verified_store_for_state(
        state,
        &payload.project_id,
        &payload.store_path,
        current_unix_nanos(),
    )
    .await?;
    let audit_key = master_key
        .as_ref()
        .map(|key| unwrap_audit_key_with_master(&store, &payload.project_id, key))
        .transpose()?;
    Ok(crate::audit::list_audit(&store, payload, audit_key.as_ref().map(AsRef::as_ref))?)
}

/// The Touch ID or password prompt for one grant. It reads after macOS's
/// "locket is trying to …" and names the project and profile from the
/// agent's own store, never client text; ids are a fallback only when the
/// store cannot name them. A dangerous profile is called out.
fn grant_prompt_reason(
    store: Option<&Store>,
    payload: &crate::grant::RequestGrantPayload,
) -> String {
    let project = store
        .and_then(|store| store.get_project(&payload.project_id).ok().flatten())
        .map_or_else(|| payload.project_id.clone(), |project| project.name);
    let profile = store
        .and_then(|store| store.list_profiles(&payload.project_id).ok())
        .and_then(|profiles| profiles.into_iter().find(|profile| profile.id == payload.profile_id));
    let profile_label = match &profile {
        Some(profile) if profile.dangerous => format!("dangerous profile {}", profile.name),
        Some(profile) => format!("profile {}", profile.name),
        None if payload.profile_id == crate::BUNDLE_PROJECT_GRANT_SCOPE => {
            "all profiles".to_owned()
        }
        None => format!("profile {}", payload.profile_id),
    };
    format!("{} for Locket project {project} ({profile_label})", payload.action.prompt_phrase())
}

async fn handle_request_grant(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    peer: Option<PeerIdentity>,
) -> ResponseEnvelope {
    let session = state.session_gate.lock().await;
    if !session.is_empty() {
        return error_response(envelope, "UnlockRequired", "OS session is locked or suspended");
    }
    let authorized = match authorize_grant_request(envelope, state, peer).await {
        Ok(authorized) => authorized,
        Err(response) => return response,
    };
    let verification = if authorized.requires_verification() {
        let reason = grant_prompt_reason(
            authorized.secret.as_ref().and_then(SecretGrantCheck::store),
            &authorized.payload,
        );
        match state.verify_local_user(envelope, "request_grant", reason).await {
            Ok(verification) => Some(verification),
            Err(response) => return response,
        }
    } else {
        None
    };
    let AuthorizedGrant { payload, peer, secret, prepared_policy } = authorized;
    let grant_audit = match secret {
        Some(check) => {
            match finish_secret_grant(envelope, state, &payload, check, verification).await {
                Ok(audit) => audit,
                Err(response) => return response,
            }
        }
        None => None,
    };
    let secret_grant = secret_grant_verification_actions(payload.action).is_some();
    let cache = if secret_grant { Some(state.unlock_cache.lock().await) } else { None };
    let ttl_nanos = i128::from(payload.ttl_seconds).saturating_mul(1_000_000_000);
    let now = current_unix_nanos();
    let record = {
        let mut grants = state.grants.lock().await;
        if cache.as_ref().is_some_and(|cache| cache.lookup(&payload.project_id).is_none()) {
            return unlock_required_for_grant(envelope);
        }
        if let Some(approved) = &prepared_policy
            && let Err(response) = crate::prepare_exec::recheck_preparation(
                envelope,
                state,
                &payload,
                cache.as_ref().and_then(|cache| cache.lookup(&payload.project_id)),
                approved,
            )
        {
            return response;
        }
        match grants.issue_with_peer(
            payload,
            now,
            now.saturating_add(ttl_nanos),
            peer,
            None,
            prepared_policy.map(|approved| approved.revision),
        ) {
            Ok(record) => {
                if let Some(mut audit) = grant_audit
                    && append_grant_verification_audit(&mut audit, &record, now).is_err()
                {
                    let _ = grants.revoke(&record.grant_id);
                    return error_response(
                        envelope,
                        "AuditIntegrityFailed",
                        "could not audit grant approval",
                    );
                }
                drop(grants);
                record
            }
            Err(_) => {
                return error_response(envelope, "ProtocolError", "failed to allocate grant id");
            }
        }
    };
    drop(cache);
    drop(session);
    let response_payload = serde_json::json!({
        "grant_id": record.grant_id,
        "expires_at_unix_nanos": record.expires_at_unix_nanos.to_string(),
        "project_id": record.project_id,
        "profile_id": record.profile_id,
        "action": record.action,
        "ttl_seconds": record.ttl_seconds,
        "binding": record.binding,
    });
    ResponseEnvelope::Success(SuccessEnvelope::new(envelope.id.clone(), response_payload))
}

/// A `RequestGrant` payload that passed every check but user verification.
pub struct AuthorizedGrant {
    /// Payload with the TTL the agent will grant.
    pub payload: crate::grant::RequestGrantPayload,
    /// Connecting process the grant is bound to.
    pub peer: PeerIdentity,
    /// Vault checks for secret-bearing actions.
    pub secret: Option<SecretGrantCheck>,
    pub(crate) prepared_policy: Option<crate::prepare_exec::ApprovedPreparation>,
}

impl AuthorizedGrant {
    /// Whether issuing this grant needs a fresh local user verification.
    pub fn requires_verification(&self) -> bool {
        self.secret.as_ref().is_some_and(|check| check.required)
    }
}

/// Authorizes one `RequestGrant` payload, taken from `envelope`, up to but
/// not including user verification. The caller holds the session gate.
#[allow(clippy::too_many_lines)]
pub async fn authorize_grant_request(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    peer: Option<PeerIdentity>,
) -> Result<AuthorizedGrant, ResponseEnvelope> {
    let mut payload: crate::grant::RequestGrantPayload =
        serde_json::from_value(envelope.payload.clone()).map_err(|_| {
            error_response(envelope, "ProtocolError", "invalid RequestGrant payload")
        })?;
    if !crate::grant::valid_grant_ttl(payload.ttl_seconds) {
        return Err(error_response(
            envelope,
            "MetadataInvalid",
            "grant TTL must be between 1 and 3600 seconds",
        ));
    }
    let Some(peer) = peer.filter(|peer| peer.matches_binding(&payload.binding)) else {
        return Err(error_response(
            envelope,
            "AccessDenied",
            "grant binding does not match the connecting process",
        ));
    };
    if let (Some(policy_name), Some(scope)) =
        (payload.policy_name.as_deref(), payload.binding.execution.as_ref())
        && policy_name != scope.policy_name
    {
        return Err(error_response(
            envelope,
            "AccessDenied",
            "grant policy name does not match execution scope",
        ));
    }
    let verification_actions = secret_grant_verification_actions(payload.action);
    if verification_actions.is_some()
        && state.unlock_cache.lock().await.lookup(&payload.project_id).is_none()
    {
        return Err(unlock_required_for_grant(envelope));
    }
    let prepared_policy = if payload.action.binds_policy_revision() {
        Some(crate::prepare_exec::authorize_preparation(envelope, state, &payload).await?)
    } else {
        None
    };
    if let Some(approved) = &prepared_policy {
        let approved_ttl = approved.policy.ttl.as_secs();
        payload.ttl_seconds = if payload.action == crate::GrantAction::ResolveReference {
            payload.ttl_seconds.min(approved_ttl)
        } else {
            approved_ttl
        };
    } else if state.enforce_daemon_user_verification
        && payload.action == crate::GrantAction::RunPolicy
    {
        payload.ttl_seconds = authorize_run_policy_grant(envelope, state, &payload).await?;
    } else if let Some(policy_name) = payload.policy_name.clone() {
        let policy_ttl_seconds = {
            let policies = state.command_policies.lock().await;
            policies
                .iter()
                .find(|policy| {
                    policy.project_id == payload.project_id && policy.name == policy_name
                })
                .map(|policy| policy.ttl_seconds)
        };
        let Some(policy_ttl_seconds) = policy_ttl_seconds else {
            return Err(error_response(envelope, "PolicyNotFound", "command policy not found"));
        };
        if !crate::grant::valid_grant_ttl(policy_ttl_seconds) {
            return Err(error_response(
                envelope,
                "MetadataInvalid",
                "policy grant TTL must be between 1 and 3600 seconds",
            ));
        }
        payload.ttl_seconds = policy_ttl_seconds;
    }
    if payload.action.is_desktop_crud() {
        payload.ttl_seconds = payload.ttl_seconds.min(crate::grant::DESKTOP_CRUD_GRANT_TTL_SECS);
    }
    let secret = match verification_actions {
        Some(actions) => {
            let mut check =
                check_secret_grant(envelope, state, &payload, actions, current_unix_nanos())
                    .await?;
            check.required |= prepared_policy
                .as_ref()
                .is_some_and(|approved| approved.policy.require_user_verification);
            Some(check)
        }
        None => None,
    };
    Ok(AuthorizedGrant { payload, peer, secret, prepared_policy })
}

async fn authorize_run_policy_grant(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &crate::RequestGrantPayload,
) -> Result<u64, ResponseEnvelope> {
    let denied = || {
        error_response(
            envelope,
            "AccessDenied",
            "run grant does not match the approved execution scope",
        )
    };
    let scope = payload.binding.execution.as_ref().ok_or_else(denied)?;
    if payload.policy_name.as_deref() != Some(scope.policy_name.as_str()) {
        return Err(denied());
    }
    let path = state.canonical_store_path.as_deref().ok_or_else(denied)?;
    let (store, _) = crate::keys::open_verified_store_for_state_with(
        state,
        &payload.project_id,
        path,
        current_unix_nanos(),
        true,
    )
    .await
    .map_err(|_| denied())?;
    let ttl = crate::resolve::approved_run_scope(
        &store,
        &payload.project_id,
        &payload.profile_id,
        scope,
        payload.confirm_dangerous,
    )
    .map_err(|()| denied())?
    .ttl_seconds;
    if !crate::grant::valid_grant_ttl(ttl) {
        return Err(denied());
    }
    Ok(ttl)
}

pub struct GrantVerificationAudit {
    store: Store,
    key: Zeroizing<KeyBytes>,
    verification: UserVerificationAudit,
}

fn unlock_required_for_grant(envelope: &RequestEnvelope) -> ResponseEnvelope {
    let message = if envelope.payload.get("action").and_then(serde_json::Value::as_str)
        == Some("CopySecretToShared")
    {
        "unlock the source vault before copying to the Global Vault"
    } else {
        "unlock the project before requesting a grant"
    };
    error_response(envelope, "UnlockRequired", message)
}

const fn secret_grant_verification_actions(
    action: crate::GrantAction,
) -> Option<&'static [&'static str]> {
    use crate::GrantAction;

    match action {
        GrantAction::Reveal => Some(&["reveal"]),
        GrantAction::Copy | GrantAction::CopySecretToShared => Some(&["copy"]),
        GrantAction::Export
        | GrantAction::ImportDotenv
        | GrantAction::SetSecret
        | GrantAction::ApplyPolicy
        | GrantAction::CreateProfile
        | GrantAction::DeleteSecret => Some(&["reveal", "copy"]),
        GrantAction::TeamSync
        | GrantAction::PrepareExec
        | GrantAction::ResolveReference
        | GrantAction::ScanKnownValues => Some(&[]),
        _ => None,
    }
}

/// Vault state captured while authorizing a secret-bearing grant, before
/// any user verification.
pub struct SecretGrantCheck {
    store: Option<Store>,
    master: Option<Zeroizing<KeyBytes>>,
    /// Whether this grant needs a fresh local user verification.
    pub required: bool,
}

impl SecretGrantCheck {
    /// Opened grant store, when the request named one.
    pub const fn store(&self) -> Option<&Store> {
        self.store.as_ref()
    }

    /// Releases the store handle once another item of the same project holds one.
    pub fn release_store(&mut self) {
        self.store = None;
    }
}

pub async fn authorize_prepared_grant(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &crate::grant::RequestGrantPayload,
    now_unix_nanos: i128,
    force_verification: bool,
) -> Result<Option<GrantVerificationAudit>, ResponseEnvelope> {
    let mut check = check_secret_grant(envelope, state, payload, &[], now_unix_nanos).await?;
    check.required |= force_verification;
    if !check.required {
        return Ok(None);
    }
    let reason = grant_prompt_reason(check.store(), payload);
    let verification = state.verify_local_user(envelope, "request_grant", reason).await?;
    finish_secret_grant(envelope, state, payload, check, Some(verification)).await
}

/// Checks the unlock, profile, dangerous-profile confirmation, and
/// verification policy of a secret-bearing grant, without verifying the user.
pub async fn check_secret_grant(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &crate::grant::RequestGrantPayload,
    verification_actions: &[&str],
    _now_unix_nanos: i128,
) -> Result<SecretGrantCheck, ResponseEnvelope> {
    use crate::GrantAction;

    let locked = || unlock_required_for_grant(envelope);
    let (store, master) = {
        let cache = state.unlock_cache.lock().await;
        let entry = cache.lookup(&payload.project_id).ok_or_else(locked)?;
        let cached_path = entry.audit_context().map(|context| context.store_path.as_path());
        let path = if payload.action.binds_policy_revision() {
            state.canonical_store_path.as_deref().or(cached_path)
        } else {
            envelope
                .payload
                .get("store_path")
                .and_then(serde_json::Value::as_str)
                .map(Path::new)
                .or(cached_path)
                .or(state.canonical_store_path.as_deref())
        };
        let store = path
            .map(|path| state.open_store(path, entry.store_identity.as_ref(), false))
            .transpose()
            .map_err(|_| error_response(envelope, "AccessDenied", "could not verify grant store"))?
            .map(|(store, _)| store);
        let master = master_key_array(entry.key_bytes()).ok();
        drop(cache);
        (store, master)
    };
    if let Some(store) = &store {
        let profiles = store
            .list_profiles(&payload.project_id)
            .map_err(|_| error_response(envelope, "CorruptDb", "could not read grant profile"))?;
        let project_wide = payload.profile_id == crate::backup::BUNDLE_PROJECT_GRANT_SCOPE
            && matches!(payload.action, GrantAction::Export | GrantAction::ImportDotenv);
        let dangerous = if project_wide {
            profiles.iter().any(|profile| profile.dangerous)
        } else {
            profiles
                .iter()
                .find(|profile| profile.id == payload.profile_id)
                .ok_or_else(|| {
                    error_response(envelope, "ProfileNotFound", "grant profile not found")
                })?
                .dangerous
        };
        if dangerous && !payload.confirm_dangerous && payload.action != GrantAction::CreateProfile {
            return Err(error_response(
                envelope,
                "ConfirmationFailed",
                "dangerous profile requires explicit confirmation",
            ));
        }
    }

    let required = if verification_actions.is_empty() {
        state.enforce_daemon_user_verification
    } else {
        state
            .verification_required(store.as_ref(), &payload.project_id, verification_actions)
            .map_err(|()| {
                error_response(envelope, "AccessDenied", "could not read grant verification policy")
            })?
    };
    Ok(SecretGrantCheck { store, master, required })
}

/// Completes a checked secret-bearing grant after the user verification it
/// required: re-checks the unlock and loads the key for its audit row.
pub async fn finish_secret_grant(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
    payload: &crate::grant::RequestGrantPayload,
    check: SecretGrantCheck,
    verification: Option<UserVerificationAudit>,
) -> Result<Option<GrantVerificationAudit>, ResponseEnvelope> {
    let Some(verification) = verification.filter(|_| check.required) else {
        return Ok(None);
    };
    if state.unlock_cache.lock().await.lookup(&payload.project_id).is_none() {
        return Err(unlock_required_for_grant(envelope));
    }
    let Some(store) = check.store else { return Ok(None) };
    let missing_key =
        || error_response(envelope, "AuditIntegrityFailed", "grant audit key unavailable");
    let master = check.master.ok_or_else(missing_key)?;
    let key = unwrap_audit_key_with_master(&store, &payload.project_id, &master)
        .map_err(|_| missing_key())?;
    Ok(Some(GrantVerificationAudit { store, key, verification }))
}

pub fn append_grant_verification_audit(
    audit: &mut GrantVerificationAudit,
    record: &crate::grant::GrantRecord,
    now: i128,
) -> Result<(), StoreError> {
    append_grant_audit_row(audit, record, now, None)
}

/// Appends the `AGENT_GRANT` row for one verified grant. `batch_size` marks a
/// grant issued by `RequestGrantBatch` under one shared verification.
pub fn append_grant_audit_row(
    audit: &mut GrantVerificationAudit,
    record: &crate::grant::GrantRecord,
    now: i128,
    batch_size: Option<usize>,
) -> Result<(), StoreError> {
    let command =
        if batch_size.is_some() { "agent RequestGrantBatch" } else { "agent RequestGrant" };
    // Schema 2 carries `batch_size`, as batched `UNLOCK` rows do.
    let mut metadata = serde_json::json!({
        "schema_version": if batch_size.is_some() { 2 } else { 1 },
        "action": "AGENT_GRANT",
        "status": "SUCCESS",
        "command": command,
        "client_kind": "agent",
        "grant_actions": [record.action],
        "process_id": record.binding.pid,
        "process_start_time": record.binding.process_start_time,
        "grant_id": record.grant_id,
        "ttl_seconds": record.ttl_seconds,
        "user_verification": audit.verification,
    });
    if let Some(batch_size) = batch_size {
        metadata["batch_size"] = serde_json::json!(batch_size);
    }
    let profile_id = (record.profile_id != crate::backup::BUNDLE_PROJECT_GRANT_SCOPE)
        .then_some(record.profile_id.as_str());
    audit.store.append_audit(
        audit.key.as_ref(),
        &locket_store::AuditWrite {
            project_id: &record.project_id,
            profile_id,
            action: "AGENT_GRANT",
            status: "SUCCESS",
            secret_name: None,
            command: Some(command),
            metadata_json: &metadata,
            timestamp: i64::try_from(now).unwrap_or(i64::MAX),
        },
    )?;
    Ok(())
}

async fn handle_revoke_grant(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let payload: crate::grant::GrantIdPayload =
        match serde_json::from_value(envelope.payload.clone()) {
            Ok(payload) => payload,
            Err(_) => {
                return error_response(envelope, "ProtocolError", "invalid RevokeGrant payload");
            }
        };
    let removed = {
        let mut grants = state.grants.lock().await;
        grants.revoke(&payload.grant_id)
    };
    if removed.is_some() {
        ResponseEnvelope::Success(SuccessEnvelope::new(
            envelope.id.clone(),
            serde_json::Value::Null,
        ))
    } else {
        error_response(envelope, "GrantRequired", "grant not found")
    }
}

async fn handle_expire_grant(
    envelope: &RequestEnvelope,
    state: &AgentSocketState,
) -> ResponseEnvelope {
    let payload: crate::grant::GrantIdPayload =
        match serde_json::from_value(envelope.payload.clone()) {
            Ok(payload) => payload,
            Err(_) => {
                return error_response(envelope, "ProtocolError", "invalid ExpireGrant payload");
            }
        };
    let outcome = {
        let mut grants = state.grants.lock().await;
        let now = current_unix_nanos();
        match grants.get(&payload.grant_id) {
            None => ExpireOutcome::Unknown,
            Some(record) if now >= record.expires_at_unix_nanos => {
                grants.revoke(&payload.grant_id);
                ExpireOutcome::DroppedExpired
            }
            Some(_) => ExpireOutcome::StillLive,
        }
    };
    match outcome {
        ExpireOutcome::DroppedExpired | ExpireOutcome::Unknown => ResponseEnvelope::Success(
            SuccessEnvelope::new(envelope.id.clone(), serde_json::Value::Null),
        ),
        ExpireOutcome::StillLive => {
            error_response(envelope, "ProtocolError", "grant is still live")
        }
    }
}

#[derive(Clone, Copy)]
enum ExpireOutcome {
    DroppedExpired,
    Unknown,
    StillLive,
}

fn response_frame(response: &ResponseEnvelope) -> io::Result<Zeroizing<Vec<u8>>> {
    encode_frame(response, DEFAULT_MAX_MESSAGE_SIZE).map(Zeroizing::new).map_err(io::Error::other)
}

async fn write_frame(stream: &mut (impl AsyncWrite + Unpin), frame: &[u8]) -> io::Result<()> {
    stream.write_all(frame).await?;
    stream.flush().await
}

async fn write_rpc_response(
    stream: &mut (impl AsyncWrite + Unpin),
    response: &ResponseEnvelope,
) -> io::Result<()> {
    write_frame(stream, &response_frame(response)?).await
}

#[cfg(unix)]
async fn write_response(stream: &mut UnixStream, response: &ResponseEnvelope) -> bool {
    write_rpc_response(stream, response).await.is_ok()
}

/// Returns the bound socket's filesystem permission bits.
///
/// Returns `None` when the path does not exist or `metadata` fails.
/// Surfaced as a public helper for tests and `locket doctor`.
#[must_use]
#[cfg(unix)]
pub fn socket_permission_mode(path: &Path) -> Option<u32> {
    std::fs::metadata(path).ok().map(|metadata| metadata.permissions().mode() & 0o777)
}

#[cfg(test)]
mod delivery_authorization_tests {
    use super::*;

    #[test]
    fn delivery_without_policy_is_reserved_for_reveal_and_copy() -> Result<(), crate::UnknownMethod>
    {
        let mut cache = crate::UnlockCache::default();
        cache.insert(
            "vault".into(),
            UnlockEntry::new(vec![1; 32], 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        for name in [
            "TeamSyncStatus",
            "TeamSyncConfigure",
            "team_sync.clear",
            "TeamSyncNow",
            "team_sync.test_remote",
            "TeamSyncReconcile",
            "CreateJoinInvite",
            "ListJoinInvites",
            "CancelJoinInvite",
            "ApproveJoin",
            "Status",
            "Unlock",
            "unlock_batch",
            "Lock",
            "Shutdown",
            "RequestGrant",
            "RequestGrantBatch",
            "RevokeGrant",
            "ExpireGrant",
            "ResolveReference",
            "PrepareExec",
            "ScanKnownValues",
            "ListRuntimeSessions",
            "ListPolicies",
            "ListDeviceMembers",
            "Reveal",
            "Copy",
            "VerifyAudit",
            "ListAudit",
            "ReadConfig",
            "WriteConfig",
            "SubscribeStatus",
            "CancelSubscription",
            "ListSecrets",
            "ListProjects",
            "DiscoverSecrets",
            "ListVersions",
            "SetSecret",
            "CreateProfile",
            "DeleteSecret",
            "CopySecretToShared",
            "LinkSecret",
            "UnlinkSecret",
            "ListSharedUsages",
            "ListDuplicates",
            "ImportDotenv",
            "CompareDotenv",
            "RecordEnvArchive",
            "ReserveRunAudit",
            "RecordRunPolicy",
            "ObserveRunChild",
            "ApplyPolicy",
            "ApproveCommandPolicies",
            "SetActiveProfile",
            "RegisterIdeEnvSession",
            "IdeEnvSession",
            "RegisterCommandPolicies",
            "PolicyDoctor",
            "ExportBundle",
            "ImportBundle",
            "VerifyBundle",
            "RecoveryRotate",
        ] {
            let method = name.parse::<AgentMethod>()?;
            let request = RequestEnvelope::new("delivery", method, serde_json::Value::Null);
            assert_eq!(
                SecretDelivery::authorize(&request, &cache, "vault", None).is_some(),
                matches!(name, "Reveal" | "Copy"),
                "{name}",
            );
        }
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn prepared_reference_delivery_refuses_a_reapproved_policy()
    -> Result<(), Box<dyn std::error::Error>> {
        use tokio::io::AsyncReadExt as _;

        let directory = tempfile::tempdir()?;
        let store_path = directory.path().join("store.db");
        let mut store = Store::open(&store_path)?;
        store.initialize_schema()?;
        store.insert_project_if_absent("vault", "Fixture vault", 1)?;
        let policy = "schema_version=1\nproject_id='vault'\ndefault_profile='dev'\n\
                      [commands.fixture]\nargv=['fixture']\n";
        crate::prepare_exec::install_approved_policy_fixture(&mut store, directory.path(), policy)?;
        let revision = crate::resolve::approved_policy_document(&store, "vault", "fixture")
            .map_err(|_| "fixture policy has no approval")?
            .revision;
        let (store_path, store_identity) = StoreFileIdentity::capture(&store_path)?;
        let state = AgentSocketState::locked("test").with_canonical_store_path(store_path.clone());
        let mut cache = state.unlock_cache.lock().await;
        cache.insert(
            "vault".into(),
            UnlockEntry::new(vec![1; 32], 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        let delivery = SecretDelivery::authorize_reference(
            &cache,
            None,
            ReferenceDeliveryAuthorization {
                project_id: "vault".into(),
                revision,
                store_path,
                store_identity,
            },
        )
        .ok_or("fixture unlock unavailable")?;
        drop(cache);
        let request =
            RequestEnvelope::new("fixture", AgentMethod::ResolveReference, serde_json::Value::Null);
        let prepared = ResponseEnvelope::Success(SuccessEnvelope::new(
            request.id.clone(),
            serde_json::json!({"value": "fixture value"}),
        ));
        for still_approved in [true, false] {
            if !still_approved {
                let revised = format!("{policy}ttl='60s'\n");
                crate::prepare_exec::install_approved_policy_fixture(
                    &mut store,
                    directory.path(),
                    &revised,
                )?;
            }
            let (mut writer, mut reader) = tokio::io::duplex(4096);
            write_prepared_delivery(&request, &state, &prepared, &delivery, &mut writer).await?;
            drop(writer);
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).await?;
            let (response, consumed) =
                crate::decode_response_frame(&bytes, DEFAULT_MAX_MESSAGE_SIZE)?;
            assert_eq!(consumed, bytes.len());
            if still_approved {
                assert_eq!(response, prepared);
            } else {
                assert!(matches!(response, ResponseEnvelope::Error(error)
                    if error.error == "GrantRequired" && error.id == request.id));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod client_version_tests {
    use super::*;
    use std::time::Duration;

    const PROTECTED: [AgentMethod; 8] = [
        AgentMethod::ImportDotenv,
        AgentMethod::RecordEnvArchive,
        AgentMethod::CreateProfile,
        AgentMethod::RequestGrant,
        AgentMethod::RequestGrantBatch,
        AgentMethod::ReserveRunAudit,
        AgentMethod::RecordRunPolicy,
        AgentMethod::ApproveCommandPolicies,
    ];

    fn error_code(response: &ResponseEnvelope) -> Option<&str> {
        match response {
            ResponseEnvelope::Error(error) => Some(error.error.as_str()),
            ResponseEnvelope::Success(_) => None,
        }
    }

    #[test]
    fn protected_writes_and_unlock_all_carry_this_build_version() {
        let payload = serde_json::json!({});
        for method in PROTECTED {
            let request = RequestEnvelope::new("bound", method, payload.clone());
            assert_eq!(request.client_version.as_deref(), Some(crate::BUILD_VERSION), "{method:?}");
        }
        let all = RequestEnvelope::new(
            "all",
            AgentMethod::UnlockBatch,
            serde_json::json!({"projects": [], "all": true}),
        );
        assert_eq!(all.client_version.as_deref(), Some(crate::BUILD_VERSION));
        for method in [AgentMethod::Unlock, AgentMethod::UnlockBatch] {
            let request = RequestEnvelope::new(
                "execution",
                method,
                serde_json::json!({"reason_detail": "npm run dev"}),
            );
            assert_eq!(
                request.client_version.as_deref(),
                Some(crate::envelope::EXECUTION_UNLOCK_CLIENT_VERSION),
            );
        }
        for (method, payload) in [
            (AgentMethod::UnlockBatch, serde_json::json!({"projects": []})),
            (AgentMethod::Unlock, serde_json::json!({})),
            (AgentMethod::Status, serde_json::Value::Null),
            (AgentMethod::SetSecret, serde_json::json!({})),
        ] {
            let request = RequestEnvelope::new("unbound", method, payload);
            assert_eq!(request.client_version, None, "{method:?}");
            // An unbound request serializes exactly as before.
            let wire = serde_json::to_value(&request).unwrap_or_default();
            assert!(wire.get("client_version").is_none());
        }
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_write_bound_to_another_version_is_refused_before_any_lock()
    -> Result<(), Box<dyn std::error::Error>> {
        let state = AgentSocketState::locked("test");
        // Held locks prove the refusal comes first: an unlock would wait on
        // the session gate and a write on the unlock cache.
        let session = state.session_gate.lock().await;
        let cache = state.unlock_cache.lock().await;
        let mut requests: Vec<_> = PROTECTED
            .iter()
            .map(|method| RequestEnvelope::new("bound", *method, serde_json::json!({})))
            .collect();
        requests.push(RequestEnvelope::new(
            "all",
            AgentMethod::UnlockBatch,
            serde_json::json!({"projects": [], "all": true}),
        ));
        for mut request in requests {
            request.client_version = Some("0.0.0-other".into());
            let response =
                tokio::time::timeout(Duration::from_secs(1), dispatch(&request, &state)).await?;
            assert_eq!(error_code(&response), Some(AGENT_VERSION_MISMATCH), "{}", request.kind);
        }
        drop((session, cache));
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_matching_or_absent_client_version_reaches_the_handler()
    -> Result<(), Box<dyn std::error::Error>> {
        let state = AgentSocketState::locked("test");
        for client_version in [Some(crate::BUILD_VERSION.to_owned()), None] {
            for method in PROTECTED {
                let mut request = RequestEnvelope::new("bound", method, serde_json::json!({}));
                request.client_version.clone_from(&client_version);
                let response = dispatch(&request, &state).await;
                assert_ne!(error_code(&response), Some(AGENT_VERSION_MISMATCH), "{method:?}");
            }
            let mut unlock = RequestEnvelope::new(
                "all",
                AgentMethod::UnlockBatch,
                serde_json::json!({"projects": [], "all": true}),
            );
            unlock.client_version.clone_from(&client_version);
            let response = dispatch(&unlock, &state).await;
            assert_eq!(error_code(&response), Some("MetadataInvalid"));
        }
        Ok(())
    }

    #[test]
    fn unknown_top_level_envelope_fields_decode_so_older_agents_ignore_the_binding()
    -> Result<(), Box<dyn std::error::Error>> {
        // Agents through 0.3.21 decode `RequestEnvelope` without
        // `deny_unknown_fields`; a field they do not know, as
        // `client_version` is to them, is dropped rather than refused.
        let body = serde_json::to_vec(&serde_json::json!({
            "v": crate::PROTOCOL_VERSION, "id": "old", "kind": "Status",
            "payload": {}, "a_field_this_agent_does_not_know": "x",
        }))?;
        let mut frame = u32::try_from(body.len())?.to_le_bytes().to_vec();
        frame.extend_from_slice(&body);
        let (request, _) = decode_request_frame(&frame, DEFAULT_MAX_MESSAGE_SIZE)?;
        assert_eq!(request.kind, "Status");
        Ok(())
    }
}

#[cfg(test)]
mod unlock_key_load_tests {
    use super::*;
    use std::sync::atomic::AtomicBool;
    use std::sync::mpsc;
    use std::time::Duration;

    /// A key store whose load stands in for a Keychain dialog: it blocks its
    /// thread until released, for at most two seconds.
    struct SlowKeys {
        started: AtomicBool,
        finished: AtomicBool,
        release: std::sync::Mutex<mpsc::Receiver<()>>,
    }

    impl MasterKeyStore for SlowKeys {
        fn store_master_key(&self, _: &str, _: &KeyBytes) -> Result<(), PlatformError> {
            Ok(())
        }

        fn load_master_key(&self, _: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
            self.started.store(true, Ordering::SeqCst);
            let _ = self
                .release
                .lock()
                .map_err(|_| PlatformError::MemoryPoisoned)?
                .recv_timeout(Duration::from_secs(2));
            self.finished.store(true, Ordering::SeqCst);
            Ok(Zeroizing::new([3; 32]))
        }

        fn delete_master_key(&self, _: &str) -> Result<(), PlatformError> {
            Ok(())
        }
    }

    async fn status_answers_while_a_slow_key_load_is_in_flight(
        method: AgentMethod,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let (release, waiting) = mpsc::channel();
        let keys = Arc::new(SlowKeys {
            started: AtomicBool::new(false),
            finished: AtomicBool::new(false),
            release: std::sync::Mutex::new(waiting),
        });
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("store.db");
        let mut store = Store::open(&path)?;
        store.initialize_schema()?;
        store.insert_project_if_absent("project", "Project", 1)?;
        drop(store);
        let state = AgentSocketState::with_stores(
            "test",
            crate::current_process_uid(),
            keys.clone(),
            Arc::new(PassphraseFallbackMasterKeyStore::new(directory.path().join("fallback"))),
        )
        .with_canonical_store_path(path);
        let item = serde_json::json!({"project_id": "project", "ttl_seconds": 60});
        let payload = if method == AgentMethod::UnlockBatch {
            serde_json::json!({"projects": [item]})
        } else {
            item
        };
        let unlocking_state = state.clone();
        let unlocking = tokio::spawn(async move {
            dispatch(&RequestEnvelope::new("unlock", method, payload), &unlocking_state).await
        });
        for _ in 0..1_000 {
            if keys.started.load(Ordering::SeqCst) || unlocking.is_finished() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        assert!(keys.started.load(Ordering::SeqCst), "the unlock never reached its key load");
        let status = dispatch(
            &RequestEnvelope::new("status", AgentMethod::Status, serde_json::Value::Null),
            &state,
        )
        .await;
        assert!(matches!(status, ResponseEnvelope::Success(_)), "{status:?}");
        assert!(!keys.finished.load(Ordering::SeqCst), "Status waited for the key load");
        release.send(())?;
        let unlocked = tokio::time::timeout(Duration::from_secs(5), unlocking).await??;
        assert!(keys.finished.load(Ordering::SeqCst));
        drop(unlocked);
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_slow_unlock_key_load_does_not_stall_status() -> Result<(), Box<dyn std::error::Error>>
    {
        status_answers_while_a_slow_key_load_is_in_flight(AgentMethod::Unlock).await
    }

    #[tokio::test(flavor = "current_thread")]
    async fn a_slow_batch_unlock_key_load_does_not_stall_status()
    -> Result<(), Box<dyn std::error::Error>> {
        status_answers_while_a_slow_key_load_is_in_flight(AgentMethod::UnlockBatch).await
    }
}

#[cfg(test)]
fn prepare_grant_test_state(
    directory: &tempfile::TempDir,
) -> Result<AgentSocketState, Box<dyn std::error::Error>> {
    let path = directory.path().join("store.db");
    let mut store = Store::open(&path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("project", "Prepare fixture", 1)?;
    store.insert_profile_if_absent("profile", "project", "dev", false, 1)?;
    crate::prepare_exec::install_approved_policy_fixture(
        &mut store,
        directory.path(),
        "schema_version=1\nproject_id='project'\ndefault_profile='dev'\n\
         [commands.dev]\nargv=['fixture']\nttl='60s'\n",
    )?;
    Ok(AgentSocketState::locked("test").with_canonical_store_path(path))
}

#[cfg(test)]
mod team_sync_lock_tests {
    use super::*;
    use crate::unlock_cache::{UnlockEntry, UnlockMethod};
    use std::time::Duration;

    #[tokio::test(flavor = "current_thread")]
    async fn team_sync_lock_waits_for_inflight_unlock_then_erases_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let state = AgentSocketState::locked("test");
        state.seed_master_key("project", &[4; 32])?;
        let cache = state.unlock_cache.lock().await;
        let unlocking_state = state.clone();
        let unlocking = tokio::spawn(async move {
            dispatch(
                &RequestEnvelope::new(
                    "unlock",
                    AgentMethod::Unlock,
                    serde_json::json!({"project_id":"project", "ttl_seconds":60}),
                ),
                &unlocking_state,
            )
            .await
        });
        tokio::task::yield_now().await;
        assert!(state.session_gate.try_lock().is_err());
        let locking_state = state.clone();
        let locking = tokio::spawn(async move {
            locking_state.lock_for_team_sync_event("project", current_unix_nanos()).await
        });
        tokio::task::yield_now().await;
        drop(cache);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), unlocking).await??,
            ResponseEnvelope::Success(_)
        ));
        let outcome = tokio::time::timeout(Duration::from_secs(1), locking).await???;
        assert_eq!(outcome.cached_keys_cleared, 1);
        assert!(state.unlock_cache.lock().await.is_empty());
        assert!(state.session_gate.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn team_sync_lock_waits_for_prepared_grant_then_revokes_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let state = prepare_grant_test_state(&directory)?;
        state.unlock_cache.lock().await.insert(
            "project".into(),
            UnlockEntry::new(
                vec![4; 32],
                current_unix_nanos(),
                Duration::from_secs(60),
                UnlockMethod::Passphrase,
            ),
        );
        let grants = state.grants.lock().await;
        let preparing_state = state.clone();
        let preparing = tokio::spawn(async move {
            crate::tests::dispatch_as_current_process(&RequestEnvelope::new("prepare", AgentMethod::PrepareExec,
                serde_json::json!({"project_id":"project", "profile_id":"profile", "policy_name":"dev"})), &preparing_state).await
        });
        tokio::task::yield_now().await;
        assert!(state.session_gate.try_lock().is_err());
        let locking_state = state.clone();
        let locking = tokio::spawn(async move {
            locking_state.lock_for_team_sync_event("project", current_unix_nanos()).await
        });
        tokio::task::yield_now().await;
        drop(grants);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), preparing).await??,
            ResponseEnvelope::Success(_)
        ));
        let outcome = tokio::time::timeout(Duration::from_secs(1), locking).await???;
        assert_eq!(outcome.live_grants_revoked, 1);
        assert!(state.grants.lock().await.is_empty());
        assert!(state.unlock_cache.lock().await.is_empty());
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod cache_status_tests {
    use std::sync::Arc;
    use std::time::Duration;

    use super::*;
    use crate::unlock_cache::{UnlockCache, UnlockEntry, UnlockMethod};
    use tokio::sync::Mutex;

    #[tokio::test(flavor = "current_thread")]
    async fn native_lock_waits_for_inflight_unlock_then_erases_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let state =
            AgentSocketState::for_tests("test", 0, Arc::new(Mutex::new(UnlockCache::default())));
        state.seed_master_key("project", &[4; 32])?;
        // Pause Unlock at its first cache access while it owns the session gate.
        let cache = state.unlock_cache.lock().await;
        let unlock_state = state.clone();
        let unlock = tokio::spawn(async move {
            dispatch(
                &RequestEnvelope::new(
                    "unlock",
                    AgentMethod::Unlock,
                    serde_json::json!({"project_id":"project", "ttl_seconds":60}),
                ),
                &unlock_state,
            )
            .await
        });
        tokio::task::yield_now().await;
        assert!(state.session_gate.try_lock().is_err());
        let lock_state = state.clone();
        let lock = tokio::spawn(async move {
            lock_state
                .lock_for_native_session_event(
                    SessionLockSource::SystemSleep,
                    true,
                    current_unix_nanos(),
                )
                .await
        });
        tokio::task::yield_now().await;
        drop(cache);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), unlock).await??,
            ResponseEnvelope::Success(_)
        ));
        tokio::time::timeout(Duration::from_secs(1), lock).await???;
        assert!(state.unlock_cache.lock().await.is_empty());
        assert!(!state.session_gate.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test(flavor = "current_thread")]
    async fn native_lock_waits_for_prepared_grant_then_revokes_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let state = prepare_grant_test_state(&directory)?;
        state.unlock_cache.lock().await.insert(
            "project".into(),
            UnlockEntry::new(
                vec![4; 32],
                current_unix_nanos(),
                Duration::from_secs(60),
                UnlockMethod::Passphrase,
            ),
        );
        // Hold issuance after PrepareExec has checked the cache. Native locking
        // must wait for the whole request, then revoke its newly created grant.
        let grants = state.grants.lock().await;
        let preparing_state = state.clone();
        let preparing = tokio::spawn(async move {
            crate::tests::dispatch_as_current_process(&RequestEnvelope::new("prepare", AgentMethod::PrepareExec,
                serde_json::json!({"project_id":"project", "profile_id":"profile", "policy_name":"dev"})), &preparing_state).await
        });
        tokio::task::yield_now().await;
        assert!(state.session_gate.try_lock().is_err());
        let locking_state = state.clone();
        let locking = tokio::spawn(async move {
            locking_state
                .lock_for_native_session_event(
                    SessionLockSource::ScreenLock,
                    true,
                    current_unix_nanos(),
                )
                .await
        });
        tokio::task::yield_now().await;
        drop(grants);
        assert!(matches!(
            tokio::time::timeout(Duration::from_secs(1), preparing).await??,
            ResponseEnvelope::Success(_)
        ));
        tokio::time::timeout(Duration::from_secs(1), locking).await???;
        assert!(state.grants.lock().await.is_empty());
        assert!(state.unlock_cache.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn scoped_status_does_not_borrow_another_projects_unlock() {
        let cache = Arc::new(Mutex::new(UnlockCache::default()));
        cache.lock().await.insert(
            "project-a".into(),
            UnlockEntry::new(
                b"test-key".to_vec(),
                1_000_000_000,
                Duration::from_secs(60),
                UnlockMethod::Passphrase,
            ),
        );
        let state =
            AgentSocketState::for_tests("test", crate::peer_cred::current_process_uid(), cache);
        let locked = state.status_snapshot_for_project("project-b", 1_500_000_000).await;
        assert_eq!(locked.project_id.as_deref(), Some("project-b"));
        assert_eq!(locked.lock_state, LockState::Locked);
        assert_eq!(locked.unlock_ttl_seconds, None);
        assert!(!locked.scan_warning_count_known);
        let live = state.status_snapshot_for_project("project-a", 1_500_000_000).await;
        assert_eq!(live.lock_state, LockState::Unlocked);
        assert_eq!(live.unlock_ttl_seconds, Some(60));
        assert_eq!(live.profile_name, None);
        tokio::time::advance(Duration::from_secs(60)).await;
        let expired = state.status_snapshot_for_project("project-a", 61_000_000_000).await;
        assert_eq!(expired.lock_state, LockState::Locked);
        assert_eq!(expired.unlock_ttl_seconds, None);
    }

    #[tokio::test(start_paused = true)]
    async fn status_reports_unlocked_when_cache_has_live_entry() {
        let cache = Arc::new(Mutex::new(UnlockCache::default()));
        cache.lock().await.insert(
            "proj-1".to_owned(),
            UnlockEntry::new(
                b"k".to_vec(),
                1_000_000_000,
                Duration::from_secs(60),
                UnlockMethod::Passphrase,
            ),
        );
        let state = AgentSocketState::for_tests(
            "test-version",
            crate::peer_cred::current_process_uid(),
            cache.clone(),
        );

        let snapshot = state.status_snapshot(1_500_000_000).await;

        assert_eq!(snapshot.lock_state, LockState::Unlocked);
        assert_eq!(snapshot.unlock_ttl_seconds, Some(60));
    }
}

#[cfg(test)]
mod frame_tests {
    use super::*;
    use crate::encode_frame;

    #[tokio::test]
    async fn reads_a_large_frame_and_preserves_the_next_frame()
    -> Result<(), Box<dyn std::error::Error>> {
        let first = RequestEnvelope::new(
            "large",
            AgentMethod::Status,
            serde_json::json!({"text": "a".repeat(FRAME_READ_CHUNK_SIZE * 2)}),
        );
        let next = RequestEnvelope::new("next", AgentMethod::Status, serde_json::Value::Null);
        let mut frames = encode_frame(&first, DEFAULT_MAX_MESSAGE_SIZE)?;
        let first_len = frames.len();
        frames.extend_from_slice(&encode_frame(&next, DEFAULT_MAX_MESSAGE_SIZE)?);

        let mut stream = frames.as_slice();
        let mut buffer = Zeroizing::new(Vec::with_capacity(FRAME_READ_CHUNK_SIZE));
        assert_eq!(read_one_frame(&mut stream, &mut buffer).await?, Some(first));
        assert!(buffer.capacity() >= first_len);
        assert_eq!(read_one_frame(&mut stream, &mut buffer).await?, Some(next));
        assert!(buffer.is_empty());
        assert!(read_one_frame(&mut stream, &mut buffer).await?.is_none());
        Ok(())
    }

    #[tokio::test]
    async fn preserves_small_frames_sharing_a_read() -> Result<(), Box<dyn std::error::Error>> {
        let first = RequestEnvelope::new("first", AgentMethod::Status, serde_json::Value::Null);
        let next = RequestEnvelope::new("next", AgentMethod::Status, serde_json::Value::Null);
        let mut frames = encode_frame(&first, DEFAULT_MAX_MESSAGE_SIZE)?;
        let queued = encode_frame(&next, DEFAULT_MAX_MESSAGE_SIZE)?;
        frames.extend_from_slice(&queued);

        let mut stream = frames.as_slice();
        let mut buffer = Zeroizing::new(Vec::with_capacity(FRAME_READ_CHUNK_SIZE));
        assert_eq!(read_one_frame(&mut stream, &mut buffer).await?, Some(first));
        assert_eq!(buffer.as_slice(), queued);
        assert_eq!(read_one_frame(&mut stream, &mut buffer).await?, Some(next));
        assert!(buffer.is_empty());
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod connection_failure_tests {
    use super::*;
    use tokio::io::AsyncReadExt as _;

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    #[tokio::test]
    async fn malformed_and_oversized_frames_close_without_dispatching_queued_requests() -> TestResult
    {
        let valid = encode_frame(
            &RequestEnvelope::new("queued", AgentMethod::Status, serde_json::Value::Null),
            DEFAULT_MAX_MESSAGE_SIZE,
        )?;
        let oversized = u32::try_from(DEFAULT_MAX_MESSAGE_SIZE + 1)?.to_le_bytes();
        for malformed in [&oversized[..], &[3, 0, 0, 0, b'n', b'o', b'!'][..]] {
            let (mut client, server) = UnixStream::pair()?;
            let state = AgentSocketState::locked("framing test");
            let mut bytes = malformed.to_vec();
            bytes.extend_from_slice(&valid);
            client.write_all(&bytes).await?;
            client.shutdown().await?;
            let outcome = handle_connection(server, state).await;
            assert_eq!(outcome, ConnectionOutcome::Errored);
            let mut response = Vec::new();
            match client.read_to_end(&mut response).await {
                Ok(0) => {}
                Err(error) if error.kind() == io::ErrorKind::ConnectionReset => {}
                result => return Err(format!("unexpected frame response: {result:?}").into()),
            }
            assert_eq!(response, Vec::<u8>::new());
        }
        Ok(())
    }

    #[tokio::test]
    async fn disconnect_during_partial_frame_does_not_dispatch() -> TestResult {
        let partial = [24, 0, 0, 0, b'{'];
        for end in [1, 4, partial.len()] {
            let (mut client, server) = UnixStream::pair()?;
            client.write_all(&partial[..end]).await?;
            client.shutdown().await?;
            assert_eq!(
                handle_connection(server, AgentSocketState::locked("framing test")).await,
                ConnectionOutcome::PeerClosed
            );
            let mut response = Vec::new();
            assert_eq!(client.read_to_end(&mut response).await?, 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn subscription_disconnect_and_invalid_frames_stop_stream() -> TestResult {
        for (tail, expected) in [
            (&[][..], ConnectionOutcome::PeerClosed),
            (&[2, 0, 0, 0, b'b', b'!'][..], ConnectionOutcome::Errored),
        ] {
            let (mut client, server) = UnixStream::pair()?;
            let state = AgentSocketState::locked("subscription test");
            let request = RequestEnvelope::new(
                "stream",
                AgentMethod::SubscribeStatus,
                serde_json::Value::Null,
            );
            let mut frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
            frame.extend_from_slice(tail);
            client.write_all(&frame).await?;
            client.shutdown().await?;
            assert_eq!(handle_connection(server, state).await, expected);
        }
        Ok(())
    }
}
