//! Runtime context shared across CLI commands.

use std::collections::HashMap;
use std::fs;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use locket_crypto::KeyBytes;
use zeroize::Zeroizing;

use crate::runtime::key_access::MasterKeySource;

use directories::BaseDirs;
use locket_platform::{
    AutomationClientKeyStore, KeyringAutomationClientKeyStore, KeyringMasterKeyStore,
    LocalUserVerifier, LocketInstance, MasterKeyStore, PassphraseFallbackMasterKeyStore,
    PlatformPasskeyRegistrar, default_local_user_verifier, default_platform_passkey_registrar,
};

use crate::CONFIG_TOML;
use crate::runtime::error::{CliError, corrupt_db_error};
use crate::runtime::prompts::{
    ConfirmationReader, EnvOrPromptPassphraseReader, PassphraseReader, RecoveryCodeReader,
    SecretValueReader, StdinConfirmationReader, StdinOrPromptSecretValueReader,
    TtyRecoveryCodeReader,
};

#[derive(Clone)]
pub struct RuntimeContext {
    pub cwd: PathBuf,
    pub store_path: PathBuf,
    pub config_path: PathBuf,
    pub template_dir: PathBuf,
    /// Optional override for the agent data directory. When set, the
    /// `agent_socket_path` / `agent_pid_path` / `agent_log_path` helpers
    /// resolve against this path. When `None`, the helpers fall back to
    /// `store_path.parent()` so existing test contexts that drop their
    /// store into a tempdir continue to derive a tempdir-local socket.
    /// Production startup populates this with the spec-mandated
    /// platform path (Linux: `$XDG_RUNTIME_DIR/locket`, macOS:
    /// `~/Library/Application Support/locket`). On Windows this remains
    /// the pid/log data directory; the agent endpoint itself is the
    /// SID-scoped named pipe returned by `agent_socket_path`.
    pub agent_data_dir: Option<PathBuf>,
    pub key_store: Arc<dyn MasterKeyStore + Send + Sync>,
    pub automation_client_key_store: Arc<dyn AutomationClientKeyStore + Send + Sync>,
    pub passphrase_store: PassphraseFallbackMasterKeyStore,
    pub passphrase_reader: Arc<dyn PassphraseReader + Send + Sync>,
    pub recovery_code_reader: Arc<dyn RecoveryCodeReader + Send + Sync>,
    pub confirmation_reader: Arc<dyn ConfirmationReader + Send + Sync>,
    pub secret_value_reader: Arc<dyn SecretValueReader + Send + Sync>,
    pub user_verifier: Arc<dyn LocalUserVerifier + Send + Sync>,
    pub passkey_registrar: Arc<dyn PlatformPasskeyRegistrar + Send + Sync>,
    /// Per-invocation cache of unlocked master keys keyed by `project_id`.
    /// Lets a single command load the master key once and reuse it across
    /// every key-derivation call in the same invocation, avoiding repeated
    /// passphrase prompts when the OS key store is unavailable.
    pub master_key_cache: MasterKeyCache,
    /// Agent grants approved together by one `RequestGrantBatch`, shared by
    /// every clone of this context and taken by the per-item operations.
    pub preissued_grants: super::grant_pool::PreissuedGrants,
}

type MasterKeyEntry = (Zeroizing<KeyBytes>, MasterKeySource);

/// In-memory cache of unlocked master keys for a single CLI invocation.
///
/// Shared across `RuntimeContext` clones via `Arc<Mutex<_>>`. Entries are
/// dropped when the last `RuntimeContext` clone is dropped at the end of
/// the command, and `Zeroizing` wipes the key bytes at that point.
#[derive(Clone, Default)]
pub struct MasterKeyCache {
    entries: Arc<Mutex<HashMap<String, MasterKeyEntry>>>,
}

impl MasterKeyCache {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    #[must_use]
    pub fn get(&self, project_id: &str) -> Option<MasterKeyEntry> {
        let guard = self.entries.lock().ok()?;
        guard.get(project_id).map(|(key, source)| (key.clone(), *source))
    }

    pub fn insert(&self, project_id: &str, key: Zeroizing<KeyBytes>, source: MasterKeySource) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.insert(project_id.to_owned(), (key, source));
        }
    }

    pub fn clear(&self) {
        if let Ok(mut guard) = self.entries.lock() {
            guard.clear();
        }
    }
}

impl RuntimeContext {
    pub fn default() -> Result<Self, CliError> {
        let cwd = std::env::current_dir()?;
        let Some(base_dirs) = BaseDirs::new() else {
            return Err(corrupt_db_error("could not resolve a local home directory"));
        };
        // `LOCKET_HOME` replaces the instance's data and config directories,
        // as it does for an agent started without a store path, and the agent
        // socket then lives beside its store instead of at the live endpoint.
        let locket_home = locket_platform::locket_home_override(&cwd);
        let (data_dir, config_dir) = if let Some(home) = &locket_home {
            (home.clone(), home.clone())
        } else {
            let Some(project_dirs) = LocketInstance::current().project_dirs() else {
                return Err(corrupt_db_error("could not resolve a local data directory"));
            };
            (project_dirs.data_dir().to_path_buf(), project_dirs.config_dir().to_path_buf())
        };
        let data_dir = data_dir.as_path();
        if let Some(home) = &locket_home {
            crate::runtime::locket_home::record_startup_existence(home);
        }
        fs::create_dir_all(data_dir)?;
        crate::set_user_only_dir_permissions(data_dir)?;
        fs::create_dir_all(&config_dir)?;
        let store_path = data_dir.join("store.db");
        let agent_data_dir = if locket_home.is_some() {
            None
        } else {
            Some(resolve_default_agent_data_dir(base_dirs.home_dir()))
        };
        Ok(Self {
            cwd,
            key_store: Arc::new(KeyringMasterKeyStore::beside_store(&store_path)),
            store_path,
            config_path: config_dir.join(CONFIG_TOML),
            template_dir: base_dirs.home_dir().join(".locket").join("templates"),
            agent_data_dir,
            automation_client_key_store: Arc::new(KeyringAutomationClientKeyStore),
            passphrase_store: PassphraseFallbackMasterKeyStore::new(
                data_dir.join("passphrase-fallback"),
            ),
            passphrase_reader: Arc::new(EnvOrPromptPassphraseReader),
            recovery_code_reader: Arc::new(TtyRecoveryCodeReader),
            confirmation_reader: Arc::new(StdinConfirmationReader),
            secret_value_reader: Arc::new(StdinOrPromptSecretValueReader),
            user_verifier: default_local_user_verifier(),
            passkey_registrar: Arc::new(default_platform_passkey_registrar()),
            master_key_cache: MasterKeyCache::new(),
            preissued_grants: super::grant_pool::PreissuedGrants::default(),
        })
    }
}

/// Resolves the spec-mandated default agent data directory for the
/// current platform and Locket instance. Honors `docs/specs/agent.md:18-21`:
///
/// - Linux: `$XDG_RUNTIME_DIR/locket` when set, falling back to
///   `<HOME>/.locket`. The runtime-dir path is the agent's preferred
///   location because it is per-user, ephemeral, and `0o700` by default
///   on systemd installs.
/// - macOS: `<HOME>/Library/Application Support/locket`.
/// - Windows: `<HOME>/.locket` for pid/log data. The agent endpoint is
///   the SID-scoped named pipe path resolved by `agent_socket_path`.
///
/// The development instance uses `locket-dev` and `.locket-dev` instead.
#[must_use]
pub fn resolve_default_agent_data_dir(home: &std::path::Path) -> PathBuf {
    LocketInstance::current().agent_data_dir(
        std::env::consts::OS,
        home,
        std::env::var_os("XDG_RUNTIME_DIR").as_deref(),
    )
}

#[cfg(test)]
#[allow(clippy::panic)]
mod tests {
    use super::{MasterKeyCache, MasterKeySource, resolve_default_agent_data_dir};
    use locket_crypto::KEY_LEN;
    use locket_platform::LocketInstance;
    use std::path::Path;
    use zeroize::Zeroizing;

    #[test]
    fn master_key_cache_returns_cloned_key_for_known_project() {
        let cache = MasterKeyCache::new();
        let key = Zeroizing::new([0x42_u8; KEY_LEN]);
        cache.insert("lk_proj_alpha", key, MasterKeySource::PassphraseFallback);

        let Some((got, source)) = cache.get("lk_proj_alpha") else {
            panic!("entry");
        };
        assert_eq!(*got, [0x42_u8; KEY_LEN]);
        assert_eq!(source, MasterKeySource::PassphraseFallback);
    }

    #[test]
    fn master_key_cache_misses_for_unknown_project() {
        let cache = MasterKeyCache::new();
        cache.insert("lk_proj_alpha", Zeroizing::new([0; KEY_LEN]), MasterKeySource::OsKeyStore);
        assert!(cache.get("lk_proj_other").is_none());
    }

    #[test]
    fn master_key_cache_clear_drops_entries() {
        let cache = MasterKeyCache::new();
        cache.insert("lk_proj_alpha", Zeroizing::new([0; KEY_LEN]), MasterKeySource::OsKeyStore);
        cache.clear();
        assert!(cache.get("lk_proj_alpha").is_none());
    }

    #[test]
    fn master_key_cache_clones_share_state() {
        let cache_a = MasterKeyCache::new();
        let cache_b = cache_a.clone();
        cache_a.insert(
            "lk_proj_alpha",
            Zeroizing::new([0xCC; KEY_LEN]),
            MasterKeySource::OsKeyStore,
        );
        assert!(cache_b.get("lk_proj_alpha").is_some());
    }

    /// `LOCKET_HOME` selects the store, wrapped keys, passphrase envelopes,
    /// config, and agent socket, and nothing is written to the instance's own
    /// directories. The child runs with `HOME` and the XDG directories in a
    /// sandbox, so a stray write would land there instead of in real data.
    #[cfg(unix)]
    #[test]
    fn locket_home_selects_every_data_path_and_leaves_the_instance_dirs_alone()
    -> Result<(), Box<dyn std::error::Error>> {
        use clap::Parser as _;

        const CHILD: &str = "LOCKET_CLI_LOCKET_HOME_CHILD";
        if std::env::var_os(CHILD).is_some() {
            let home = std::path::PathBuf::from(
                std::env::var_os("LOCKET_HOME").ok_or("LOCKET_HOME unset")?,
            );
            let context = super::RuntimeContext::default()?;
            assert_eq!(context.store_path, home.join("store.db"));
            assert_eq!(context.config_path, home.join(crate::CONFIG_TOML));
            assert_eq!(context.agent_data_dir, None);
            assert_eq!(crate::agent_socket_path(&context), home.join("agent.sock"));
            crate::run_with_context(
                crate::Cli::try_parse_from(["locket", "config", "set", "ui.theme", "dark"])?,
                &context,
                &mut Vec::new(),
            )?;
            let store = locket_store::Store::open(&context.store_path)?;
            drop(store);
            return Ok(());
        }

        let sandbox = tempfile::tempdir()?;
        let locket_home = sandbox.path().join("chosen-home");
        let user_home = sandbox.path().join("user");
        std::fs::create_dir_all(&user_home)?;
        let output = std::process::Command::new(std::env::current_exe()?)
            .args([
                "--exact",
                "runtime::context::tests::locket_home_selects_every_data_path_and_leaves_the_instance_dirs_alone",
                "--nocapture",
            ])
            .env(CHILD, "1")
            .env("LOCKET_HOME", &locket_home)
            .env("HOME", &user_home)
            .env("XDG_DATA_HOME", user_home.join(".local/share"))
            .env("XDG_CONFIG_HOME", user_home.join(".config"))
            .env("XDG_CACHE_HOME", user_home.join(".cache"))
            .env("XDG_STATE_HOME", user_home.join(".local/state"))
            .env("XDG_RUNTIME_DIR", user_home.join("run"))
            .env_remove("LOCKET_AGENT_SOCKET")
            .output()?;
        let transcript = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{transcript}");
        assert!(transcript.contains("1 passed"), "{transcript}");
        assert!(locket_home.join(crate::CONFIG_TOML).is_file());
        assert!(locket_home.join("store.db").is_file());
        let mut stray = Vec::new();
        let mut pending = vec![user_home];
        while let Some(dir) = pending.pop() {
            for entry in std::fs::read_dir(&dir)? {
                let path = entry?.path();
                if path.file_name().is_some_and(|name| {
                    name.to_string_lossy().to_ascii_lowercase().contains("locket")
                }) {
                    stray.push(path.clone());
                }
                if path.is_dir() {
                    pending.push(path);
                }
            }
        }
        assert!(stray.is_empty(), "instance directories were written: {stray:?}");
        Ok(())
    }

    #[test]
    fn test_builds_resolve_the_dev_agent_data_dir() {
        let home = Path::new("/Users/alice");
        let runtime = std::env::var_os("XDG_RUNTIME_DIR");
        assert_eq!(
            resolve_default_agent_data_dir(home),
            LocketInstance::Dev.agent_data_dir(std::env::consts::OS, home, runtime.as_deref())
        );
        assert_ne!(
            resolve_default_agent_data_dir(home),
            LocketInstance::Installed.agent_data_dir(
                std::env::consts::OS,
                home,
                runtime.as_deref()
            )
        );
    }
}
