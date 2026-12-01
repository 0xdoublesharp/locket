//! Separates installed Locket from development builds.
//!
//! Release builds use the installed instance. Debug builds always use the
//! development instance, with its own data directory, configuration
//! directory, keychain services, agent directory, and Windows pipe name.
//! A release build also uses the development instance when
//! `LOCKET_INSTANCE` is set to any non-empty value.
//!
//! The variable only ever selects the development instance. An inherited
//! value therefore cannot point a development build at the installed vault.
//! The installed names below must stay byte-identical so existing vaults
//! and keychain entries keep resolving.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use directories::ProjectDirs;

/// Environment variable that selects the development instance when set.
pub const INSTANCE_ENV: &str = "LOCKET_INSTANCE";

#[cfg(all(test, windows))]
pub const TEST_INSTANCE_LOCK_HOME_ENV: &str = "LOCKET_TEST_INSTANCE_LOCK_HOME";

/// Which Locket namespace this process reads and writes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LocketInstance {
    /// The installed release namespace that holds real secrets.
    Installed,
    /// The development namespace used by debug builds and opted-in release builds.
    Dev,
}

impl LocketInstance {
    /// Returns this process's instance, resolved once from the build profile
    /// and [`INSTANCE_ENV`].
    #[must_use]
    pub fn current() -> Self {
        static CURRENT: OnceLock<LocketInstance> = OnceLock::new();
        *CURRENT.get_or_init(|| {
            Self::select(cfg!(debug_assertions), std::env::var_os(INSTANCE_ENV).as_deref())
        })
    }

    /// Selects an instance from the build profile and the environment value.
    ///
    /// Debug builds are always [`LocketInstance::Dev`]. Any non-empty value
    /// selects [`LocketInstance::Dev`]; no value selects the installed
    /// instance.
    #[must_use]
    pub fn select(debug_build: bool, env_value: Option<&OsStr>) -> Self {
        if debug_build || env_value.is_some_and(|value| !value.is_empty()) {
            Self::Dev
        } else {
            Self::Installed
        }
    }

    /// Short label for status output.
    #[must_use]
    pub const fn label(self) -> &'static str {
        match self {
            Self::Installed => "installed",
            Self::Dev => "dev",
        }
    }

    /// Application name used for the platform data and configuration directories.
    #[must_use]
    pub const fn application_name(self) -> &'static str {
        match self {
            Self::Installed => "Locket",
            Self::Dev => "Locket Dev",
        }
    }

    /// Platform data and configuration directories for this instance.
    #[must_use]
    pub fn project_dirs(self) -> Option<ProjectDirs> {
        ProjectDirs::from("dev", "0xdoublesharp", self.application_name())
    }

    /// Keychain service for project master keys.
    #[must_use]
    pub const fn keyring_service(self) -> &'static str {
        match self {
            Self::Installed => "dev.0xdoublesharp.locket",
            Self::Dev => "dev.0xdoublesharp.locket-dev",
        }
    }

    /// Windows named-pipe prefix for the agent endpoint.
    #[must_use]
    pub const fn agent_pipe_prefix(self) -> &'static str {
        match self {
            Self::Installed => r"\\.\pipe\locket-agent-",
            Self::Dev => r"\\.\pipe\locket-dev-agent-",
        }
    }

    /// Directory name for agent runtime files under a platform runtime directory.
    #[must_use]
    pub const fn agent_dir_name(self) -> &'static str {
        match self {
            Self::Installed => "locket",
            Self::Dev => "locket-dev",
        }
    }

    /// Directory name for agent runtime files directly under the home directory.
    #[must_use]
    pub const fn home_dir_name(self) -> &'static str {
        match self {
            Self::Installed => ".locket",
            Self::Dev => ".locket-dev",
        }
    }

    /// Default agent directory for `platform` (a `std::env::consts::OS` value).
    ///
    /// - Linux: `$XDG_RUNTIME_DIR/<agent dir>` when set, else `<HOME>/<home dir>`.
    /// - macOS: `<HOME>/Library/Application Support/<agent dir>`.
    /// - Other platforms: `<HOME>/<home dir>`. Windows keeps pid and log files
    ///   there; its endpoint is the named pipe.
    #[must_use]
    pub fn agent_data_dir(self, platform: &str, home: &Path, runtime: Option<&OsStr>) -> PathBuf {
        match platform {
            "linux" => runtime.filter(|value| !value.is_empty()).map_or_else(
                || home.join(self.home_dir_name()),
                |runtime| Path::new(runtime).join(self.agent_dir_name()),
            ),
            "macos" => home.join("Library").join("Application Support").join(self.agent_dir_name()),
            _ => home.join(self.home_dir_name()),
        }
    }
}

/// The data directory `LOCKET_HOME` selects, when it is set and non-empty.
///
/// It replaces the instance's data and config directories for `store.db`,
/// `master-keys.v1.json`, the passphrase-fallback envelopes, `config.toml`,
/// and the agent's socket and logs. A relative value is taken relative to
/// `cwd`.
#[must_use]
pub fn locket_home_override(cwd: &Path) -> Option<PathBuf> {
    let home = std::env::var_os("LOCKET_HOME").filter(|home| !home.is_empty())?;
    Some(cwd.join(home))
}

/// The instance's default data directory, where `store.db` lives when
/// `LOCKET_HOME` is unset.
#[must_use]
pub fn default_data_dir() -> Option<PathBuf> {
    LocketInstance::current().project_dirs().map(|dirs| dirs.data_dir().to_path_buf())
}

/// The instance-wide directory for locks every Locket home of this instance
/// shares.
///
/// The lock around creating `root:local-v1` lives here. It is the
/// instance's default agent directory with no runtime directory (macOS
/// `~/Library/Application Support/<agent dir>`, elsewhere `~/<home dir>`),
/// so neither `LOCKET_HOME` nor `XDG_RUNTIME_DIR` changes it, and it is
/// never a data directory that a side-by-side swap moves. `None` when no
/// home directory resolves.
#[must_use]
pub fn instance_lock_dir() -> Option<PathBuf> {
    let base = directories::BaseDirs::new()?;
    let home = base.home_dir();
    // Windows resolves its profile as a known folder and ignores `HOME`.
    // Only mock-keyring test children can redirect the lock into their sandbox.
    #[cfg(all(test, windows))]
    let sandbox_home = std::env::var_os(TEST_INSTANCE_LOCK_HOME_ENV);
    #[cfg(all(test, windows))]
    let home = sandbox_home.as_deref().map_or(home, Path::new);
    Some(LocketInstance::current().agent_data_dir(std::env::consts::OS, home, None))
}

/// Whether `left` and `right` name the same directory. Paths that both
/// exist compare after canonicalization; otherwise they compare as given.
#[must_use]
pub fn same_directory(left: &Path, right: &Path) -> bool {
    match (std::fs::canonicalize(left), std::fs::canonicalize(right)) {
        (Ok(left), Ok(right)) => left == right,
        _ => left == right,
    }
}

/// What `LOCKET_HOME` selects, for `doctor` and `status`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocketHomeSelection {
    /// The directory `LOCKET_HOME` names, relative values resolved against
    /// the working directory.
    pub home: PathBuf,
    /// Whether it is the instance's default data directory.
    pub is_default: bool,
}

impl LocketHomeSelection {
    /// Whether this is a side-by-side home: set and not the default data
    /// directory. Such a home never reads legacy `master:<project_id>`
    /// Keychain items.
    #[must_use]
    pub const fn is_side_by_side(&self) -> bool {
        !self.is_default
    }
}

/// [`locket_home_override`] compared with the instance's default data
/// directory. `None` when `LOCKET_HOME` is unset or empty.
#[must_use]
pub fn locket_home_selection(cwd: &Path) -> Option<LocketHomeSelection> {
    let home = locket_home_override(cwd)?;
    let is_default = default_data_dir().is_some_and(|default| same_directory(&home, &default));
    Some(LocketHomeSelection { home, is_default })
}

/// The side-by-side Locket home: `LOCKET_HOME` when it is set and is not
/// the instance's default data directory after canonicalization. A store
/// there reads no legacy `master:<project_id>` Keychain item.
#[must_use]
pub fn side_by_side_locket_home(cwd: &Path) -> Option<PathBuf> {
    locket_home_selection(cwd).filter(LocketHomeSelection::is_side_by_side).map(|s| s.home)
}

#[cfg(test)]
mod tests {
    use super::LocketInstance;
    use std::ffi::OsStr;
    use std::path::Path;

    #[test]
    fn debug_builds_always_use_the_dev_instance() {
        assert_eq!(LocketInstance::select(true, None), LocketInstance::Dev);
        assert_eq!(LocketInstance::select(true, Some(OsStr::new(""))), LocketInstance::Dev);
        assert_eq!(
            LocketInstance::select(true, Some(OsStr::new("installed"))),
            LocketInstance::Dev
        );
    }

    #[test]
    fn release_builds_use_installed_unless_the_variable_is_set() {
        assert_eq!(LocketInstance::select(false, None), LocketInstance::Installed);
        assert_eq!(LocketInstance::select(false, Some(OsStr::new(""))), LocketInstance::Installed);
        assert_eq!(LocketInstance::select(false, Some(OsStr::new("dev"))), LocketInstance::Dev);
        assert_eq!(
            LocketInstance::select(false, Some(OsStr::new("installed"))),
            LocketInstance::Dev
        );
    }

    #[test]
    fn this_test_build_uses_the_dev_instance() {
        assert_eq!(LocketInstance::current(), LocketInstance::Dev);
    }

    #[test]
    fn installed_names_match_existing_vaults() {
        let installed = LocketInstance::Installed;
        assert_eq!(installed.application_name(), "Locket");
        assert_eq!(installed.keyring_service(), "dev.0xdoublesharp.locket");
        assert_eq!(installed.agent_pipe_prefix(), r"\\.\pipe\locket-agent-");
        assert_eq!(installed.agent_dir_name(), "locket");
        assert_eq!(installed.home_dir_name(), ".locket");
    }

    #[test]
    fn dev_names_never_collide_with_installed_names() {
        let (installed, dev) = (LocketInstance::Installed, LocketInstance::Dev);
        assert_ne!(installed.application_name(), dev.application_name());
        assert_ne!(installed.keyring_service(), dev.keyring_service());
        assert_ne!(installed.agent_pipe_prefix(), dev.agent_pipe_prefix());
        assert_ne!(installed.agent_dir_name(), dev.agent_dir_name());
        assert_ne!(installed.home_dir_name(), dev.home_dir_name());
        let (Some(installed_dirs), Some(dev_dirs)) = (installed.project_dirs(), dev.project_dirs())
        else {
            return;
        };
        assert_ne!(installed_dirs.data_dir(), dev_dirs.data_dir());
        assert_ne!(installed_dirs.config_dir(), dev_dirs.config_dir());
    }

    #[test]
    fn agent_data_dir_matches_each_platform_layout() {
        let home = Path::new("/home/alice");
        let runtime = Some(OsStr::new("/run/user/1000"));
        for (instance, name, dot_name) in [
            (LocketInstance::Installed, "locket", ".locket"),
            (LocketInstance::Dev, "locket-dev", ".locket-dev"),
        ] {
            assert_eq!(
                instance.agent_data_dir("linux", home, runtime),
                Path::new("/run/user/1000").join(name)
            );
            assert_eq!(instance.agent_data_dir("linux", home, None), home.join(dot_name));
            assert_eq!(
                instance.agent_data_dir("linux", home, Some(OsStr::new(""))),
                home.join(dot_name)
            );
            assert_eq!(
                instance.agent_data_dir("macos", home, runtime),
                home.join("Library").join("Application Support").join(name)
            );
            assert_eq!(instance.agent_data_dir("windows", home, runtime), home.join(dot_name));
        }
    }
}
