//! Guard for tests that must never touch the host's Locket state.
//!
//! A guard test re-runs selected tests of its own test binary in a child
//! process whose `HOME` and XDG base directories point into an empty
//! sandbox, then fails if any Locket-named path appeared there. The
//! instance data and config directories, the agent socket directory, and
//! the `~/.locket` templates all derive from those variables, so a test
//! that would have written the real dev instance writes the sandbox
//! instead and the guard sees it. The parent never resolves the real
//! directories itself.
//!
//! The OS Keychain is not redirected by `HOME`. Keychain isolation is
//! structural: test code must use in-memory master-key stores, and only
//! the `locket` and desktop binaries install the OS credential store.
//!
//! ```ignore
//! #[test]
//! fn fixtures_leave_host_state_untouched() -> Result<(), Box<dyn std::error::Error>> {
//!     if locket_platform::test_isolation::in_host_sandbox() {
//!         return Ok(());
//!     }
//!     let sandbox = tempfile::tempdir()?;
//!     locket_platform::test_isolation::run_tests_in_host_sandbox(
//!         sandbox.path(),
//!         "fixtures_leave_host_state_untouched",
//!         &["module::"],
//!     )?;
//!     Ok(())
//! }
//! ```

use std::ffi::OsStr;
use std::io;
use std::path::{Path, PathBuf};

/// Set in the sandboxed child so guard tests return early instead of
/// recursing.
pub const HOST_SANDBOX_ENV: &str = "LOCKET_TEST_HOST_SANDBOX";

#[cfg(unix)]
/// Environment variables that select a vault, agent endpoint, or real
/// keychain access. The child runs without them so nothing inherited from
/// the developer's shell points back at real state.
const CLEARED_ENV: &[&str] =
    &["LOCKET_HOME", "LOCKET_AGENT_SOCKET", "LOCKET_KEYRING_HOST_TEST", "LOCKET_SESSION_LOCKED"];

/// Returns whether this process is the sandboxed child of a guard test.
#[must_use]
pub fn in_host_sandbox() -> bool {
    std::env::var_os(HOST_SANDBOX_ENV).is_some()
}

/// Re-runs the tests matching `filters` from the current test binary with
/// `HOME` and every XDG base directory inside `sandbox`, skipping
/// `guard_test` itself.
///
/// # Errors
///
/// Returns a description with the child's output when the child cannot
/// start, any selected test fails, the filters select no tests, or a
/// Locket-named path appears anywhere under `sandbox`.
#[cfg(unix)]
pub fn run_tests_in_host_sandbox(
    sandbox: &Path,
    guard_test: &str,
    filters: &[&str],
) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt as _;

    let home = sandbox.join("home");
    let xdg = sandbox.join("xdg");
    let xdg_dirs = [
        ("XDG_CONFIG_HOME", xdg.join("config")),
        ("XDG_DATA_HOME", xdg.join("data")),
        ("XDG_CACHE_HOME", xdg.join("cache")),
        ("XDG_STATE_HOME", xdg.join("state")),
        ("XDG_RUNTIME_DIR", xdg.join("runtime")),
    ];
    for directory in std::iter::once(&home).chain(xdg_dirs.iter().map(|(_, path)| path)) {
        std::fs::create_dir_all(directory)
            .and_then(|()| {
                std::fs::set_permissions(directory, std::fs::Permissions::from_mode(0o700))
            })
            .map_err(|error| format!("cannot prepare {}: {error}", directory.display()))?;
    }
    let executable = std::env::current_exe()
        .map_err(|error| format!("cannot locate the test binary: {error}"))?;
    let mut command = std::process::Command::new(executable);
    command
        .args(filters)
        .args(["--skip", guard_test])
        .env(HOST_SANDBOX_ENV, "1")
        .env("HOME", &home);
    for (name, path) in &xdg_dirs {
        command.env(name, path);
    }
    for name in CLEARED_ENV {
        command.env_remove(name);
    }
    let output =
        command.output().map_err(|error| format!("cannot run the sandboxed tests: {error}"))?;
    let transcript = format!(
        "status: {}\n--- stdout\n{}\n--- stderr\n{}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr),
    );
    if !output.status.success() {
        return Err(format!("sandboxed tests failed\n{transcript}"));
    }
    if selected_test_count(&String::from_utf8_lossy(&output.stdout)).unwrap_or(0) == 0 {
        return Err(format!("filters {filters:?} selected no tests\n{transcript}"));
    }
    let leaked = locket_paths_under(sandbox)
        .map_err(|error| format!("cannot scan {}: {error}", sandbox.display()))?;
    if leaked.is_empty() {
        Ok(())
    } else {
        Err(format!(
            "tests wrote Locket state under the redirected home or XDG directories, \
             so they would have written the host's real app data: {leaked:?}\n{transcript}"
        ))
    }
}

/// Parses libtest's `running N tests` header.
#[cfg(unix)]
fn selected_test_count(stdout: &str) -> Option<usize> {
    stdout.lines().find_map(|line| {
        let count = line.strip_prefix("running ")?;
        let count = count.strip_suffix(" tests").or_else(|| count.strip_suffix(" test"))?;
        count.parse().ok()
    })
}

/// Lists every path under `root` whose file name contains `locket`.
///
/// Matching is case-insensitive and never follows symlinks. Every instance data,
/// config, and agent directory name matches: `dev.0xdoublesharp.Locket-Dev`,
/// `locketdev`, `locket-dev`, `.locket-dev`, and `.locket`.
///
/// # Errors
///
/// Returns the first I/O error from reading a directory under `root`.
pub fn locket_paths_under(root: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found = Vec::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory)? {
            let entry = entry?;
            let path = entry.path();
            if names_locket_state(&entry.file_name()) {
                found.push(path.clone());
            }
            if entry.file_type()?.is_dir() {
                pending.push(path);
            }
        }
    }
    found.sort();
    Ok(found)
}

fn names_locket_state(name: &OsStr) -> bool {
    name.to_string_lossy().to_ascii_lowercase().contains("locket")
}

#[cfg(test)]
mod tests {
    use super::locket_paths_under;
    #[cfg(unix)]
    use super::selected_test_count;

    #[test]
    fn scanner_reports_instance_directories_and_ignores_unrelated_files()
    -> Result<(), Box<dyn std::error::Error>> {
        let root = tempfile::tempdir()?;
        let support = root.path().join("home/Library/Application Support");
        std::fs::create_dir_all(support.join("unrelated"))?;
        std::fs::write(support.join("unrelated/notes.txt"), "kept")?;
        assert_eq!(locket_paths_under(root.path())?, Vec::<std::path::PathBuf>::new());

        let data = support.join("dev.0xdoublesharp.Locket-Dev");
        std::fs::create_dir_all(&data)?;
        std::fs::write(data.join("audit-degraded.log"), "{}")?;
        let runtime = root.path().join("xdg/runtime/locket-dev");
        std::fs::create_dir_all(&runtime)?;
        assert_eq!(
            locket_paths_under(root.path())?,
            vec![support.join("dev.0xdoublesharp.Locket-Dev"), runtime]
        );
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn selected_test_count_reads_the_libtest_header() {
        assert_eq!(selected_test_count("\nrunning 12 tests\ntest a ... ok\n"), Some(12));
        assert_eq!(selected_test_count("running 1 test\n"), Some(1));
        assert_eq!(selected_test_count("running 0 tests\n"), Some(0));
        assert_eq!(selected_test_count("no header\n"), None);
    }
}
