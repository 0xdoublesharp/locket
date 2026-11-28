//! Best-effort wiring of [`LockedVaultAuditLogger`] for the agent's
//! refused-while-locked early-return sites.
//!
//! The agent cannot append to the encrypted audit chain while the vault
//! is locked because the audit key is sealed with the master key. Each
//! `UnlockRequired` early-return therefore mirrors a metadata-only row
//! into `audit-degraded.log` beside the request's `store.db`. See
//! `crates/locket-platform/src/locked_vault_audit.rs` for the format,
//! rotation policy, and 0600 permission contract.
//!
//! Logging is best-effort: a failure to append never masks the typed
//! `UnlockRequired` response.

use std::path::{Path, PathBuf};

use locket_platform::{LockedVaultAuditLogger, LockedVaultDenialRow};

/// Resolves the directory that holds `audit-degraded.log`: the parent of
/// the request's (or the daemon's canonical) `store.db`. Returns `None`
/// without a store path so the agent never guesses a location. Daemons
/// always pass their canonical store, and in-process test states without
/// one must not write into the host's instance data directory.
fn locket_home(store_path: Option<&Path>) -> Option<PathBuf> {
    store_path
        .and_then(Path::parent)
        .filter(|parent| !parent.as_os_str().is_empty())
        .map(Path::to_path_buf)
}

fn ts_unix_nanos(now_unix_nanos: i128) -> i64 {
    i64::try_from(now_unix_nanos).unwrap_or(i64::MAX)
}

/// Appends a `DENIED_LOCKED` row mirroring an agent refused-while-locked
/// early return. Best-effort: silently swallows any append failure so
/// the typed `UnlockRequired` response is never blocked on audit
/// availability.
pub fn record_locked_refusal(
    action: &str,
    project_id: Option<&str>,
    command: &str,
    store_path: Option<&Path>,
    now_unix_nanos: i128,
) {
    let Some(home) = locket_home(store_path) else {
        return;
    };
    let logger = LockedVaultAuditLogger::new(&home);
    let row = LockedVaultDenialRow::new(
        action,
        project_id,
        ts_unix_nanos(now_unix_nanos),
        "vault_locked",
        command,
    );
    let _ = logger.append(&row);
}

#[cfg(test)]
mod tests {
    use std::fs;

    use locket_platform::DEGRADED_AUDIT_LOG_FILENAME;
    use tempfile::tempdir;

    use super::*;

    #[test]
    fn record_locked_refusal_writes_to_store_path_parent() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempdir()?;
        let store_path = directory.path().join("store.db");
        record_locked_refusal(
            "REVEAL",
            Some("lk_proj_x"),
            "agent.Reveal",
            Some(&store_path),
            1_700_000_000_000_000_000,
        );
        let log = directory.path().join(DEGRADED_AUDIT_LOG_FILENAME);
        let body = fs::read_to_string(&log)?;
        let value: serde_json::Value = serde_json::from_str(
            body.lines().next().ok_or("degraded audit should include one line")?,
        )?;
        assert_eq!(value["action"], "REVEAL");
        assert_eq!(value["status"], "DENIED_LOCKED");
        assert_eq!(value["project_id"], "lk_proj_x");
        assert_eq!(value["command"], "agent.Reveal");
        assert_eq!(value["failure_reason"], "vault_locked");
        Ok(())
    }

    #[test]
    fn locket_home_never_guesses_without_a_store_path() {
        assert_eq!(locket_home(None), None);
        assert_eq!(locket_home(Some(Path::new("store.db"))), None);
        assert_eq!(
            locket_home(Some(Path::new("/vault/store.db"))),
            Some(PathBuf::from("/vault"))
        );
    }
}
