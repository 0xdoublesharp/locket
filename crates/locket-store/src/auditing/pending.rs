//! Metadata-only spool for `RUN_POLICY` rows that no writer could append.
//!
//! A `locket run` whose agent reservation was lost (an explicit lock, an agent
//! restart) and whose local audit key will not load (a refusing keychain)
//! cannot append its row. Rather than dropping it, the CLI writes the row's
//! metadata to `run-audit-pending/<run_id>.json` beside `store.db`, one 0600
//! file per run. The file holds the same metadata the row would carry, never a
//! secret value.
//!
//! The next writer that holds the project's audit key appends each pending
//! row with its original timestamp and `delayed: true`, then deletes the file.
//! Any process of the user can write into the directory, so a pending file is
//! untrusted: only `SUCCESS` and `FAILED` rows are accepted, and the flush
//! always records `observed_by_agent: false`, since no agent observed a
//! spooled run.
//! Appending is idempotent on the run id, so two writers flushing at once, or
//! a flush that stopped before deleting a file, never leave a second row.

use std::fs;
use std::io::{self, Read as _, Write as _};
use std::path::{Path, PathBuf};

use serde_json::{Value, json};

use crate::{AuditWrite, Store};

/// Directory beside `store.db` that holds pending rows.
pub const RUN_AUDIT_PENDING_DIR: &str = "run-audit-pending";
/// The only action spooled.
const RUN_POLICY: &str = "RUN_POLICY";
/// Largest pending file read back; a row's metadata is capped well below.
const MAX_PENDING_FILE_BYTES: u64 = 256 * 1024;
const RUN_ID_PREFIX: &str = "lk_run_";

/// One `RUN_POLICY` row waiting for a writer.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PendingRunAudit {
    /// Project the row belongs to.
    pub project_id: String,
    /// Profile the policy ran under.
    pub profile_id: String,
    /// Run id; also the file name.
    pub run_id: String,
    /// Row status, such as `SUCCESS`.
    pub status: String,
    /// Metadata the row would have carried.
    pub metadata: Value,
    /// When the run ended, in Unix nanoseconds. Kept on the appended row.
    pub timestamp: i64,
}

/// What [`Store::flush_pending_run_audits`] did.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct PendingFlush {
    /// Rows appended now.
    pub appended: usize,
    /// Files whose run already had a row; deleted without a second one.
    pub already_recorded: usize,
    /// Files left in place because they could not be read or appended.
    pub kept: usize,
}

/// The spool directory for the store at `store_path`.
#[must_use]
pub fn run_audit_pending_dir(store_path: &Path) -> PathBuf {
    store_path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
        .join(RUN_AUDIT_PENDING_DIR)
}

/// Whether `run_id` is safe to use as a file name: `lk_run_` and up to 64
/// ASCII letters, digits or underscores.
fn valid_run_id(run_id: &str) -> bool {
    run_id.strip_prefix(RUN_ID_PREFIX).is_some_and(|suffix| {
        (1..=64).contains(&suffix.len())
            && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    })
}

/// Writes one pending row as a new 0600 file. A file already pending for the
/// same run is kept as it is.
///
/// # Errors
///
/// Returns an I/O error when the run id is not a valid file name or the file
/// cannot be created.
pub fn write_pending_run_audit(
    store_path: &Path,
    pending: &PendingRunAudit,
) -> io::Result<PathBuf> {
    if !valid_run_id(&pending.run_id) {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "invalid run id"));
    }
    let dir = run_audit_pending_dir(store_path);
    fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))?;
    }
    let path = dir.join(format!("{}.json", pending.run_id));
    let body = json!({
        "schema_version": 1,
        "action": RUN_POLICY,
        "project_id": pending.project_id,
        "profile_id": pending.profile_id,
        "run_id": pending.run_id,
        "status": pending.status,
        "metadata": pending.metadata,
        "timestamp": pending.timestamp,
    });
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt as _;
        options.mode(0o600);
    }
    let mut file = match options.open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => return Ok(path),
        Err(error) => return Err(error),
    };
    let written = file.write_all(body.to_string().as_bytes()).and_then(|()| file.sync_all());
    if let Err(error) = written {
        let _ignored = fs::remove_file(&path);
        return Err(error);
    }
    Ok(path)
}

/// Lists pending files for every project, with their parsed rows. A file that
/// cannot be parsed is listed with `None`.
#[must_use]
pub fn list_pending_run_audits(store_path: &Path) -> Vec<(PathBuf, Option<PendingRunAudit>)> {
    let Ok(entries) = fs::read_dir(run_audit_pending_dir(store_path)) else {
        return Vec::new();
    };
    let mut pending = entries
        .flatten()
        .map(|entry| entry.path())
        .filter(|path| path.extension().is_some_and(|extension| extension == "json"))
        .map(|path| {
            let row = read_pending(&path);
            (path, row)
        })
        .collect::<Vec<_>>();
    pending.sort_by(|left, right| left.0.cmp(&right.0));
    pending
}

fn read_pending(path: &Path) -> Option<PendingRunAudit> {
    let metadata = fs::symlink_metadata(path).ok()?;
    if !metadata.file_type().is_file() || metadata.len() > MAX_PENDING_FILE_BYTES {
        return None;
    }
    let mut text = String::new();
    fs::File::open(path).ok()?.take(MAX_PENDING_FILE_BYTES).read_to_string(&mut text).ok()?;
    let body: Value = serde_json::from_str(&text).ok()?;
    let field = |name: &str| body.get(name).and_then(Value::as_str).map(str::to_owned);
    let row = PendingRunAudit {
        project_id: field("project_id")?,
        profile_id: field("profile_id")?,
        run_id: field("run_id")?,
        status: field("status")?,
        metadata: body.get("metadata").filter(|value| value.is_object())?.clone(),
        timestamp: body.get("timestamp").and_then(Value::as_i64)?,
    };
    // The file name must be the run id it holds.
    let stem = path.file_stem().and_then(|stem| stem.to_str());
    (body.get("action").and_then(Value::as_str) == Some(RUN_POLICY)
        && valid_run_id(&row.run_id)
        && stem == Some(row.run_id.as_str())
        && row.metadata.get("run_id").and_then(Value::as_str) == Some(row.run_id.as_str()))
    .then_some(row)
}

impl Store {
    /// Appends every pending `RUN_POLICY` row of `project_id` with its
    /// original timestamp and `delayed: true`, then deletes its file. Rows of
    /// other projects stay for a writer holding their key. Idempotent on the
    /// run id: a run that already has a row gets no second one.
    pub fn flush_pending_run_audits(
        &mut self,
        store_path: &Path,
        project_id: &str,
        audit_key: &[u8],
    ) -> PendingFlush {
        let mut flush = PendingFlush::default();
        for (path, row) in list_pending_run_audits(store_path) {
            let Some(row) = row else {
                flush.kept += 1;
                continue;
            };
            if row.project_id != project_id {
                continue;
            }
            if !matches!(row.status.as_str(), "SUCCESS" | "FAILED") {
                flush.kept += 1;
                continue;
            }
            let mut metadata = row.metadata;
            metadata["delayed"] = json!(true);
            // No agent observed a spooled run, whatever the file claims.
            metadata["observed_by_agent"] = json!(false);
            if let Some(object) = metadata.as_object_mut() {
                object.remove("observed_uptime_ms");
            }
            let write = AuditWrite {
                project_id: &row.project_id,
                profile_id: Some(&row.profile_id),
                action: RUN_POLICY,
                status: &row.status,
                secret_name: None,
                command: Some("run"),
                metadata_json: &metadata,
                timestamp: row.timestamp,
            };
            match self.append_audit_once(audit_key, &write, &row.run_id) {
                Ok(appended) => {
                    if appended {
                        flush.appended += 1;
                    } else {
                        flush.already_recorded += 1;
                    }
                    let _ignored = fs::remove_file(&path);
                }
                Err(_) => flush.kept += 1,
            }
        }
        flush
    }
}
