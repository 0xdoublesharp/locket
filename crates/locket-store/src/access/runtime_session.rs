//! Runtime-session records, plus `Store` operations.

use std::str::FromStr;

use locket_core::Duration as LocketDuration;
use rusqlite::types::Type;
use rusqlite::{Transaction, TransactionBehavior, params};
use serde_json::json;
use thiserror::Error;

use crate::Store;
use crate::error::StoreError;

/// Metadata identifying a managed private key from a retired automation client.
#[derive(Debug, Eq, PartialEq)]
pub struct LegacyAutomationClientKeyRef {
    /// The id used to name the key.
    pub client_id: String,
    /// The legacy storage backend.
    pub storage: String,
    /// The original Keychain service, if stored in the OS Keychain.
    pub keychain_service: Option<String>,
    /// The original Keychain account, if stored in the OS Keychain.
    pub keychain_account: Option<String>,
}

/// Metadata-only runtime process/session row.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RuntimeSessionRecord {
    /// Runtime session identifier.
    pub id: String,
    /// Parent project identifier.
    pub project_id: String,
    /// Parent profile identifier.
    pub profile_id: String,
    /// Optional policy name used to authorize the session.
    pub policy_name: Option<String>,
    /// Runtime process id.
    pub process_id: u32,
    /// Process start timestamp in nanoseconds since the Unix epoch.
    pub process_start_time: i64,
    /// Session start timestamp in nanoseconds since the Unix epoch.
    pub started_at: i64,
    /// Session end timestamp in nanoseconds since the Unix epoch.
    pub ended_at: Option<i64>,
    /// Process exit status when known.
    pub exit_status: Option<i32>,
    /// Sensitive metadata names only; never secret values.
    pub secret_names: Vec<String>,
    /// Optional project-scoped audit sequence for the spawn event.
    pub spawn_audit_sequence: Option<u64>,
    /// Optional project-scoped audit sequence for the completion event.
    pub completion_audit_sequence: Option<u64>,
}

/// Retention behavior for `runtime_sessions.secret_names`.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RuntimeSessionSecretNameRetention {
    /// Store secret names on new runtime-session rows and prune them after this duration.
    RetainFor(LocketDuration),
    /// Do not store secret names on new runtime-session rows.
    Off,
}

impl RuntimeSessionSecretNameRetention {
    /// Default `runtime.session_secret_name_retention` value in seconds.
    pub const DEFAULT_SECONDS: u64 = 90 * 24 * 60 * 60;

    /// Returns the default 90-day retention behavior.
    #[must_use]
    pub const fn default_retention() -> Self {
        Self::RetainFor(LocketDuration::from_secs(Self::DEFAULT_SECONDS))
    }

    /// Filters the candidate names according to this retention mode.
    #[must_use]
    pub fn secret_names_for_storage(&self, secret_names: &[String]) -> Vec<String> {
        match self {
            Self::RetainFor(_) => secret_names.to_vec(),
            Self::Off => Vec::new(),
        }
    }
}

impl Default for RuntimeSessionSecretNameRetention {
    fn default() -> Self {
        Self::default_retention()
    }
}

impl FromStr for RuntimeSessionSecretNameRetention {
    type Err = InvalidRuntimeSessionSecretNameRetention;

    fn from_str(value: &str) -> Result<Self, Self::Err> {
        if value == "off" {
            return Ok(Self::Off);
        }

        Ok(Self::RetainFor(
            LocketDuration::from_str(value)
                .map_err(|_| InvalidRuntimeSessionSecretNameRetention)?,
        ))
    }
}

/// Invalid `runtime.session_secret_name_retention` value.
#[derive(Clone, Copy, Debug, Eq, Error, PartialEq)]
#[error("runtime.session_secret_name_retention must be a duration or off")]
pub struct InvalidRuntimeSessionSecretNameRetention;

fn runtime_session_from_row(row: &rusqlite::Row<'_>) -> rusqlite::Result<RuntimeSessionRecord> {
    let secret_names_json = row.get::<_, String>(9)?;
    let secret_names =
        serde_json::from_str::<Vec<String>>(&secret_names_json).map_err(|error| {
            rusqlite::Error::FromSqlConversionFailure(9, Type::Text, Box::new(error))
        })?;
    Ok(RuntimeSessionRecord {
        id: row.get(0)?,
        project_id: row.get(1)?,
        profile_id: row.get(2)?,
        policy_name: row.get(3)?,
        process_id: row.get(4)?,
        process_start_time: row.get(5)?,
        started_at: row.get(6)?,
        ended_at: row.get(7)?,
        exit_status: row.get(8)?,
        secret_names,
        spawn_audit_sequence: row.get::<_, Option<i64>>(10)?.map(i64::cast_unsigned),
        completion_audit_sequence: row.get::<_, Option<i64>>(11)?.map(i64::cast_unsigned),
    })
}

impl Store {
    /// Inserts a runtime-session row at process spawn time.
    ///
    /// `secret_names` are stored as names only for troubleshooting correlation. Callers
    /// should pass names filtered through [`RuntimeSessionSecretNameRetention`] when the
    /// configured retention mode is `off`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] when `SQLite` rejects the insert.
    pub fn insert_runtime_session(&self, session: &RuntimeSessionRecord) -> Result<(), StoreError> {
        let secret_names_json = json!(&session.secret_names).to_string();
        self.connection.execute(
            "INSERT INTO runtime_sessions(
               id, project_id, profile_id, policy_name, process_id, process_start_time,
               started_at, ended_at, exit_status, secret_names_json,
               spawn_audit_sequence, completion_audit_sequence
             )
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12)",
            params![
                session.id.as_str(),
                session.project_id.as_str(),
                session.profile_id.as_str(),
                session.policy_name.as_deref(),
                session.process_id,
                session.process_start_time,
                session.started_at,
                session.ended_at,
                session.exit_status,
                secret_names_json,
                session.spawn_audit_sequence.map(u64::cast_signed),
                session.completion_audit_sequence.map(u64::cast_signed),
            ],
        )?;
        Ok(())
    }

    /// Marks a runtime session completed when the process exits.
    ///
    /// Returns `true` when an incomplete session was updated and `false` when the row
    /// was missing or already completed.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] when `SQLite` rejects the update.
    pub fn mark_runtime_session_completed(
        &self,
        id: &str,
        ended_at: i64,
        exit_status: Option<i32>,
        completion_audit_sequence: Option<u64>,
    ) -> Result<bool, StoreError> {
        let updated = self.connection.execute(
            "UPDATE runtime_sessions
             SET ended_at = ?2,
                 exit_status = ?3,
                 completion_audit_sequence = ?4
             WHERE id = ?1 AND ended_at IS NULL",
            params![id, ended_at, exit_status, completion_audit_sequence.map(u64::cast_signed)],
        )?;
        Ok(updated > 0)
    }

    /// Lists runtime sessions that do not have completion metadata.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] when `SQLite` cannot query the rows.
    pub fn list_incomplete_runtime_sessions(
        &self,
        project_id: &str,
    ) -> Result<Vec<RuntimeSessionRecord>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT id, project_id, profile_id, policy_name, process_id, process_start_time,
                    started_at, ended_at, exit_status, secret_names_json,
                    spawn_audit_sequence, completion_audit_sequence
             FROM runtime_sessions
             WHERE project_id = ?1 AND ended_at IS NULL
             ORDER BY started_at, id",
        )?;
        statement
            .query_map([project_id], runtime_session_from_row)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Lists runtime sessions whose retained `secret_names` have passed the cutoff.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] when `SQLite` cannot query the rows.
    pub fn list_runtime_sessions_with_expired_secret_names(
        &self,
        project_id: &str,
        started_before_or_at: i64,
    ) -> Result<Vec<RuntimeSessionRecord>, StoreError> {
        let mut statement = self.connection.prepare(
            "SELECT id, project_id, profile_id, policy_name, process_id, process_start_time,
                    started_at, ended_at, exit_status, secret_names_json,
                    spawn_audit_sequence, completion_audit_sequence
             FROM runtime_sessions
             WHERE project_id = ?1
               AND started_at <= ?2
               AND secret_names_json != '[]'
             ORDER BY started_at, id",
        )?;
        statement
            .query_map(params![project_id, started_before_or_at], runtime_session_from_row)?
            .collect::<Result<Vec<_>, _>>()
            .map_err(StoreError::from)
    }

    /// Prunes only the sensitive `secret_names` metadata for sessions at or before a cutoff.
    ///
    /// Session timing, process identity, policy name, exit status, and audit sequence
    /// linkage are preserved.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError::Sqlite`] when `SQLite` rejects the update.
    pub fn prune_runtime_session_secret_names(
        &self,
        project_id: &str,
        started_before_or_at: i64,
    ) -> Result<usize, StoreError> {
        self.connection
            .execute(
                "UPDATE runtime_sessions
                 SET secret_names_json = '[]'
                 WHERE project_id = ?1
                   AND started_at <= ?2
                   AND secret_names_json != '[]'",
                params![project_id, started_before_or_at],
            )
            .map_err(StoreError::from)
    }

    /// Count pre-0.4 records for doctor. These rows no longer confer authority.
    ///
    /// # Errors
    ///
    /// Returns a store error if SQLite cannot read the legacy table.
    pub fn count_legacy_automation_clients(&self) -> Result<i64, StoreError> {
        self.connection()
            .query_row("SELECT COUNT(*) FROM automation_clients", [], |row| row.get(0))
            .map_err(Into::into)
    }

    /// Removes all legacy automation client rows and returns the client count and key refs.
    ///
    /// # Errors
    ///
    /// Returns a store error if SQLite cannot read or remove the legacy rows.
    pub fn purge_legacy_automation_clients(
        &self,
    ) -> Result<(usize, Vec<LegacyAutomationClientKeyRef>), StoreError> {
        self.purge_legacy_automation_clients_with(|_| Ok(()))
    }

    /// Removes legacy rows, calling `delete_key` on each ref before committing.
    ///
    /// # Errors
    ///
    /// Returns SQLite or callback errors. On failure the rows are preserved for retry.
    /// Key deletions cannot be rolled back, so the callback must tolerate missing keys.
    pub fn purge_legacy_automation_clients_with<E: From<StoreError>>(
        &self,
        mut delete_key: impl FnMut(&LegacyAutomationClientKeyRef) -> Result<(), E>,
    ) -> Result<(usize, Vec<LegacyAutomationClientKeyRef>), E> {
        let transaction =
            Transaction::new_unchecked(self.connection(), TransactionBehavior::Immediate)
                .map_err(StoreError::from)?;
        let refs = {
            let mut statement = transaction
                .prepare(
                    "SELECT client_id, storage, keychain_service, keychain_account
                 FROM automation_client_private_key_refs ORDER BY client_id",
                )
                .map_err(StoreError::from)?;
            statement
                .query_map([], |row| {
                    Ok(LegacyAutomationClientKeyRef {
                        client_id: row.get(0)?,
                        storage: row.get(1)?,
                        keychain_service: row.get(2)?,
                        keychain_account: row.get(3)?,
                    })
                })
                .map_err(StoreError::from)?
                .collect::<Result<Vec<_>, _>>()
                .map_err(StoreError::from)?
        };
        transaction
            .execute_batch(
                "DELETE FROM automation_client_nonces;
             DELETE FROM automation_client_private_key_refs;",
            )
            .map_err(StoreError::from)?;
        let count =
            transaction.execute("DELETE FROM automation_clients", []).map_err(StoreError::from)?;
        for reference in &refs {
            delete_key(reference)?;
        }
        transaction.commit().map_err(StoreError::from)?;
        Ok((count, refs))
    }
}
