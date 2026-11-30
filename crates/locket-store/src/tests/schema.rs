use std::error::Error;

use tempfile::tempdir;

use crate::{SCHEMA_VERSION, Store, StoreError};

use super::{insert_project_profile, insert_project_profile_secret, open_initialized_store};

#[test]
fn enables_secure_delete_on_each_vault_connection() -> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let path = directory.path().join("vault.sqlite3");
    let mut vault = Store::open(&path)?;
    vault.initialize_schema()?;

    for connection in [vault, Store::open(&path)?, Store::open_read_only(&path)?] {
        let secure_delete: i64 =
            connection.connection().pragma_query_value(None, "secure_delete", |row| row.get(0))?;
        assert_eq!(secure_delete, 1);
    }
    Ok(())
}

#[test]
fn concurrent_initializers_agree_on_a_single_fresh_schema() -> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let path = directory.path().join("vault.sqlite3");
    let stores = (0..4).map(|_| Store::open(&path)).collect::<Result<Vec<_>, _>>()?;
    let ready = std::sync::Arc::new(std::sync::Barrier::new(stores.len()));
    let workers: Vec<_> = stores
        .into_iter()
        .map(|mut store| {
            let ready = std::sync::Arc::clone(&ready);
            std::thread::spawn(move || {
                ready.wait();
                store.initialize_schema()?;
                store.current_schema_version()
            })
        })
        .collect();
    for worker in workers {
        assert_eq!(
            worker.join().map_err(|_| "schema initializer panicked")??,
            Some(i64::from(SCHEMA_VERSION))
        );
    }
    let store = Store::open(&path)?;
    let migration_count: u32 =
        store
            .connection()
            .query_row("SELECT COUNT(*) FROM schema_migrations", [], |row| row.get(0))?;
    assert_eq!(migration_count, 1);
    Ok(())
}

#[test]
fn creates_schema_and_records_migration() -> Result<(), Box<dyn Error>> {
    let test_store = open_initialized_store()?;
    let connection = test_store.store.connection();

    for table in [
        "projects",
        "profiles",
        "secrets",
        "secret_versions",
        "blobs",
        "keys",
        "devices",
        "passkey_credentials",
        "automation_clients",
        "automation_client_private_key_refs",
        "automation_client_nonces",
        "teams",
        "team_members",
        "team_invites",
        "command_policies",
        "project_roots",
        "directory_grants",
        "audit_log",
        "audit_witness_receipts",
        "imported_audit_chains",
        "fingerprints",
        "runtime_sessions",
        "schema_migrations",
    ] {
        let exists = connection.query_row(
            "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1",
            [table],
            |row| row.get::<_, i64>(0),
        )?;
        assert_eq!(exists, 1, "{table} should exist");
    }

    let schema_version =
        connection.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| {
            row.get::<_, u32>(0)
        })?;
    assert_eq!(schema_version, SCHEMA_VERSION);

    let rp_id_column = connection.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('passkey_credentials')
         WHERE name = 'webauthn_relying_party_id'
           AND type = 'TEXT'
           AND \"notnull\" = 1
           AND dflt_value = '''locket.localhost'''",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    assert_eq!(rp_id_column, 1, "passkey credentials must persist the WebAuthn RP ID");

    for (name, type_name, notnull) in [
        ("device_id", "TEXT", 1),
        ("member_id", "TEXT", 0),
        ("public_key", "BLOB", 1),
        ("user_handle", "BLOB", 1),
    ] {
        let column = connection.query_row(
            "SELECT COUNT(*) FROM pragma_table_info('passkey_credentials')
             WHERE name = ?1 AND type = ?2 AND \"notnull\" = ?3",
            (name, type_name, notnull),
            |row| row.get::<_, i64>(0),
        )?;
        assert_eq!(column, 1, "passkey_credentials.{name} must match the data model");
    }

    let foreign_keys =
        connection.query_row("PRAGMA foreign_keys", [], |row| row.get::<_, i64>(0))?;
    assert_eq!(foreign_keys, 1);

    Ok(())
}

#[test]
fn automation_private_key_refs_enforce_metadata_only_storage() -> Result<(), Box<dyn Error>> {
    let test_store = open_initialized_store()?;
    let connection = test_store.store.connection();

    insert_schema_project(connection)?;
    insert_schema_automation_client(connection)?;
    connection.execute(
        "INSERT INTO automation_client_private_key_refs(
           client_id, storage, keychain_service, keychain_account, metadata_json, created_at,
           updated_at
         )
         VALUES (
           'lk_client_schema', 'os-keychain', 'locket', 'lk_client_schema', '{}', 1, 1
         )",
        [],
    )?;

    let bad_key_ref = connection.execute(
        "INSERT INTO automation_client_private_key_refs(
           client_id, storage, keychain_service, keychain_account, local_path_hash, created_at,
           updated_at
         )
         VALUES (
           'lk_client_missing', 'os-keychain', 'locket', 'missing', 'path-hash', 1, 1
         )",
        [],
    );
    assert!(bad_key_ref.is_err());

    let (count, refs) = test_store.store.purge_legacy_automation_clients()?;
    assert_eq!(count, 1);
    assert_eq!(
        refs,
        [crate::LegacyAutomationClientKeyRef {
            client_id: "lk_client_schema".to_owned(),
            storage: "os-keychain".to_owned(),
            keychain_service: Some("locket".to_owned()),
            keychain_account: Some("lk_client_schema".to_owned()),
        }]
    );
    assert_eq!(test_store.store.purge_legacy_automation_clients()?, (0, Vec::new()));

    Ok(())
}

#[test]
fn team_required_tables_enforce_metadata_constraints() -> Result<(), Box<dyn Error>> {
    let test_store = open_initialized_store()?;
    let connection = test_store.store.connection();

    insert_schema_project(connection)?;
    connection.execute(
        "INSERT INTO teams(id, project_id, name, created_at, updated_at)
         VALUES ('lk_team_schema', 'lk_proj_schema', 'app-team', 1, 1)",
        [],
    )?;
    connection.execute(
        "INSERT INTO team_members(id, team_id, display_name, role, joined_at)
         VALUES ('lk_member_schema', 'lk_team_schema', 'Alice', 'owner', 1)",
        [],
    )?;
    connection.execute(
        "UPDATE team_members
            SET profiles_json = '[\"dev\"]'
          WHERE id = 'lk_member_schema'",
        [],
    )?;
    let bad_member_profiles = connection.execute(
        "INSERT INTO team_members(id, team_id, display_name, role, profiles_json, joined_at)
         VALUES (
           'lk_member_bad_profiles', 'lk_team_schema', 'Bad Profiles', 'developer',
           'not-json', 1
         )",
        [],
    );
    assert!(bad_member_profiles.is_err());
    let bad_member_profile_shape = connection.execute(
        "INSERT INTO team_members(id, team_id, display_name, role, profiles_json, joined_at)
         VALUES (
           'lk_member_bad_profile_shape', 'lk_team_schema', 'Bad Profile Shape', 'developer',
           '{}', 1
         )",
        [],
    );
    assert!(bad_member_profile_shape.is_err());
    connection.execute(
        "INSERT INTO devices(
           id, project_id, name, signing_public_key, sealing_public_key, fingerprint,
           safety_words_json, local, created_at
         )
         VALUES (
           'lk_dev_schema', 'lk_proj_schema', 'workstation', zeroblob(32), zeroblob(32),
           'fp-schema', '[]', 0, 1
         )",
        [],
    )?;
    connection.execute(
        "INSERT INTO team_members(id, team_id, device_id, display_name, role, joined_at)
         VALUES ('lk_member_device_schema', 'lk_team_schema', 'lk_dev_schema', 'Alice laptop',
                 'developer', 1)",
        [],
    )?;
    connection.execute("DELETE FROM devices WHERE id = 'lk_dev_schema'", [])?;
    let cleared_device_id: Option<String> = connection.query_row(
        "SELECT device_id FROM team_members WHERE id = 'lk_member_device_schema'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(cleared_device_id, None, "device retirement must retain member history");

    connection.execute(
        "INSERT INTO team_invites(
           id, team_id, issuer_member_id, recipient_device_fingerprint, role, profiles_json,
           nonce, created_at, expires_at
         )
         VALUES (
           'lk_invite_schema', 'lk_team_schema', 'lk_member_schema', 'recipient-fp',
           'developer', '[\"dev\"]', zeroblob(24), 1, 2
         )",
        [],
    )?;

    let bad_invite_json = connection.execute(
        "INSERT INTO team_invites(
           id, team_id, recipient_device_fingerprint, role, profiles_json, nonce, created_at,
           expires_at
         )
         VALUES (
           'lk_invite_bad_json', 'lk_team_schema', 'recipient-fp', 'developer',
           'not-json', zeroblob(24), 1, 2
         )",
        [],
    );
    assert!(bad_invite_json.is_err());

    Ok(())
}

#[test]
fn policy_and_imported_audit_tables_enforce_metadata_constraints() -> Result<(), Box<dyn Error>> {
    let test_store = open_initialized_store()?;
    let connection = test_store.store.connection();

    insert_schema_project(connection)?;
    connection.execute(
        "INSERT INTO command_policies(
           project_id, name, policy_json, normalized_json, created_at, updated_at
         )
         VALUES ('lk_proj_schema', 'dev', '{\"argv\":[\"true\"]}', '{\"argv\":[\"true\"]}', 1, 1)",
        [],
    )?;

    let bad_policy_json = connection.execute(
        "INSERT INTO command_policies(
           project_id, name, policy_json, normalized_json, created_at, updated_at
         )
         VALUES ('lk_proj_schema', 'bad', 'not-json', '{}', 1, 1)",
        [],
    );
    assert!(bad_policy_json.is_err());

    connection.execute(
        "INSERT INTO imported_audit_chains(
           id, project_id, source_device_fingerprint, bundle_digest, checkpoint_sequence,
           checkpoint_hmac, encrypted_rows, nonce, aad_schema_version, imported_at
         )
         VALUES (
           'lk_chain_schema', 'lk_proj_schema', 'device-fp', zeroblob(32), 1, zeroblob(32),
           zeroblob(16), zeroblob(24), 1, 1
         )",
        [],
    )?;

    let bad_imported_chain = connection.execute(
        "INSERT INTO imported_audit_chains(
           id, project_id, source_device_fingerprint, bundle_digest, checkpoint_sequence,
           checkpoint_hmac, encrypted_rows, nonce, aad_schema_version, imported_at
         )
         VALUES (
           'lk_chain_bad', 'lk_proj_schema', 'device-fp', zeroblob(16), 1, zeroblob(32),
           zeroblob(16), zeroblob(24), 1, 1
         )",
        [],
    );
    assert!(bad_imported_chain.is_err());

    Ok(())
}

fn insert_schema_project(connection: &rusqlite::Connection) -> Result<(), Box<dyn Error>> {
    connection.execute(
        "INSERT INTO projects(id, name, created_at) VALUES ('lk_proj_schema', 'app', 1)",
        [],
    )?;
    Ok(())
}

fn insert_schema_automation_client(
    connection: &rusqlite::Connection,
) -> Result<(), Box<dyn Error>> {
    connection.execute(
        "INSERT INTO automation_clients(
           id, project_id, name, public_key, fingerprint, storage, allowed_actions_json,
           allowed_policies_json, created_at
         )
         VALUES (
           'lk_client_schema', 'lk_proj_schema', 'ci', zeroblob(32), 'fp',
           'external', '[]', '[]', 1
         )",
        [],
    )?;
    Ok(())
}

#[test]
fn schema_initialization_is_idempotent() -> Result<(), Box<dyn Error>> {
    let mut test_store = open_initialized_store()?;

    assert_eq!(test_store.store.current_schema_version()?, Some(i64::from(SCHEMA_VERSION)));
    test_store.store.initialize_schema()?;
    assert_eq!(test_store.store.current_schema_version()?, Some(i64::from(SCHEMA_VERSION)));

    let migration_rows = test_store.store.connection().query_row(
        "SELECT COUNT(*) FROM schema_migrations WHERE version = ?1",
        [i64::from(SCHEMA_VERSION)],
        |row| row.get::<_, i64>(0),
    )?;
    assert_eq!(migration_rows, 1);

    Ok(())
}

#[test]
fn fresh_initialize_records_only_the_current_schema_version() -> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let mut store = Store::open(directory.path().join("store.db"))?;

    store.initialize_schema()?;
    let versions: Vec<i64> = store
        .connection()
        .prepare("SELECT version FROM schema_migrations ORDER BY version")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    assert_eq!(versions, vec![i64::from(SCHEMA_VERSION)]);
    Ok(())
}

#[test]
fn store_without_a_schema_ledger_is_rejected_unchanged() -> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let mut store = Store::open(directory.path().join("store.db"))?;
    store.connection().execute("CREATE TABLE projects(id TEXT PRIMARY KEY)", [])?;

    match store.initialize_schema() {
        Err(StoreError::OutdatedSchema { found: 0, supported }) => {
            assert_eq!(supported, SCHEMA_VERSION);
        }
        other => return Err(format!("unexpected schema result: {other:?}").into()),
    }
    assert_eq!(store.current_schema_version()?, None);
    Ok(())
}

#[test]
fn older_schema_version_is_rejected_unchanged() -> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let mut store = Store::open(directory.path().join("store.db"))?;
    store.connection().execute(
        "CREATE TABLE schema_migrations (
           version INTEGER PRIMARY KEY,
           applied_at INTEGER NOT NULL
         )",
        [],
    )?;
    store
        .connection()
        .execute("INSERT INTO schema_migrations(version, applied_at) VALUES (0, 1)", [])?;

    match store.initialize_schema() {
        Err(StoreError::OutdatedSchema { found, supported }) => {
            assert_eq!(found, 0);
            assert_eq!(supported, SCHEMA_VERSION);
        }
        other => return Err(format!("unexpected schema result: {other:?}").into()),
    }
    assert_eq!(store.current_schema_version()?, Some(0));
    Ok(())
}

#[test]
fn fresh_v1_schema_includes_expiry_and_audit_witness_tables() -> Result<(), Box<dyn Error>> {
    let mut test_store = open_initialized_store()?;
    insert_project_profile_secret(&test_store.store)?;
    assert_eq!(test_store.store.current_schema_version()?, Some(i64::from(SCHEMA_VERSION)));
    assert_eq!(
        test_store.store.get_secret_expiry_policy("lk_sec_test")?,
        Some(crate::SecretExpiryPolicy::default())
    );
    assert_eq!(test_store.store.list_audit_witness_receipts("lk_proj_test")?, []);
    test_store.store.initialize_schema()?;
    Ok(())
}

#[test]
fn current_schema_version_reports_absent_migration_ledger() -> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let path = directory.path().join("store.db");
    let store = Store::open(path)?;

    assert_eq!(store.current_schema_version()?, None);
    Ok(())
}

#[test]
fn schema_initialization_rejects_newer_existing_version() -> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let path = directory.path().join("store.db");
    let mut store = Store::open(path)?;
    store.connection().execute(
        "CREATE TABLE schema_migrations (
           version INTEGER PRIMARY KEY,
           applied_at INTEGER NOT NULL
         )",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO schema_migrations(version, applied_at) VALUES (?1, 1)",
        [i64::from(SCHEMA_VERSION) + 1],
    )?;

    let result = store.initialize_schema();

    match result {
        Err(StoreError::UnsupportedSchema { found, supported }) => {
            assert_eq!(found, i64::from(SCHEMA_VERSION) + 1);
            assert_eq!(supported, SCHEMA_VERSION);
        }
        other => return Err(format!("unexpected schema result: {other:?}").into()),
    }
    Ok(())
}

#[test]
fn store_errors_map_to_stable_locket_failures() {
    let unsupported = StoreError::UnsupportedSchema { found: 2, supported: SCHEMA_VERSION };
    assert_eq!(unsupported.locket_error(), locket_core::LocketError::SchemaNewerThanBinary);

    let audit = StoreError::AuditIntegrity { sequence: 1, reason: "row hmac mismatch".to_owned() };
    assert_eq!(audit.locket_error(), locket_core::LocketError::AuditIntegrityFailed);

    let busy = StoreError::Sqlite(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_BUSY),
        None,
    ));
    assert_eq!(busy.locket_error(), locket_core::LocketError::StorageBusy);

    let corrupt = StoreError::Sqlite(rusqlite::Error::SqliteFailure(
        rusqlite::ffi::Error::new(rusqlite::ffi::SQLITE_CORRUPT),
        None,
    ));
    assert_eq!(corrupt.locket_error(), locket_core::LocketError::CorruptDb);
}

#[test]
fn foreign_keys_are_enforced() -> Result<(), Box<dyn Error>> {
    let test_store = open_initialized_store()?;
    assert_eq!(test_store.store.integrity_check()?, ["ok"]);

    let result = test_store.store.connection().execute(
        "INSERT INTO profiles(id, project_id, name, dangerous, created_at)
         VALUES ('lk_prof_orphan', 'lk_proj_missing', 'orphan', 0, 1)",
        [],
    );

    assert!(result.is_err());
    Ok(())
}

#[test]
fn wal_journal_mode_is_enabled() -> Result<(), Box<dyn Error>> {
    let test_store = open_initialized_store()?;

    let journal_mode =
        test_store
            .store
            .connection()
            .query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))?;

    // WAL mode reports "wal" after enabling.
    assert_eq!(journal_mode, "wal");
    Ok(())
}

#[test]
fn schema_migrations_applied_at_is_positive_integer() -> Result<(), Box<dyn Error>> {
    let test_store = open_initialized_store()?;

    let applied_at = test_store.store.connection().query_row(
        "SELECT applied_at FROM schema_migrations WHERE version = ?1",
        [i64::from(SCHEMA_VERSION)],
        |row| row.get::<_, i64>(0),
    )?;

    assert!(applied_at > 0, "applied_at should be a positive Unix nanoseconds timestamp");
    Ok(())
}

#[test]
fn schema_version_constant_is_current() {
    assert_eq!(SCHEMA_VERSION, 1);
}

#[test]
fn devices_table_persists_member_id_and_label_columns() -> Result<(), Box<dyn Error>> {
    let test_store = open_initialized_store()?;
    let connection = test_store.store.connection();

    // `Device.member_id: Option<MemberId>` and `Device.label: String` from
    // docs/specs/data-model.md lines 254-265 must be present.
    let member_id_column: i64 = connection.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('devices')
         WHERE name = 'member_id' AND type = 'TEXT'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(member_id_column, 1, "devices.member_id must exist");

    let label_column: i64 = connection.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('devices')
         WHERE name = 'label' AND type = 'TEXT' AND \"notnull\" = 1",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(label_column, 1, "devices.label must exist as NOT NULL TEXT");

    Ok(())
}

#[test]
fn secrets_bundle_conflict_index_exists_and_supports_apply_path() -> Result<(), Box<dyn Error>> {
    // docs/specs/storage.md line 149 requires "bundle/import conflict
    // lookup by profile/name/version" indexes. The composite index on
    // secrets supports get_active_secret / get_secret_by_source filters
    // used by team-bundle apply for name/source-keyed conflict matching;
    // the secret_versions PRIMARY KEY (secret_id, version) covers the
    // version side of the same workflow.
    let test_store = open_initialized_store()?;
    let connection = test_store.store.connection();

    let bundle_index_count: i64 = connection.query_row(
        "SELECT COUNT(*) FROM sqlite_master
         WHERE type = 'index' AND name = 'secrets_bundle_conflict_idx'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(bundle_index_count, 1, "secrets_bundle_conflict_idx must exist");

    // Confirm the SQLite planner actually picks this index for the
    // bundle-conflict predicate. We seed at least one matching row so
    // the planner has up-to-date stats and intentionally do not run
    // ANALYZE — the partial-on-equality predicate plan is index-driven
    // regardless.
    insert_project_profile(&test_store.store)?;
    connection.execute(
        "INSERT INTO secrets(
           id, project_id, profile_id, name, source, origin, required, current_version, state,
           created_at, updated_at
         ) VALUES (
           'lk_secret_idx', 'lk_proj_test', 'lk_prof_test', 'DATABASE_URL', 'team-managed',
           'manual', 0, 1, 'active', 1, 1
         )",
        [],
    )?;

    let plan_rows = collect_query_plan(
        connection,
        "SELECT id FROM secrets
         WHERE project_id = ? AND profile_id = ? AND name = ? AND source = ? AND state = 'active'",
    )?;
    let plan_uses_index = plan_rows.iter().any(|line| line.contains("secrets_bundle_conflict_idx"));
    assert!(
        plan_uses_index,
        "EXPLAIN QUERY PLAN must reference secrets_bundle_conflict_idx; got {plan_rows:?}"
    );

    Ok(())
}

fn collect_query_plan(
    connection: &rusqlite::Connection,
    sql: &str,
) -> Result<Vec<String>, Box<dyn Error>> {
    let plan_sql = format!("EXPLAIN QUERY PLAN {sql}");
    let mut statement = connection.prepare(&plan_sql)?;
    let rows = statement
        .query_map(["lk_proj_test", "lk_prof_test", "DATABASE_URL", "team-managed"], |row| {
            row.get::<_, String>(3)
        })?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

#[test]
fn directory_grants_table_persists_granted_by_and_revoked_at_columns() -> Result<(), Box<dyn Error>>
{
    let test_store = open_initialized_store()?;
    let connection = test_store.store.connection();

    // `DirectoryGrant.granted_by: Option<MemberId>` and
    // `DirectoryGrant.revoked_at: Option<Timestamp>` from data-model.md
    // lines 221-228.
    let granted_by_column: i64 = connection.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('directory_grants')
         WHERE name = 'granted_by' AND type = 'TEXT' AND \"notnull\" = 0",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(granted_by_column, 1, "directory_grants.granted_by must exist as nullable TEXT");

    let revoked_at_column: i64 = connection.query_row(
        "SELECT COUNT(*) FROM pragma_table_info('directory_grants')
         WHERE name = 'revoked_at' AND type = 'INTEGER' AND \"notnull\" = 0",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(revoked_at_column, 1, "directory_grants.revoked_at must exist as nullable INTEGER");

    Ok(())
}

#[test]
fn newer_schema_version_blocks_initialization_before_any_tables_are_created()
-> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let path = directory.path().join("store.db");
    let mut store = Store::open(path)?;

    store.connection().execute(
        "CREATE TABLE schema_migrations (
           version INTEGER PRIMARY KEY,
           applied_at INTEGER NOT NULL
         )",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO schema_migrations(version, applied_at) VALUES (?1, 1)",
        [i64::from(SCHEMA_VERSION) + 1],
    )?;

    // The rest of the v1 tables are absent — verify the check fires before DDL.
    let result = store.initialize_schema();

    assert!(matches!(
        result,
        Err(StoreError::UnsupportedSchema { found, .. }) if found == i64::from(SCHEMA_VERSION) + 1
    ));

    let projects_absent = store.connection().query_row(
        "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = 'projects'",
        [],
        |row| row.get::<_, i64>(0),
    )?;
    assert_eq!(projects_absent, 0, "rollback must leave other tables absent");

    Ok(())
}

#[test]
fn read_only_store_preserves_older_schema_and_journal_and_rejects_writes()
-> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let path = directory.path().join("read-only.db");
    let connection = rusqlite::Connection::open(&path)?;
    connection.execute_batch("PRAGMA journal_mode=DELETE; CREATE TABLE schema_migrations(version INTEGER PRIMARY KEY,applied_at INTEGER NOT NULL); INSERT INTO schema_migrations VALUES (5,1); CREATE TABLE report(label TEXT); INSERT INTO report VALUES ('metadata');")?;
    drop(connection);
    let before = std::fs::read(&path)?;
    let store = Store::open_read_only(&path)?;
    assert_eq!(
        store.connection().query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))?,
        "delete"
    );
    assert_eq!(store.current_schema_version()?, Some(5));
    assert_eq!(
        store
            .connection()
            .query_row("SELECT label FROM report", [], |row| row.get::<_, String>(0))?,
        "metadata"
    );
    assert!(store.connection().execute("INSERT INTO report VALUES ('forbidden')", []).is_err());
    assert!(store.connection().execute_batch("CREATE TABLE forbidden(value TEXT)").is_err());
    drop(store);
    assert_eq!(std::fs::read(&path)?, before);
    let after = rusqlite::Connection::open(&path)?;
    assert_eq!(
        after.query_row("PRAGMA journal_mode", [], |row| row.get::<_, String>(0))?,
        "delete"
    );
    assert_eq!(
        after.query_row("SELECT MAX(version) FROM schema_migrations", [], |row| row
            .get::<_, i64>(0))?,
        5
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn store_open_enforces_user_only_permissions_on_unix() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempdir()?;
    let path = directory.path().join("store.db");
    let mut store = Store::open(&path)?;
    store.initialize_schema()?;
    drop(store);
    assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);

    // Widening permissions externally must be tightened back to 0600 on reopen.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))?;
    let _reopened = Store::open(&path)?;
    assert_eq!(std::fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    Ok(())
}

#[test]
fn read_only_store_does_not_create_a_missing_database() -> Result<(), Box<dyn Error>> {
    let directory = tempdir()?;
    let path = directory.path().join("missing.db");
    assert!(Store::open_read_only(&path).is_err());
    assert!(!path.exists());
    Ok(())
}

#[test]
fn read_only_store_rejects_metadata_writes_without_changing_the_vault() -> Result<(), Box<dyn Error>>
{
    use crate::tests::{insert_project_profile, test_device, test_runtime_session};

    let fixture = open_initialized_store()?;
    let writable = &fixture.store;
    insert_project_profile(writable)?;
    writable.insert_runtime_session(&test_runtime_session("session", 100))?;
    writable.insert_device(&test_device())?;
    let project = "lk_proj_test";
    let hash = [7; 32];
    writable.trust_project_root(project, &hash, None, 100)?;
    let read_only = Store::open_read_only(fixture.directory.path().join("store.db"))?;

    for result in [
        read_only.insert_project_if_absent("other", "other", 200).map(|_| ()),
        read_only.insert_profile_if_absent("other", project, "other", false, 200).map(|_| ()),
        read_only.set_profile_dangerous(project, "default", true).map(|_| ()),
        read_only.trust_project_root(project, &[8; 32], None, 200),
        read_only.untrust_project_root(project, &hash).map(|_| ()),
        read_only.insert_runtime_session(&test_runtime_session("other", 200)),
        read_only.mark_runtime_session_completed("session", 200, Some(0), None).map(|_| ()),
        read_only.revoke_device(project, "lk_dev_test", 200).map(|_| ()),
    ] {
        assert!(matches!(
            result,
            Err(crate::StoreError::Sqlite(error))
                if error.sqlite_error_code() == Some(rusqlite::ErrorCode::ReadOnly)
        ));
    }
    assert!(writable.get_project("other")?.is_none());
    assert!(writable.get_profile_by_name(project, "other")?.is_none());
    assert!(!writable.get_profile_by_name(project, "default")?.ok_or("missing profile")?.dangerous);
    assert_eq!(writable.list_incomplete_runtime_sessions(project)?.len(), 1);
    assert_eq!(writable.get_active_local_device(project)?, Some(test_device()));
    assert!(writable.project_root_is_trusted(project, &hash)?);
    assert!(!writable.project_root_is_trusted(project, &[8; 32])?);
    Ok(())
}

#[test]
fn sqlite_file_header_corruption_maps_to_the_stable_database_failure() -> Result<(), Box<dyn Error>>
{
    let directory = tempdir()?;
    let path = directory.path().join("store.db");
    std::fs::write(&path, b"not a SQLite file")?;
    let result = Store::open(&path);
    assert!(matches!(
        &result,
        Err(StoreError::Sqlite(error))
            if error.sqlite_error_code() == Some(rusqlite::ErrorCode::NotADatabase)
    ));
    assert_eq!(
        result.err().map(|error| error.locket_error()),
        Some(locket_core::LocketError::CorruptDb)
    );
    Ok(())
}

#[test]
fn upgrades_existing_team_sync_folder_rows() -> Result<(), Box<dyn std::error::Error>> {
    let mut fixture = open_initialized_store()?;
    fixture.store.insert_project_if_absent("legacy", "legacy", 1)?;
    fixture.store.connection().execute_batch(
        "DROP TABLE IF EXISTS team_sync_credentials;
         DROP TABLE team_sync_folders;
         CREATE TABLE team_sync_folders (
             project_id TEXT PRIMARY KEY REFERENCES projects(id), path TEXT NOT NULL,
             device_key_root TEXT NOT NULL, allow_dangerous INTEGER NOT NULL DEFAULT 0,
             enabled INTEGER NOT NULL DEFAULT 1, last_error TEXT, scan_after TEXT
         );
         INSERT INTO team_sync_folders(project_id, path, device_key_root, scan_after)
         VALUES ('legacy', '/shared', '/keys', 'cursor.lkpkg');",
    )?;
    fixture.store.initialize_schema()?;
    fixture.store.initialize_schema()?;
    let row: (String, Option<String>, String, String) = fixture.store.connection().query_row(
        "SELECT transport_kind,transport_config_json,path,scan_after FROM team_sync_folders",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    assert_eq!(row, ("folder".into(), None, "/shared".into(), "cursor.lkpkg".into()));
    Ok(())
}

/// A 0.3.25 store has `team_sync_outbound` without `statement_version`;
/// reopening must add it and treat existing recipients as v1.
#[test]
fn upgrades_existing_team_sync_outbound_rows_to_statement_v1() -> Result<(), Box<dyn Error>> {
    let mut fixture = open_initialized_store()?;
    fixture.store.connection().execute_batch(
        "DROP TABLE team_sync_outbound;
         CREATE TABLE team_sync_outbound (
             project_id TEXT NOT NULL, recipient TEXT NOT NULL, epoch INTEGER NOT NULL,
             digest TEXT NOT NULL, content_digest TEXT NOT NULL, expires_at INTEGER NOT NULL,
             PRIMARY KEY(project_id,recipient)
         );
         INSERT INTO team_sync_outbound VALUES ('legacy', 'device', 3, 'd', 'c', 99);",
    )?;
    fixture.store.initialize_schema()?;
    fixture.store.initialize_schema()?;
    let row: (i64, i64) = fixture.store.connection().query_row(
        "SELECT epoch, statement_version FROM team_sync_outbound WHERE recipient = 'device'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!(row, (3, 1));
    assert!(
        fixture
            .store
            .connection()
            .execute(
                "INSERT INTO team_sync_outbound VALUES ('legacy', 'bad', 4, 'd', 'c', 99, 3)",
                [],
            )
            .is_err()
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn store_open_tightens_wal_and_shm_sidecars_to_0600_on_unix() -> Result<(), Box<dyn Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    let directory = tempdir()?;
    let path = directory.path().join("store.db");
    {
        let mut store = Store::open(&path)?;
        store.initialize_schema()?;
        store.insert_project_if_absent("lk_proj_perm", "perm-check", 1)?;
    }

    // Create/loosen store.db and synthetic -wal/-shm sidecars to 0644 to simulate
    // files created before 0.3.13 or loosened externally.
    let wal = directory.path().join("store.db-wal");
    let shm = directory.path().join("store.db-shm");
    if !wal.exists() {
        std::fs::write(&wal, b"")?;
    }
    if !shm.exists() {
        std::fs::write(&shm, b"")?;
    }
    for file in [&path, &wal, &shm] {
        std::fs::set_permissions(file, std::fs::Permissions::from_mode(0o644))?;
    }

    let reopened = Store::open(&path)?;
    assert!(reopened.get_project("lk_proj_perm")?.is_some());
    for file in [&path, &wal, &shm] {
        if file.exists() {
            let mode = std::fs::metadata(file)?.permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "expected 0600 on {}", file.display());
        }
    }
    Ok(())
}
