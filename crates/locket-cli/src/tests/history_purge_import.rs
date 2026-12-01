#[allow(unused_imports)]
use super::*;

#[test]
fn rotate_history_and_purge_keep_values_hidden() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut output,
    )?;

    let set_args = test_secret_write_args("DATABASE_URL");
    crate::set_secret_value(&context, &set_args, "postgres://localhost/old", "manual", 1_000)?;

    let rotate_args = test_rotate_args("DATABASE_URL", Some("24h"));
    let grace_until = crate::grace_until_from_args(rotate_args.grace_ttl.as_deref(), 2_000)?;
    let crate::RotationResult { version, .. } = crate::rotate_secret_value(
        &context,
        &rotate_args,
        "postgres://localhost/new",
        2_000,
        grace_until,
    )?;
    assert_eq!(version, 2);

    let mut get_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "get", "DATABASE_URL"])?,
        &context,
        &mut get_output,
    )?;
    let get_output = String::from_utf8(get_output)?;
    assert!(get_output.contains("version=2"));
    assert!(!get_output.contains("postgres://localhost/new"));

    let mut reveal_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "get", "DATABASE_URL", "--reveal", "--force"])?,
        &context,
        &mut reveal_output,
    )?;
    assert_eq!(String::from_utf8(reveal_output)?, "postgres://localhost/new\n");

    let mut history_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "history", "DATABASE_URL"])?,
        &context,
        &mut history_output,
    )?;
    let history_output = String::from_utf8(history_output)?;
    assert!(history_output.contains("v1 state=deprecated"));
    assert!(history_output.contains("v2 state=current"));
    assert!(history_output.contains("grace_until="));
    assert!(!history_output.contains("postgres://localhost/old"));
    assert!(!history_output.contains("postgres://localhost/new"));

    let purge_args = ["locket", "purge", "DATABASE_URL", "--version", "1", "--force"];
    let mut purge_output = Vec::new();
    run_with_context(Cli::try_parse_from(purge_args)?, &context, &mut purge_output)?;
    assert!(String::from_utf8(purge_output)?.contains("versions=1"));

    let mut history_after_purge = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "history", "DATABASE_URL"])?,
        &context,
        &mut history_after_purge,
    )?;
    let history_after_purge = String::from_utf8(history_after_purge)?;
    assert!(history_after_purge.contains("v1 state=purged"));
    assert!(history_after_purge.contains("v2 state=current"));

    let invalid_purge_args = ["locket", "purge", "DATABASE_URL", "--version", "2", "--force"];
    let mut invalid_purge_output = Vec::new();
    let invalid_purge = run_with_context(
        Cli::try_parse_from(invalid_purge_args)?,
        &context,
        &mut invalid_purge_output,
    );
    assert!(invalid_purge.is_err());

    let mut rm_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "rm", "DATABASE_URL"])?,
        &context,
        &mut rm_output,
    )?;
    let purge_all_args = ["locket", "purge", "DATABASE_URL", "--all-versions", "--force"];
    let mut purge_all_output = Vec::new();
    run_with_context(Cli::try_parse_from(purge_all_args)?, &context, &mut purge_all_output)?;
    assert!(String::from_utf8(purge_all_output)?.contains("versions=1,2"));

    let mut audit_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "audit", "verify"])?,
        &context,
        &mut audit_output,
    )?;
    assert!(String::from_utf8(audit_output)?.contains("verified 7 row(s)"));

    assert_lifecycle_audit_log(&directory)?;
    Ok(())
}

#[test]
fn purge_requires_typed_confirmation_of_full_scope() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    let setup_context = test_context_with_key_store(&directory, Arc::clone(&key_store));
    let set_args = test_secret_write_args("DATABASE_URL");
    crate::set_secret_value(
        &setup_context,
        &set_args,
        "postgres://localhost/old",
        "manual",
        1_000,
    )?;
    let rotate_args = test_rotate_args("DATABASE_URL", Some("24h"));
    let grace_until = crate::grace_until_from_args(rotate_args.grace_ttl.as_deref(), 2_000)?;
    crate::rotate_secret_value(
        &setup_context,
        &rotate_args,
        "postgres://localhost/new",
        2_000,
        grace_until,
    )?;

    let bad_context = test_context_with_key_store_and_confirmation(
        &directory,
        Arc::clone(&key_store),
        "purge dev/user-local/DATABASE_URL/v2\n",
    );
    let mut bad_output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "purge", "DATABASE_URL", "--version", "1"])?,
        &bad_context,
        &mut bad_output,
    );
    assert_error_contains(result, "confirmation did not match");
    let bad_output = String::from_utf8(bad_output)?;
    assert!(bad_output.contains("purge_profile: dev"));
    assert!(bad_output.contains("purge_source: user-local"));
    assert!(bad_output.contains("purge_secret: DATABASE_URL"));
    assert!(bad_output.contains("purge_version_scope: v1"));
    assert!(bad_output.contains("metadata_only: yes"));

    let good_context = test_context_with_key_store_and_confirmation(
        &directory,
        Arc::clone(&key_store),
        "purge dev/user-local/DATABASE_URL/v1\n",
    );
    let mut good_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "purge", "DATABASE_URL", "--version", "1"])?,
        &good_context,
        &mut good_output,
    )?;
    let good_output = String::from_utf8(good_output)?;
    assert!(good_output.contains("purged DATABASE_URL"));
    assert!(good_output.contains("versions=1"));

    Ok(())
}

#[test]
fn purge_force_skips_confirmation_prompt() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut Vec::new(),
    )?;
    let set_args = test_secret_write_args("API_KEY");
    crate::set_secret_value(&context, &set_args, "tok-v1", "manual", 1_000)?;
    let rotate_args = test_rotate_args("API_KEY", Some("24h"));
    let grace = crate::grace_until_from_args(rotate_args.grace_ttl.as_deref(), 2_000)?;
    crate::rotate_secret_value(&context, &rotate_args, "tok-v2", 2_000, grace)?;

    let mut force_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "purge", "API_KEY", "--version", "1", "--force"])?,
        &context,
        &mut force_output,
    )?;
    let force_output = String::from_utf8(force_output)?;
    assert!(force_output.contains("purged API_KEY"));
    assert!(!force_output.contains("type 'purge"));
    Ok(())
}

#[test]
fn purge_already_purged_skips_confirmation_and_writes_no_audit()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    let context = test_context_with_key_store(&directory, Arc::clone(&key_store));
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut Vec::new(),
    )?;
    let set_args = test_secret_write_args("API_KEY");
    crate::set_secret_value(&context, &set_args, "tok-v1", "manual", 1_000)?;
    let rotate_args = test_rotate_args("API_KEY", Some("24h"));
    let grace = crate::grace_until_from_args(rotate_args.grace_ttl.as_deref(), 2_000)?;
    crate::rotate_secret_value(&context, &rotate_args, "tok-v2", 2_000, grace)?;

    run_with_context(
        Cli::try_parse_from(["locket", "purge", "API_KEY", "--version", "1", "--force"])?,
        &context,
        &mut Vec::new(),
    )?;
    let store_pre = crate::open_store(&context)?;
    let count_before: i64 = store_pre.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PURGE'",
        [],
        |row| row.get(0),
    )?;
    drop(store_pre);

    let no_confirm_context = test_context_with_key_store_and_confirmation(
        &directory,
        Arc::clone(&key_store),
        "should-not-be-read\n",
    );
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "purge", "API_KEY", "--version", "1"])?,
        &no_confirm_context,
        &mut output,
    )?;
    let output = String::from_utf8(output)?;
    assert!(output.contains("already purged"));
    let store_post = crate::open_store(&no_confirm_context)?;
    let count_after: i64 = store_post.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PURGE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count_before, count_after, "no-op purge must not write audit");
    Ok(())
}

#[test]
fn history_filters_by_source_state_limit_and_renders_iso_timestamps()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut output,
    )?;

    let user_local = test_secret_write_args("DATABASE_URL");
    crate::set_secret_value(&context, &user_local, "postgres://localhost/u-v1", "manual", 1_000)?;
    let rotate_user = test_rotate_args("DATABASE_URL", Some("24h"));
    let grace_user = crate::grace_until_from_args(rotate_user.grace_ttl.as_deref(), 2_000)?;
    crate::rotate_secret_value(
        &context,
        &rotate_user,
        "postgres://localhost/u-v2",
        2_000,
        grace_user,
    )?;

    let mut machine_local = test_secret_write_args("DATABASE_URL");
    machine_local.source = crate::SourceArg { source: Some(crate::SecretSourceArg::MachineLocal) };
    crate::set_secret_value(
        &context,
        &machine_local,
        "postgres://localhost/m-v1",
        "manual",
        3_000,
    )?;

    let mut all_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "history", "DATABASE_URL"])?,
        &context,
        &mut all_output,
    )?;
    let all_output = String::from_utf8(all_output)?;
    assert!(all_output.contains("history DATABASE_URL profile=dev"));
    assert!(all_output.contains("source=user-local"));
    assert!(all_output.contains("source=machine-local"));
    assert!(all_output.contains("v1 state=deprecated"));
    assert!(all_output.contains("v2 state=current"));
    assert!(all_output.contains("created_at=1000(1970-01-01T00:00:00.000001000Z)"));
    assert!(!all_output.contains("postgres://"));

    let mut user_only = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "history", "DATABASE_URL", "--source", "user-local"])?,
        &context,
        &mut user_only,
    )?;
    let user_only = String::from_utf8(user_only)?;
    assert!(user_only.contains("source=user-local"));
    assert!(!user_only.contains("source=machine-local"));

    let mut current_only = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "history",
            "DATABASE_URL",
            "--source",
            "user-local",
            "--state",
            "current",
        ])?,
        &context,
        &mut current_only,
    )?;
    let current_only = String::from_utf8(current_only)?;
    assert!(current_only.contains("v2 state=current"));
    assert!(!current_only.contains("v1 state=deprecated"));

    let mut limit_one = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "history",
            "DATABASE_URL",
            "--source",
            "user-local",
            "--limit",
            "1",
        ])?,
        &context,
        &mut limit_one,
    )?;
    let limit_one = String::from_utf8(limit_one)?;
    let version_lines = limit_one.matches("\n  v").count();
    assert_eq!(version_lines, 1, "limit=1 should print exactly one version line");

    Ok(())
}

#[test]
fn history_state_filter_prints_no_versions_notice_and_exits_ok()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut output,
    )?;
    let args = test_secret_write_args("API_TOKEN");
    crate::set_secret_value(&context, &args, "tok-v1", "manual", 1_000)?;

    let mut history_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "history", "API_TOKEN", "--state", "purged"])?,
        &context,
        &mut history_output,
    )?;
    let history_output = String::from_utf8(history_output)?;
    assert!(history_output.contains("history: no versions"));
    assert!(!history_output.contains("v1"));
    Ok(())
}

#[test]
fn history_unknown_source_fails_without_listing_other_sources()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut output,
    )?;
    let args = test_secret_write_args("API_TOKEN");
    crate::set_secret_value(&context, &args, "tok-v1", "manual", 1_000)?;

    let mut history_output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "history", "API_TOKEN", "--source", "team-managed"])?,
        &context,
        &mut history_output,
    );
    assert!(result.is_err(), "missing source should error");
    assert_eq!(history_output.len(), 0);
    Ok(())
}

#[test]
fn history_missing_key_errors_with_secret_not_found() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut output,
    )?;
    let mut history_output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "history", "NOPE_TOKEN"])?,
        &context,
        &mut history_output,
    );
    assert_error_contains(result, "secret not found");
    Ok(())
}

#[test]
fn unix_nanos_to_rfc3339_renders_known_timestamps() {
    assert_eq!(crate::unix_nanos_to_rfc3339(0), Some("1970-01-01T00:00:00.000000000Z".to_owned()));
    assert_eq!(
        crate::unix_nanos_to_rfc3339(1_700_000_000_000_000_000),
        Some("2023-11-14T22:13:20.000000000Z".to_owned())
    );
    assert_eq!(crate::unix_nanos_to_rfc3339(-1), None);
}

#[test]
fn optional_formatters_use_dash_for_absent_values() {
    assert_eq!(crate::optional_i64(None), "-");
    assert_eq!(crate::format_optional_unix_nanos(None), "-");
    assert_eq!(crate::format_optional_str(None), "-");
    assert_eq!(crate::format_optional_str(Some("run")), "run");
}

#[test]
fn import_env_encrypts_values_and_refreshes_example() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut output,
    )?;
    std::fs::write(
        directory.path().join(".env"),
        "DATABASE_URL=postgres://localhost/app\nINVALID-NAME=value\nOPENAI_API_KEY='sk_test_sample'\n",
    )?;

    let mut import_output = Vec::new();
    let error = run_with_context(
        Cli::try_parse_from(["locket", "import", ".env"])?,
        &context,
        &mut import_output,
    )
    .err()
    .ok_or("invalid dotenv must fail before writes")?;
    assert!(error.to_string().contains("line 2"));
    assert!(!error.to_string().contains("value"));
    let import_output = String::from_utf8(import_output)?;
    assert!(import_output.contains("imported: 0"));
    assert!(import_output.contains("invalid: 1"));
    let store = crate::open_store(&context)?;
    let resolved = crate::require_project(&context)?;
    let profile = crate::default_profile(&store, &resolved.config)?;
    assert_eq!(
        store.list_secrets_by_profile(resolved.config.project_id.as_str(), &profile.id)?,
        [] as [locket_store::SecretRecord; 0]
    );
    assert!(directory.path().join(".env").exists());
    assert!(!import_output.contains("postgres://localhost/app"));
    std::fs::write(
        directory.path().join(".env"),
        "DATABASE_URL=postgres://localhost/app\nOPENAI_API_KEY='sk_test_sample'\n",
    )?;
    let mut import_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env"])?,
        &context,
        &mut import_output,
    )?;
    let import_output = String::from_utf8(import_output)?;
    assert!(import_output.contains("imported: 2"));
    assert!(import_output.contains("profile: dev"));
    assert!(import_output.contains("source: user-local"));
    assert!(import_output.contains("missing_in_profile: none"));
    assert!(import_output.contains("delete_env: kept"));
    assert!(import_output.contains("metadata_only: yes"));
    assert!(!import_output.contains("postgres://localhost/app"));

    let example = std::fs::read_to_string(directory.path().join(".env.example"))?;
    assert!(example.contains("DATABASE_URL="));
    assert!(example.contains("OPENAI_API_KEY="));
    assert!(!example.contains("postgres://localhost/app"));

    std::fs::write(directory.path().join(".env"), "DATABASE_URL=postgres://localhost/new\n")?;
    let mut duplicate_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env"])?,
        &context,
        &mut duplicate_output,
    )?;
    let duplicate_output = String::from_utf8(duplicate_output)?;
    assert!(duplicate_output.contains("imported: 0"));
    assert!(duplicate_output.contains("skipped: 1"));
    assert!(duplicate_output.contains("skipped_names: DATABASE_URL"));
    assert!(!duplicate_output.contains("postgres://localhost/new"));

    let mut overwrite_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--overwrite"])?,
        &context,
        &mut overwrite_output,
    )?;
    let overwrite_output = String::from_utf8(overwrite_output)?;
    assert!(overwrite_output.contains("overwritten: 1"));
    assert!(!overwrite_output.contains("postgres://localhost/new"));

    let mut reveal_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "get", "DATABASE_URL", "--reveal", "--force"])?,
        &context,
        &mut reveal_output,
    )?;
    assert_eq!(String::from_utf8(reveal_output)?, "postgres://localhost/new\n");
    Ok(())
}

#[test]
fn import_env_targets_named_profile_and_reports_parity() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut output,
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "staging"])?,
        &context,
        &mut Vec::new(),
    )?;
    std::fs::write(directory.path().join(".env"), "API_KEY=sk_test_stagingImport123\n")?;

    let mut import_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--profile", "staging"])?,
        &context,
        &mut import_output,
    )?;

    let import_output = String::from_utf8(import_output)?;
    assert!(import_output.contains("imported: 1"));
    assert!(import_output.contains("profile: staging"));
    assert!(import_output.contains("env_names: 1"));
    assert!(import_output.contains("profile_names: 1"));
    assert!(import_output.contains("missing_in_profile: none"));
    assert!(import_output.contains("extra_in_profile: none"));
    assert!(import_output.contains("delete_env: kept"));
    assert!(!import_output.contains("sk_test_stagingImport123"));

    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let staging = store
        .get_profile_by_name(resolved.config.project_id.as_str(), "staging")?
        .ok_or("staging profile should exist")?;
    let secret = store
        .get_secret_by_source(
            resolved.config.project_id.as_str(),
            &staging.id,
            "API_KEY",
            "user-local",
        )?
        .ok_or("imported secret should exist")?;
    assert_eq!(secret.origin, "imported");
    assert_eq!(secret.current_version, 1);
    let audit_metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'IMPORT'",
        [],
        |row| row.get(0),
    )?;
    assert!(audit_metadata.contains("\"secret_name\":\"API_KEY\""));
    assert!(audit_metadata.contains(&staging.id));
    assert!(!audit_metadata.contains("sk_test_stagingImport123"));
    Ok(())
}

#[test]
fn import_overwrite_to_dangerous_profile_requires_confirmation_before_rotation()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    let context = test_context_with_key_store(&directory, Arc::clone(&key_store));
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut output,
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod"])?,
        &context,
        &mut Vec::new(),
    )?;
    let mark_context =
        test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "prod\n");
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "prod"])?,
        &mark_context,
        &mut Vec::new(),
    )?;
    std::fs::write(directory.path().join(".env"), "API_KEY=sk_test_prodOriginal123\n")?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--profile", "prod"])?,
        &context,
        &mut Vec::new(),
    )?;

    std::fs::write(directory.path().join(".env"), "API_KEY=sk_test_prodRotated123\n")?;
    let mut overwrite_output = Vec::new();
    assert_error_contains(
        run_with_context(
            Cli::try_parse_from(["locket", "import", ".env", "--profile", "prod", "--overwrite"])?,
            &context,
            &mut overwrite_output,
        ),
        "dangerous profile",
    );
    let overwrite_output = String::from_utf8(overwrite_output)?;
    assert!(overwrite_output.contains("dangerous_profile: prod"));
    assert!(!overwrite_output.contains("sk_test_prodRotated123"));

    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let prod = store
        .get_profile_by_name(resolved.config.project_id.as_str(), "prod")?
        .ok_or("prod profile should exist")?;
    let secret = store
        .get_secret_by_source(
            resolved.config.project_id.as_str(),
            &prod.id,
            "API_KEY",
            "user-local",
        )?
        .ok_or("prod import should exist")?;
    assert_eq!(secret.current_version, 1);
    Ok(())
}

#[test]
fn import_with_delete_confirmation_removes_env_and_emits_example()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
            "--profile",
            "dev",
        ])?,
        &context,
        &mut Vec::new(),
    )?;
    let secret_value = "postgres://user:secret@db.example.local/myapp";
    std::fs::write(
        directory.path().join(".env"),
        format!("DATABASE_URL={secret_value}\nAPI_TOKEN=tok_test_abc123\n"),
    )?;

    let confirm_context = context_with_confirmation(&context, "delete .env\n");
    let mut import_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env"])?,
        &confirm_context,
        &mut import_output,
    )?;
    let import_output = String::from_utf8(import_output)?;
    assert!(import_output.contains("imported: 2"), "output: {import_output}");
    assert!(import_output.contains("delete_env: deleted"), "output: {import_output}");
    assert!(!import_output.contains(secret_value), "secret value must not appear in output");
    assert!(!import_output.contains("tok_test_abc123"), "secret value must not appear in output");

    assert!(!directory.path().join(".env").exists(), ".env should be deleted after confirmation");

    let example = std::fs::read_to_string(directory.path().join(".env.example"))?;
    assert!(example.contains("DATABASE_URL="), ".env.example should list DATABASE_URL");
    assert!(example.contains("API_TOKEN="), ".env.example should list API_TOKEN");
    assert!(!example.contains(secret_value), "secret value must not appear in .env.example");
    assert!(!example.contains("tok_test_abc123"), "secret value must not appear in .env.example");

    Ok(())
}

#[test]
fn import_multiline_empty_and_literal_values_roundtrip_without_expansion()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    std::fs::write(
        directory.path().join(".env"),
        "MULTILINE='first\nsecond'\nEMPTY=''\nLITERAL='${HOME}'\n",
    )?;
    let error = run_with_context(
        Cli::try_parse_from(["locket", "import", ".env"])?,
        &context,
        &mut Vec::new(),
    )
    .err()
    .ok_or("expansion must fail by default")?;
    assert!(error.to_string().contains("line 4"));
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--literal"])?,
        &context,
        &mut Vec::new(),
    )?;
    for (name, expected) in
        [("MULTILINE", "first\nsecond\n"), ("EMPTY", "\n"), ("LITERAL", "${HOME}\n")]
    {
        let mut output = Vec::new();
        run_with_context(
            Cli::try_parse_from(["locket", "get", name, "--reveal", "--force"])?,
            &context,
            &mut output,
        )?;
        assert_eq!(String::from_utf8(output)?, expected);
    }
    Ok(())
}

#[test]
fn import_rolls_back_all_values_when_a_later_write_fails() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let store = crate::open_store(&context)?;
    store.connection().execute_batch("CREATE TRIGGER reject_second_import BEFORE INSERT ON secrets WHEN NEW.name = 'SECOND' BEGIN SELECT RAISE(ABORT, 'fixture rejection'); END;")?;
    std::fs::write(directory.path().join(".env"), "FIRST=one\nSECOND=two\n")?;
    assert!(
        run_with_context(
            Cli::try_parse_from(["locket", "import", ".env"])?,
            &context,
            &mut Vec::new()
        )
        .is_err()
    );
    let resolved = crate::require_project(&context)?;
    let profile = crate::default_profile(&store, &resolved.config)?;
    assert_eq!(
        store.list_secrets_by_profile(resolved.config.project_id.as_str(), &profile.id)?,
        [] as [locket_store::SecretRecord; 0]
    );
    let rows: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action='IMPORT'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(rows, 0);
    assert!(directory.path().join(".env").exists());
    Ok(())
}

#[test]
fn import_never_deletes_skipped_plaintext_values() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    let context =
        test_context_with_key_store_and_confirmation(&directory, key_store, "delete .env");
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    crate::set_secret_value(&context, &test_secret_write_args("EXISTS"), "old", "manual", 1000)?;
    std::fs::write(directory.path().join(".env"), "EXISTS=new\n")?;
    let mut output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "import", ".env"])?, &context, &mut output)?;
    assert!(directory.path().join(".env").exists());
    assert!(String::from_utf8(output)?.contains("delete_env: kept"));
    Ok(())
}

fn run_env_json(
    context: &RuntimeContext,
    args: &[&str],
    canaries: &[&str],
) -> Result<(u8, serde_json::Value), Box<dyn std::error::Error>> {
    let (code, output) = run_env_command(context, args, canaries)?;
    Ok((code, serde_json::from_str(&output)?))
}

fn run_env_command(
    context: &RuntimeContext,
    args: &[&str],
    canaries: &[&str],
) -> Result<(u8, String), Box<dyn std::error::Error>> {
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?,
        context,
        &mut output,
    );
    let output = String::from_utf8(output)?;
    for canary in canaries {
        assert!(!output.contains(canary));
        assert!(!result.as_ref().is_err_and(|error| error.to_string().contains(canary)));
    }
    Ok((result?, output))
}

#[cfg(unix)]
#[test]
fn import_archive_keeps_a_nested_path_and_puts_it_back_after_a_failed_success_row()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt as _;

    let mode = |path: &Path| fs::metadata(path).map(|meta| meta.permissions().mode() & 0o777);
    let project = tempdir()?;
    let context = test_context(&project);
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    let outside = tempdir()?;
    let archive = outside.path().join("backups");
    let archive_arg = archive.to_str().ok_or("archive path must be UTF-8")?;
    let web = project.path().join("apps/web");
    fs::create_dir_all(&web)?;
    let source = web.join(".env");
    crate::commands::secrets::import::archive_test_seam::set_stamp("20261128-231502");
    let args = ["import", "apps/web/.env", "--archive", archive_arg, "--overwrite", "--json"];

    let canary = "nested-archive-fixture";
    let contents = format!("TOKEN={canary}\n");
    fs::write(&source, &contents)?;
    let (code, report) = run_env_json(&context, &args, &[canary])?;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["delete_env"], "archived", "{report}");
    let run = archive.canonicalize()?.join("20261128-231502");
    let copy = run.join("apps/web/.env");
    assert_eq!(report["archived_to"], copy.display().to_string(), "{report}");
    assert_eq!(fs::read(&copy)?, contents.as_bytes());
    assert_eq!(mode(&copy)?, 0o600);
    for directory in [&archive, &run, &run.join("apps"), &run.join("apps/web")] {
        assert_eq!(mode(directory)?, 0o700, "{}", directory.display());
    }
    let rows = env_archive_metadata(&context)?;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert!(rows.iter().all(|row| row["archive_path"] == copy.display().to_string()), "{rows:?}");
    assert!(rows.iter().all(|row| row["source_file"] == ".env"), "{rows:?}");

    // A failed SUCCESS row puts the nested file back and leaves no directory.
    let canary = "nested-restore-fixture";
    let contents = format!("TOKEN={canary}\n");
    fs::write(&source, &contents)?;
    locket_store::Store::open(&context.store_path)?.connection().execute_batch(
        "CREATE TRIGGER fail_env_archive_success BEFORE INSERT ON audit_log
         WHEN NEW.action = 'ENV_ARCHIVE' AND NEW.status = 'SUCCESS'
         BEGIN SELECT RAISE(ABORT, 'fixture archive success failure'); END;",
    )?;
    let (code, report) = run_env_json(&context, &args, &[canary])?;
    assert_ne!(code, 0, "{report}");
    assert_eq!(fs::read(&source)?, contents.as_bytes(), "the nested source was not put back");
    let archive_error = report["archive_error"].as_str().unwrap_or_default();
    assert!(archive_error.contains("back in place"), "{report}");
    let runs = fs::read_dir(archive.canonicalize()?)?
        .map(|entry| entry.map(|entry| entry.file_name()))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(runs, ["20261128-231502"], "the failed run left a directory");
    Ok(())
}

#[test]
fn import_archive_preserves_bytes_and_creates_distinct_private_backups()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    let outside = tempdir()?;
    let archive = outside.path().join("backups");
    let archive_arg = archive.to_str().ok_or("archive path must be UTF-8")?;
    let source = project.path().join(".env");
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;

    for value in ["first-archive-fixture", "second-archive-fixture"] {
        let contents = format!("# preserve comments and line endings\r\nTOKEN='{value}'\r\n");
        fs::write(&source, &contents)?;
        let (code, report) = run_env_json(
            &context,
            &["import", ".env", "--archive", archive_arg, "--overwrite", "--json"],
            &[value],
        )?;
        assert_eq!(code, 0);
        assert_eq!(report["delete_env"], "archived");
        let archived = Path::new(report["archived_to"].as_str().ok_or("missing archive path")?);
        // `<archive>/<YYYYMMDD-HHMMSS>[-N]/.env`: a run in the same second gets `-2`.
        let run = archived.parent().ok_or("archive run directory")?;
        assert_eq!(run.parent(), Some(archive.canonicalize()?.as_path()));
        assert_eq!(archived.file_name(), Some(std::ffi::OsStr::new(".env")));
        assert_eq!(fs::read(archived)?, contents.as_bytes());
        assert!(!source.exists());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            assert_eq!(fs::metadata(archived)?.permissions().mode() & 0o777, 0o600);
            assert_eq!(fs::metadata(&archive)?.permissions().mode() & 0o777, 0o700);
        }
    }
    let backups = fs::read_dir(&archive)?
        .map(|entry| fs::read_to_string(entry?.path().join(".env")))
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(backups.len(), 2);
    assert!(backups.iter().any(|contents| contents.contains("first-archive-fixture")));
    Ok(())
}

#[test]
fn import_archive_dry_run_leaves_source_and_destination_untouched()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    let source = project.path().join(".env");
    let contents = "TOKEN=dry-run-archive-fixture\n";
    fs::write(&source, contents)?;
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let args = ["import", ".env", "--archive", "new/backups", "--dry-run"];
    let mut output = Vec::new();
    assert_eq!(
        run_with_context(
            Cli::try_parse_from(std::iter::once("locket").chain(args))?,
            &context,
            &mut output
        )?,
        0
    );
    let output = String::from_utf8(output)?;
    assert!(output.contains("delete_env: would-archive"));
    assert!(!output.contains("dry-run-archive-fixture"));

    let mut json_args = args.to_vec();
    json_args.push("--json");
    let (code, report) = run_env_json(&context, &json_args, &["dry-run-archive-fixture"])?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "would-archive");
    let archive_directory = context.cwd.join("new").join("backups");
    assert_eq!(report["archive_directory"], archive_directory.display().to_string());
    assert!(report.get("archived_to").is_none());
    assert_eq!(fs::read_to_string(source)?, contents);
    assert!(!project.path().join("new").exists());
    assert!(
        Cli::try_parse_from(["locket", "import", ".env", "--archive", "backups", "--keep"])
            .is_err()
    );
    Ok(())
}

#[test]
#[allow(
    clippy::too_many_lines,
    reason = "One consumer fixture covers preview, refusal and override"
)]
fn import_archive_warns_about_file_consumers_in_preview_and_execution()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempdir()?;
    let root = workspace.path().join("project");
    let web = root.join("apps/web");
    let archive = workspace.path().join("backups");
    let archive_arg = archive.to_str().ok_or("archive path must be UTF-8")?;
    fs::create_dir_all(&web)?;
    run_git(&root, &["init", "-q"])?;
    let context = RuntimeContext { cwd: web.clone(), ..test_context(&workspace) };
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    let canaries = ["dotenv-value-fixture", "compose-value-fixture", "script-value-fixture"];
    let source = web.join(".env");
    fs::write(&source, format!("TOKEN={}\n", canaries[0]))?;
    fs::write(
        root.join("docker-compose.yml"),
        "services:\n  web:\n    env_file:\n      - path: './apps/web/.env' # compose-value-fixture\n",
    )?;
    fs::write(
        root.join("docker-compose.dev.yml"),
        "services:\n  web:\n    env_file: [./apps/web/.env.other, ./apps/web/../web/.env]\n",
    )?;
    fs::write(
        root.join("apps/compose.override.YAML"),
        "services:\n  web:\n    env_file:\n    - ./web/.env # keep the literal\n",
    )?;
    fs::write(web.join("compose.yml"), "services: {app: {image: '${TOKEN}'}}\n")?;
    fs::write(
        workspace.path().join("docker-compose.outside.yaml"),
        "services:\n  web:\n    env_file: ./project/apps/web/.env\n",
    )?;
    fs::write(
        root.join("compose.unrelated.yml"),
        "services:\n  web:\n    # env_file: ./apps/web/.env\n    env_file:\n      - ./apps/web/.env.other\n      - path: ./apps/web/.env.example\n      - ./apps/web/.env.local\n    command: |\n      env_file: ./apps/web/.env\n",
    )?;
    fs::write(
        root.join("package.json"),
        serde_json::to_vec(&serde_json::json!({
            "scripts": {
                "dev": "node --env-file ./apps/web/.env app.js # script-value-fixture",
                "dotenv": "dotenv -e './apps/web/.env' -- node app.js",
                "example": "node --env-file=./apps/web/.env.example app.js",
                "comment": "node app.js # --env-file=./apps/web/.env",
                "inline": "node -e 'console.log(\"node --env-file=./apps/web/.env\")'"
            }
        }))?,
    )?;
    fs::write(
        web.join("package.json"),
        serde_json::to_vec(&serde_json::json!({
            "scripts": {
                "start": "node --env-file=.env app.js",
                "envcmd": "env-cmd -f ./.env node app.js",
                "unrelated": "node --env-file=.env.local app.js"
            }
        }))?,
    )?;
    let args = ["import", ".env", "--archive", archive_arg];
    let categories = [
        "apps/compose.override.YAML",
        "apps/web/compose.yml",
        "apps/web/package.json script \"envcmd\"",
        "apps/web/package.json script \"start\"",
        "docker-compose.dev.yml",
        "docker-compose.yml",
        "package.json script \"dev\"",
        "package.json script \"dotenv\"",
    ];
    let mut preview = args.to_vec();
    preview.push("--dry-run");
    let (code, output) = run_env_command(&context, &preview, &canaries)?;
    assert_eq!(code, 0);
    let text_warnings = output
        .lines()
        .filter_map(|line| line.strip_prefix("archive_warning: "))
        .collect::<Vec<_>>();
    assert_eq!(text_warnings.len(), categories.len());
    for category in categories {
        assert!(text_warnings.iter().any(|warning| warning.starts_with(category)));
    }
    assert!(text_warnings.contains(
        &"docker-compose.yml references .env in Docker Compose env_file; replace with environment: pass-through or mark required: false"
    ));
    assert!(text_warnings.contains(
        &"apps/web/compose.yml interpolates TOKEN from .env through Docker Compose; run via `locket compose run --policy <name> -- ...`"
    ));
    preview.push("--json");
    let (code, report) = run_env_json(&context, &preview, &canaries)?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "kept");
    assert_eq!(report["archive_consumer_warnings"], serde_json::json!(text_warnings));
    assert_eq!(
        report["archive_blocked_reason"]
            .as_str()
            .map(|reason| reason.starts_with("archive warnings: ")),
        Some(true)
    );
    assert!(source.is_file());
    assert!(!archive.exists());

    // The warnings block the move until the user archives despite them.
    let (code, report) =
        run_env_json(&context, &[args.as_slice(), &["--json"]].concat(), &canaries)?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "kept");
    assert!(source.is_file());
    let despite = ["--archive-if-matching", "--archive-despite-consumers", "--json"];
    let (code, report) = run_env_json(&context, &[args.as_slice(), &despite].concat(), &canaries)?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "archived");
    assert_eq!(report["archive_despite_consumers"], true);
    assert_eq!(report["archive_consumer_warnings"], serde_json::json!(text_warnings));
    assert!(!source.exists());
    Ok(())
}

fn env_archive_metadata(
    context: &RuntimeContext,
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let store = locket_store::Store::open(&context.store_path)?;
    let mut statement = store.connection().prepare(
        "SELECT metadata_json FROM audit_log WHERE action = 'ENV_ARCHIVE' ORDER BY sequence",
    )?;
    let rows =
        statement.query_map([], |row| row.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows.iter().map(|row| serde_json::from_str(row)).collect::<Result<_, _>>()?)
}

/// `locket run` reads a policy's `{ file = ".env" }` source at run time, so a
/// plain `import --archive` keeps the file with a blocking warning naming the
/// policy, in a dry run and a real run.
#[test]
fn plain_import_archive_keeps_a_file_a_policy_reads_as_an_external_source()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    let config = project.path().join(crate::LOCKET_TOML);
    let existing = fs::read_to_string(&config)?;
    fs::write(
        &config,
        format!(
            "{existing}\n[commands.dev]\nargv = [\"make\", \"dev\"]\noptional_secrets = [\"TOKEN\"]\nexternal_env_sources = [{{ file = \".env\" }}]\n"
        ),
    )?;
    let canary = "policy-source-fixture";
    let source = project.path().join(".env");
    fs::write(&source, format!("TOKEN={canary}\n"))?;
    for options in [&["--dry-run"][..], &[][..]] {
        let mut args = vec!["import", ".env", "--archive", "backups", "--json"];
        args.extend_from_slice(options);
        let (code, report) = run_env_json(&context, &args, &[canary])?;
        assert_eq!(code, 0, "{report}");
        assert_eq!(report["delete_env"], "kept", "{report}");
        let warnings = report["archive_consumer_warnings"].as_array().ok_or("warnings")?;
        assert!(
            warnings.iter().any(|warning| warning.as_str().is_some_and(|warning| warning
                .starts_with("locket.toml policy dev reads .env through external_env_sources"))),
            "{report}"
        );
        assert!(source.is_file());
        assert!(!project.path().join("backups").exists());
    }
    Ok(())
}

#[test]
fn plain_import_archive_refuses_unignored_consumers_before_the_move()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    let canary = "consumer-block-fixture";
    let contents = format!("TOKEN={canary}\n");
    let source = project.path().join(".env");
    let backups = project.path().join("backups");
    fs::write(project.path().join("Makefile"), "include .env\nstart:\n\t@true\n")?;
    let warning = "Makefile includes .env in Makefile";

    // A plain `--archive` is refused in both modes, with the warning and both ways out.
    fs::write(&source, &contents)?;
    for options in [&["--dry-run"][..], &[][..], &["--archive-if-matching", "--dry-run"][..]] {
        let mut args = vec!["import", ".env", "--archive", "backups", "--json"];
        args.extend_from_slice(options);
        let (code, report) = run_env_json(&context, &args, &[canary])?;
        assert_eq!(code, 0, "{report}");
        assert_eq!(report["delete_env"], "kept", "{report}");
        assert_eq!(report["archive_consumer_warnings"], serde_json::json!([warning]));
        let reason = report["archive_blocked_reason"].as_str().ok_or("missing blocked reason")?;
        assert!(reason.contains(warning), "{reason}");
        assert!(reason.contains("`[import] ignore_warnings`"), "{reason}");
        assert!(reason.contains("--archive-despite-consumers"), "{reason}");
        assert!(report.get("archived_to").is_none());
        assert!(fs::read(&source)?.as_slice().eq(contents.as_bytes()), "source changed");
        assert!(!backups.exists());
    }
    let (code, output) = run_env_command(
        &context,
        &["import", ".env", "--archive", "backups", "--archive-if-matching"],
        &[canary],
    )?;
    assert_eq!(code, 0);
    assert!(output.contains("delete_env: kept\n"), "{output}");
    assert!(output.contains(&format!("archive_warning: {warning}\n")), "{output}");
    assert!(output.contains("archive_blocked: archive warnings: "), "{output}");
    assert!(source.is_file());
    assert!(env_archive_metadata(&context)?.is_empty(), "a refused archive writes no row");

    // The explicit flag archives knowingly, and both rows record it.
    let args = [
        "import",
        ".env",
        "--archive",
        "backups",
        "--archive-if-matching",
        "--archive-despite-consumers",
        "--json",
    ];
    let mut preview = args.to_vec();
    preview.push("--dry-run");
    let (code, report) = run_env_json(&context, &preview, &[canary])?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "would-archive", "{report}");
    assert_eq!(report["archive_despite_consumers"], true);
    let (code, report) = run_env_json(&context, &args, &[canary])?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "archived", "{report}");
    assert_eq!(report["archive_despite_consumers"], true);
    assert!(!source.exists());
    let rows = env_archive_metadata(&context)?;
    assert_eq!(rows.len(), 2, "{rows:?}");
    for row in &rows {
        assert_eq!(row["archive_despite_consumers"], true, "{row}");
    }

    // A reviewed warning listed under `[import] ignore_warnings` no longer blocks.
    fs::write(&source, &contents)?;
    let config = project.path().join(crate::LOCKET_TOML);
    let existing = fs::read_to_string(&config)?;
    fs::write(&config, format!("{existing}\n[import]\nignore_warnings = [\"Makefile\"]\n"))?;
    let (code, report) = run_env_json(
        &context,
        &["import", ".env", "--archive", "backups", "--archive-if-matching", "--json"],
        &[canary],
    )?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "archived", "{report}");
    assert!(report.get("archive_consumer_warnings").is_none());
    assert!(report.get("archive_despite_consumers").is_none());
    assert!(!source.exists());
    let rows = env_archive_metadata(&context)?;
    assert_eq!(rows.len(), 4, "{rows:?}");
    assert!(rows[2..].iter().all(|row| row.get("archive_despite_consumers").is_none()));
    Ok(())
}

#[test]
fn plain_import_archive_reports_advisory_loaders_without_blocking()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    let canary = "advisory-loader-fixture";
    let contents = format!("TOKEN={canary}\n");
    let source = project.path().join(".env");
    fs::write(&source, &contents)?;
    fs::write(project.path().join("package.json"), r#"{"dependencies":{"dotenv":"^16.4.0"}}"#)?;
    fs::create_dir(project.path().join("scripts"))?;
    fs::write(project.path().join("scripts/seed.mjs"), "import 'dotenv/config';\n")?;
    let dependency = "package.json depends on dotenv;";
    let loader = "scripts/seed.mjs loads .env;";

    let (code, output) = run_env_command(
        &context,
        &["import", ".env", "--archive", "backups", "--dry-run"],
        &[canary],
    )?;
    assert_eq!(code, 0);
    assert!(output.contains("delete_env: would-archive\n"), "{output}");
    assert!(output.contains(&format!("archive_advisory: {dependency}")), "{output}");
    assert!(output.contains(&format!("archive_advisory: {loader}")), "{output}");
    assert!(!output.contains("archive_warning: "), "{output}");
    let (code, report) =
        run_env_json(&context, &["import", ".env", "--archive", "backups", "--json"], &[canary])?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "archived", "{report}");
    assert!(report.get("archive_consumer_warnings").is_none(), "{report}");
    assert!(report.get("archive_blocked_reason").is_none(), "{report}");
    assert!(report.get("archive_despite_consumers").is_none(), "{report}");
    let advisory = report["archive_advisory_warnings"].as_array().ok_or("advisory notes")?;
    assert_eq!(advisory.len(), 2, "{report}");
    assert!(advisory.iter().any(|note| note.as_str().is_some_and(|n| n.starts_with(dependency))));
    assert!(advisory.iter().any(|note| note.as_str().is_some_and(|n| n.starts_with(loader))));
    let summary = report["archive_advisory_summary"].as_array().ok_or("advisory summary")?;
    let kinds = summary.iter().map(|entry| entry["kind"].as_str()).collect::<Vec<_>>();
    assert_eq!(kinds, [Some("dotenv_dependency"), Some("loader")], "{report}");
    assert!(summary.iter().all(|entry| entry["count"] == 1), "{report}");
    assert!(!source.exists());
    let rows = env_archive_metadata(&context)?;
    assert!(rows.iter().all(|row| row.get("archive_despite_consumers").is_none()), "{rows:?}");

    // A Compose `env_file` still needs the file and blocks the archive.
    fs::write(&source, &contents)?;
    fs::write(project.path().join("compose.yaml"), "services:\n  app:\n    env_file: .env\n")?;
    let (code, report) = run_env_json(
        &context,
        &["import", ".env", "--archive", "backups", "--archive-if-matching", "--json"],
        &[canary],
    )?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "kept", "{report}");
    let reason = report["archive_blocked_reason"].as_str().ok_or("missing blocked reason")?;
    assert!(reason.contains("compose.yaml references .env in Docker Compose env_file"), "{reason}");
    assert!(!reason.contains(dependency), "{reason}");
    assert_eq!(report["archive_advisory_warnings"].as_array().map(Vec::len), Some(2));
    assert!(source.is_file());
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_archive_ignores_symlinked_and_oversize_consumers_at_git_boundaries()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let root = tempdir()?;
    let workspace = root.path().join("worktree");
    let app = workspace.join("app");
    fs::create_dir_all(&app)?;
    // A Git worktree's marker is a file, not a directory.
    fs::write(workspace.join(".git"), "gitdir: elsewhere\n")?;
    let context = test_context(&root);
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    fs::write(app.join(".env"), "TOKEN=boundary-value-fixture\n")?;
    fs::write(root.path().join("compose.yml"), "env_file: ./worktree/app/.env\n")?;
    fs::write(workspace.join("other-compose.yml"), "env_file: ./app/.env\n")?;
    fs::write(workspace.join("manifest.json"), r#"{"scripts":{"start":"node --env-file=.env"}}"#)?;
    symlink(workspace.join("other-compose.yml"), app.join("compose.yml"))?;
    symlink(workspace.join("manifest.json"), app.join("package.json"))?;
    let oversized = fs::File::create(app.join("compose.extra.yml"))?;
    oversized.set_len(256 * 1024 + 1)?;
    let args = ["import", "worktree/app/.env", "--archive", "backups", "--dry-run", "--json"];
    for git_directory in [false, true] {
        if git_directory {
            fs::remove_file(workspace.join(".git"))?;
            fs::create_dir(workspace.join(".git"))?;
        }
        let (code, report) = run_env_json(&context, &args, &["boundary-value-fixture"])?;
        assert_eq!(code, 0);
        assert_eq!(report["delete_env"], "would-archive");
        assert!(report.get("archive_consumer_warnings").is_none());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_archive_warns_about_make_and_one_hop_script_consumers()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::symlink;

    let workspace = tempdir()?;
    let root = workspace.path();
    let app = root.join("apps/web");
    let scripts = app.join("scripts");
    fs::create_dir_all(&scripts)?;
    run_git(root, &["init", "-q"])?;
    let context = RuntimeContext { cwd: app.clone(), ..test_context(&workspace) };
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    let canaries = ["source-value-fixture", "recipe-value-fixture", "shell-value-fixture"];
    fs::write(app.join(".env"), format!("TOKEN={}\n", canaries[0]))?;
    fs::write(
        root.join("Makefile"),
        "include apps/web/.env\nstart:\n\tnode --env-file=apps/web/.env app.js # recipe-value-fixture\n",
    )?;
    fs::write(app.join("makefile"), "-include .env\nstart:\n\tcp -n .env.example .env\n")?;
    fs::write(app.join("GNUmakefile"), "sinclude .env\nstart:\n\tdotenv -e .env -- node app.js\n")?;
    fs::write(
        app.join("package.json"),
        serde_json::to_vec(&serde_json::json!({
            "scripts": {
                "copy": "cp .env.example .env",
                "dev": "./scripts/dev.sh",
                "move": "sh scripts/move.sh",
                "install-env": "bash ./scripts/install.sh",
                "indirect": "./scripts/indirect.sh",
                "skip-link": "sh scripts/link.sh",
                "skip-link-dir": "sh linked-scripts/dev.sh",
                "skip-large": "sh scripts/large.sh"
            }
        }))?,
    )?;
    fs::write(
        scripts.join("dev.sh"),
        "#!/bin/sh\nENV_FILE=\".env\"\ncp -n .env.example \"$ENV_FILE\" # shell-value-fixture\n",
    )?;
    fs::write(scripts.join("move.sh"), "mv .env.example .env\n")?;
    fs::write(
        scripts.join("install.sh"),
        "ROOT_DIR=$(pwd)\nENV_FILE=\"$ROOT_DIR/.env\"\ninstall .env.example \"$ENV_FILE\"\n",
    )?;
    fs::write(scripts.join("indirect.sh"), "sh scripts/dev.sh\n")?;
    symlink("dev.sh", scripts.join("link.sh"))?;
    symlink("scripts", app.join("linked-scripts"))?;
    fs::write(scripts.join("large.sh"), "cp .env.example .env\n")?;
    fs::OpenOptions::new().write(true).open(scripts.join("large.sh"))?.set_len(64 * 1024 + 1)?;
    symlink("apps/web", root.join("web-alias"))?;
    let (code, report) = run_env_json(
        &context,
        &["import", "../../web-alias/.env", "--archive", "backups", "--dry-run", "--json"],
        &canaries,
    )?;
    assert_eq!(code, 0);
    assert_eq!(
        report["archive_consumer_warnings"],
        serde_json::json!([
            "Makefile includes .env in Makefile",
            "Makefile recipe may still read .env",
            "apps/web/GNUmakefile includes .env in Makefile",
            "apps/web/GNUmakefile recipe may still read .env",
            "apps/web/makefile includes .env in Makefile",
            "apps/web/makefile recipe may recreate .env",
            "apps/web/package.json script \"copy\" may recreate .env",
            "apps/web/scripts/dev.sh (invoked by apps/web/package.json script \"dev\") may recreate .env",
            "apps/web/scripts/install.sh (invoked by apps/web/package.json script \"install-env\") may recreate .env",
            "apps/web/scripts/move.sh (invoked by apps/web/package.json script \"move\") may recreate .env"
        ])
    );
    Ok(())
}

#[test]
fn import_archive_warns_on_subfolder_compose_manifest_loaders_and_bash_dev_script()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempdir()?;
    let root = workspace.path().join("repo");
    fs::create_dir_all(root.join(".git"))?;
    fs::create_dir_all(root.join("deploy"))?;
    fs::create_dir_all(root.join("scripts"))?;
    let context = RuntimeContext { cwd: root.clone(), ..test_context(&workspace) };
    run_env_command(&context, &["init", "--name", "repo", "--no-device", "--no-passkey"], &[])?;
    let canary = "subfolder-consumer-secret-fixture";
    fs::write(root.join(".env"), format!("API_KEY={canary}\n"))?;
    fs::write(root.join("deploy/compose.yaml"), "services:\n  api:\n    env_file: ../.env\n")?;
    fs::write(
        root.join("scripts/dev.sh"),
        concat!(
            "#!/usr/bin/env bash\n",
            "SCRIPT_DIR=\"$(cd \"$(dirname \"${BASH_SOURCE[0]}\")\" && pwd)\"\n",
            "PROJECT_ROOT=\"$(dirname \"$SCRIPT_DIR\")\"\n",
            "ENV_FILE=\"$PROJECT_ROOT/.env\"\n",
            "ensure_env() {\n",
            "  cp \"$PROJECT_ROOT/.env.example\" \"$ENV_FILE\"\n",
            "}\n",
        ),
    )?;
    fs::write(
        root.join("package.json"),
        serde_json::json!({
            "scripts": { "dev:docker": "./scripts/dev.sh start" },
            "dependencies": { "dotenv": "^17.4.2" }
        })
        .to_string(),
    )?;
    fs::write(
        root.join("Cargo.toml"),
        "[package]\nname = \"repo\"\n[dependencies]\ndotenvy = \"0.15\"\n",
    )?;
    let backup = workspace.path().join("backups");
    let args = [
        "import",
        ".env",
        "--archive",
        backup.to_str().ok_or("non-utf8 backup")?,
        "--dry-run",
        "--json",
    ];
    let (code, report) = run_env_json(&context, &args, &[canary])?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "kept");
    assert!(report["archive_blocked_reason"].is_string(), "{report}");
    let warnings = report["archive_consumer_warnings"]
        .as_array()
        .ok_or("missing consumer warnings")?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    assert!(
        warnings.iter().any(|w| w.starts_with("deploy/compose.yaml references .env")),
        "{warnings:?}"
    );
    assert!(
        warnings.iter().any(|w| w.contains(
            "scripts/dev.sh (invoked by package.json script \"dev:docker\") may recreate .env"
        )),
        "{warnings:?}"
    );
    // Dependency-only notes are advisory: listed apart, never in the blocked reason.
    let advisory = report["archive_advisory_warnings"]
        .as_array()
        .ok_or("missing advisory warnings")?
        .iter()
        .filter_map(serde_json::Value::as_str)
        .collect::<Vec<_>>();
    for prefix in ["package.json depends on dotenv;", "Cargo.toml depends on dotenvy;"] {
        assert!(advisory.iter().any(|w| w.starts_with(prefix)), "{advisory:?}");
        assert!(!warnings.iter().any(|w| w.starts_with(prefix)), "{warnings:?}");
    }
    let reason = report["archive_blocked_reason"].as_str().unwrap_or_default();
    assert!(!reason.contains("depends on"), "{reason}");
    Ok(())
}

#[test]
fn import_archive_only_checks_the_source_directory_outside_the_project()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempdir()?;
    let root = workspace.path().join("project");
    let outside = workspace.path().join("other");
    let source = outside.join(".env");
    fs::create_dir(&root)?;
    fs::create_dir(&outside)?;
    let context = RuntimeContext { cwd: root.clone(), ..test_context(&workspace) };
    run_env_command(&context, &["init", "--name", "consumer", "--no-device", "--no-passkey"], &[])?;
    fs::write(&source, "TOKEN=outside-value-fixture\n")?;
    fs::write(workspace.path().join("compose.yml"), "env_file: ./other/.env\n")?;
    fs::write(root.join("compose.yml"), "env_file: ../other/.env\n")?;
    fs::write(outside.join("compose.override.yaml"), "services: {app: {image: '${TOKEN}'}}\n")?;
    let args = [
        "import",
        "../other/.env",
        "--project",
        "consumer",
        "--archive",
        "backups",
        "--dry-run",
        "--json",
    ];
    let (code, report) = run_env_json(&context, &args, &["outside-value-fixture"])?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "kept");
    assert_eq!(
        report["archive_consumer_warnings"],
        serde_json::json!([
            "../other/compose.override.yaml interpolates TOKEN from .env through Docker Compose; run via `locket compose run --policy <name> -- ...`"
        ])
    );
    Ok(())
}

#[test]
fn import_archive_keeps_source_when_keys_are_skipped_or_filtered()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    crate::set_secret_value(
        &context,
        &test_secret_write_args("TOKEN"),
        "vault-archive-fixture",
        "manual",
        1000,
    )?;
    let source = project.path().join(".env");
    let contents = "TOKEN=skipped-archive-fixture\nNEW=imported-archive-fixture\n";
    fs::write(&source, contents)?;

    let canaries = ["skipped-archive-fixture", "imported-archive-fixture", "vault-archive-fixture"];
    let skipped = "skipped keys exist; pass --archive-if-matching to verify skipped values against the vault and archive, or --overwrite to replace them";
    let filtered = "filtered keys exist; archive requires importing all keys in the file";
    for (options, reason) in [
        (&["--dry-run"][..], skipped),
        (&["--dry-run", "--only", "TOKEN", "--archive-if-matching"][..], filtered),
        (&["--exclude", "TOKEN", "--overwrite"][..], filtered),
        (&[][..], skipped),
    ] {
        let mut args = vec!["import", ".env", "--archive", "backups"];
        args.extend_from_slice(options);
        let (code, output) = run_env_command(&context, &args, &canaries)?;
        assert_eq!(code, 0);
        assert!(output.contains(&format!("delete_env: kept\narchive_blocked: {reason}\n")));
        assert!(!output.contains("would-archive"));

        args.push("--json");
        let (code, report) = run_env_json(&context, &args, &canaries)?;
        assert_eq!(code, 0);
        assert_eq!(report["delete_env"], "kept");
        assert_eq!(report["archive_blocked_reason"], reason);
        assert!(report.get("archived_to").is_none());
        assert!(report.get("mismatched_names").is_none());
        assert!(report.get("verified_matching").is_none());
        assert!(fs::read(&source)?.as_slice().eq(contents.as_bytes()), "source changed");
        assert!(!project.path().join("backups").exists());
    }
    Ok(())
}

#[test]
fn import_archive_keeps_empty_source() -> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let source = project.path().join(".env");
    fs::write(&source, "# no entries\n")?;

    for options in [&["--dry-run"][..], &[][..]] {
        let mut args = vec!["import", ".env", "--archive", "backups", "--json"];
        args.extend_from_slice(options);
        let (code, report) = run_env_json(&context, &args, &[])?;
        assert_eq!(code, 0);
        assert_eq!(report["delete_env"], "kept");
        assert_eq!(report["archive_blocked_reason"], "no keys to import");
        assert!(report.get("archived_to").is_none());
        assert!(source.is_file());
        assert!(!project.path().join("backups").exists());
    }
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn import_archive_if_matching_previews_and_archives_an_already_imported_file()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let outside = tempdir()?;
    let context = test_context(&project);
    let archive = outside.path().join("backups");
    let archive_arg = archive.to_str().ok_or("archive path must be UTF-8")?;
    let source = project.path().join(".env");
    let canaries = ["archive-match-token-fixture", "archive-match-zeta-fixture"];
    let contents = format!(
        "# preserve comment and line endings\r\nZETA=\"{}\"\r\nTOKEN='{}'\r\n",
        canaries[1], canaries[0]
    );
    fs::write(&source, &contents)?;
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    assert_eq!(run_env_json(&context, &["import", ".env", "--keep", "--json"], &canaries)?.0, 0);
    crate::set_secret_value(
        &context,
        &test_secret_write_args_for_source("TOKEN", crate::SecretSourceArg::MachineLocal),
        canaries[0],
        "manual",
        1000,
    )?;

    // A missing endpoint still allows direct key access on Unix.
    #[cfg(unix)]
    let context = RuntimeContext { agent_data_dir: Some(outside.path().join("agent")), ..context };
    let args = [
        "import",
        ".env",
        "--source",
        "user-local",
        "--archive",
        archive_arg,
        "--archive-if-matching",
    ];
    let mut preview = args.to_vec();
    preview.extend(["--dry-run", "--json"]);
    let no_key =
        RuntimeContext { key_store: Arc::new(UnavailableMasterKeyStore), ..context.clone() };
    let (code, report) = run_env_json(&no_key, &preview, &canaries)?;
    assert_eq!(code, 72);
    assert_eq!(report["error"]["code"], "UnlockRequired");
    assert_eq!(
        report["error"]["message"],
        "unlock the project vault with `locket unlock` before verifying skipped values against the vault"
    );
    let (code, report) = run_env_json(&context, &preview, &canaries)?;
    assert_eq!(code, 0);
    assert_eq!(report["skipped"], 2);
    assert_eq!(report["verified_matching"], 2);
    assert_eq!(report["verified_matching_names"], serde_json::json!(["TOKEN", "ZETA"]));
    assert_eq!(report["delete_env"], "would-archive");
    assert!(
        report["archive_scope_note"].as_str().is_some_and(
            |note| note.contains("dotenv/config") && note.contains("locket run <policy>")
        ),
        "missing archive_scope_note: {report}"
    );
    assert!(report.get("archive_consumer_warnings").is_none());
    assert!(report.get("archive_blocked_reason").is_none());
    assert!(report.get("mismatched_names").is_none());
    assert!(report.get("archived_to").is_none());
    assert!(fs::read(&source)?.as_slice().eq(contents.as_bytes()), "source changed");
    assert!(!archive.exists());

    fs::write(
        project.path().join("package.json"),
        r#"{"scripts":{"start":"node --env-file=.env app.js"}}"#,
    )?;
    let (code, output) = run_env_command(&context, &args, &canaries)?;
    assert_eq!(code, 0);
    assert!(output.contains("delete_env: kept\n"), "{output}");
    assert!(output.contains("archive_blocked: archive warnings: "), "{output}");
    assert!(source.is_file());
    let despite = [args.as_slice(), &["--archive-despite-consumers"]].concat();
    let (code, output) = run_env_command(&context, &despite, &canaries)?;
    assert_eq!(code, 0);
    assert!(output.contains("imported: 0\n"));
    assert!(output.contains("skipped: 2\n"));
    assert!(output.contains("verified_matching: 2\n"));
    assert!(output.contains("delete_env: archived\n"));
    assert!(output.contains("archive_despite_consumers: yes\n"), "{output}");
    assert!(
        output.contains("archive_warning: package.json script \"start\" may still read .env\n")
    );
    let archived = output
        .lines()
        .find_map(|line| line.strip_prefix("archived_to: "))
        .ok_or("missing archive path")?;
    let archived = Path::new(archived);
    let run = archived.parent().ok_or("archive run directory")?;
    assert_eq!(run.parent(), Some(archive.canonicalize()?.as_path()));
    assert!(fs::read(archived)?.as_slice().eq(contents.as_bytes()), "backup bytes changed");
    assert!(!source.exists());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(fs::metadata(archived)?.permissions().mode() & 0o777, 0o600);
    }
    Ok(())
}

#[cfg(unix)]
#[derive(Default)]
struct ImportTestKeyStore {
    keys: MemoryMasterKeyStore,
    loads: std::sync::atomic::AtomicUsize,
}

#[cfg(unix)]
impl MasterKeyStore for ImportTestKeyStore {
    fn store_master_key(
        &self,
        project_id: &str,
        key: &locket_crypto::KeyBytes,
    ) -> Result<(), PlatformError> {
        self.keys.store_master_key(project_id, key)
    }

    fn load_master_key(
        &self,
        project_id: &str,
    ) -> Result<zeroize::Zeroizing<locket_crypto::KeyBytes>, PlatformError> {
        self.loads.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        self.keys.load_master_key(project_id)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        self.keys.delete_master_key(project_id)
    }
}

#[cfg(unix)]
#[test]
fn import_archive_if_matching_refuses_a_live_locked_vault()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::Ordering;
    use std::time::{Duration, Instant};

    let project = tempdir()?;
    let archive = project.path().join("backups");
    let source = project.path().join(".env");
    let contents = b"TOKEN=archive-locked-fixture\n";
    fs::write(&source, contents)?;
    let key_store = Arc::new(ImportTestKeyStore::default());
    let context = test_context_with_key_store(&project, key_store.clone());
    // Seed shared metadata first so a premature fingerprint lookup will hit
    // the test key store. The project created next retains an accessible key.
    run_with_context(
        Cli::try_parse_from(["locket", "shared", "init"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--keep"])?,
        &context,
        &mut Vec::new(),
    )?;

    let agent = tempfile::Builder::new().prefix("a").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent.path(), fs::Permissions::from_mode(0o700))?;
    let context = RuntimeContext { agent_data_dir: Some(agent.path().into()), ..context };
    let socket = crate::agent_socket_path(&context);
    let server =
        super::agent_lifecycle::serve_status_requests(socket.clone(), env!("CARGO_PKG_VERSION"), 4);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let project_id = crate::require_project(&context)?.config.project_id;
    drop(key_store.load_master_key(project_id.as_str())?);
    key_store.loads.store(0, Ordering::Relaxed);
    let snapshot =
        crate::commands::agent::request_project_status_snapshot(&socket, project_id.as_str())?;
    assert_eq!(snapshot["project_id"], project_id.as_str());
    assert_eq!(snapshot["lock_state"], "locked");

    let args = ["locket", "import", ".env", "--archive", "backups", "--archive-if-matching"];
    for extra in [&["--dry-run"][..], &["--dry-run", "--json"][..], &[][..]] {
        let mut output = Vec::new();
        let result = run_with_context(
            Cli::try_parse_from(args.into_iter().chain(extra.iter().copied()))?,
            &context,
            &mut output,
        );
        if extra.contains(&"--json") {
            assert_eq!(result?, 72);
            let report: serde_json::Value = serde_json::from_slice(&output)?;
            assert_eq!(report["error"]["code"], "UnlockRequired");
            assert!(report["error"]["message"].as_str().is_some_and(|message| {
                message.contains("unlock the project vault with `locket unlock`")
            }));
        } else {
            let Err(error) = result else {
                return Err("expected the live locked vault to block verification".into());
            };
            assert_eq!(error.exit_code(), 72);
            assert!(matches!(
                error,
                crate::CliError::Typed { kind: locket_core::LocketError::UnlockRequired, .. }
            ));
            assert!(error.to_string().contains("unlock the project vault with `locket unlock`"));
        }
        assert!(fs::read(&source)?.as_slice() == contents, "source changed");
        assert!(!archive.exists());
        assert_eq!(key_store.loads.load(Ordering::Relaxed), 0);
    }
    server.join().map_err(|_| "serve thread panicked")??;
    Ok(())
}

#[test]
fn import_archive_if_matching_keeps_the_source_if_any_skipped_values_differ()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    let source = project.path().join(".env");
    let canaries = [
        "archive-vault-zeta-fixture",
        "archive-vault-alpha-fixture",
        "archive-input-zeta-fixture",
        "archive-input-alpha",
        "archive-matching-fixture",
    ];
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    fs::write(
        &source,
        format!("ZETA={}\nALPHA={}\nMATCH={}\n", canaries[0], canaries[1], canaries[4]),
    )?;
    assert_eq!(run_env_json(&context, &["import", ".env", "--keep", "--json"], &canaries)?.0, 0);
    for (options, alpha, matching, mismatched) in [
        (&["--dry-run"][..], canaries[3], &["MATCH"][..], &["ALPHA", "ZETA"][..]),
        (&[][..], canaries[1], &["ALPHA", "MATCH"][..], &["ZETA"][..]),
    ] {
        let contents = format!("ZETA={}\nALPHA={alpha}\nMATCH={}\n", canaries[2], canaries[4]);
        fs::write(&source, &contents)?;
        let mut args = vec!["import", ".env", "--archive", "backups", "--archive-if-matching"];
        args.extend_from_slice(options);
        let reason = format!("skipped keys differ from the vault: {}", mismatched.join(", "));
        let (code, output) = run_env_command(&context, &args, &canaries)?;
        assert_eq!(code, 0);
        assert!(output.contains(&format!("verified_matching: {}\n", matching.len())));
        assert!(output.contains(&format!("mismatched_names: {}\n", mismatched.join(","))));
        assert!(output.contains(&format!("delete_env: kept\narchive_blocked: {reason}\n")));

        args.push("--json");
        let (code, report) = run_env_json(&context, &args, &canaries)?;
        assert_eq!(code, 0);
        assert_eq!(report["skipped"], 3);
        assert_eq!(report["verified_matching"], matching.len());
        assert_eq!(report["verified_matching_names"], serde_json::json!(matching));
        assert_eq!(report["mismatched_names"], serde_json::json!(mismatched));
        assert_eq!(report["archive_blocked_reason"], reason);
        assert_eq!(report["delete_env"], "kept");
        assert!(report.get("archived_to").is_none());
        assert!(fs::read(&source)?.as_slice().eq(contents.as_bytes()), "source changed");
        assert!(!project.path().join("backups").exists());
    }
    Ok(())
}

#[test]
fn import_archive_if_matching_checks_the_machine_local_winner()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    let source = project.path().join(".env");
    let canaries = ["archive-user-local-fixture", "archive-machine-local-fixture"];
    let contents = format!("TOKEN={}\n", canaries[0]);
    fs::write(&source, &contents)?;
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &canaries)?;
    run_env_command(&context, &["import", ".env", "--keep"], &canaries)?;
    crate::set_secret_value(
        &context,
        &test_secret_write_args_for_source("TOKEN", crate::SecretSourceArg::MachineLocal),
        canaries[1],
        "manual",
        1000,
    )?;

    let args = ["import", ".env", "--archive", "backups", "--archive-if-matching", "--json"];
    for extra in [&["--dry-run"][..], &[]] {
        let (code, report) = run_env_json(&context, &[args.as_slice(), extra].concat(), &canaries)?;
        assert_eq!(code, 0);
        assert_eq!(report["skipped_names"], serde_json::json!(["TOKEN"]));
        assert_eq!(report["mismatched_names"], serde_json::json!(["TOKEN"]));
        assert_eq!(report["archive_blocked_reason"], "skipped keys differ from the vault: TOKEN");
        assert_eq!(report["delete_env"], "kept");
        assert!(fs::read(&source)?.as_slice().eq(contents.as_bytes()), "source changed");
        assert!(!project.path().join("backups").exists());
    }
    // The machine-local value runtime serves archives.
    fs::write(&source, format!("TOKEN={}\n", canaries[1]))?;
    let (code, report) = run_env_json(&context, &args, &canaries)?;
    assert_eq!(code, 0);
    assert_eq!(report["verified_matching_names"], serde_json::json!(["TOKEN"]));
    assert_eq!(report["delete_env"], "archived", "{report}");
    assert!(!source.exists());
    Ok(())
}

#[test]
fn import_skips_names_a_higher_source_already_resolves_and_archives_on_the_effective_value()
-> Result<(), Box<dyn std::error::Error>> {
    let canaries = ["effective-live-fixture", "effective-stale-fixture"];
    let (source, live) = (crate::SecretSourceArg::MachineLocal, canaries[0]);
    {
        let project = tempdir()?;
        let context = test_context(&project);
        let env = project.path().join(".env");
        run_env_command(&context, &["init", "--no-device", "--no-passkey"], &canaries)?;
        crate::set_secret_value(
            &context,
            &test_secret_write_args_for_source("TOKEN", source),
            live,
            "manual",
            1000,
        )?;
        let user_local =
            |context: &crate::RuntimeContext| -> Result<bool, Box<dyn std::error::Error>> {
                let store = crate::open_store(context)?;
                let project_id = store.list_projects()?.first().ok_or("project")?.id.clone();
                let profile =
                    store.list_profiles(&project_id)?.first().ok_or("profile")?.id.clone();
                Ok(store.get_active_secret(&project_id, &profile, "TOKEN", "user-local")?.is_some())
            };

        // A stale value is skipped, never imported as a user-local row, and
        // keeps the file in place.
        let stale = format!("TOKEN={}\n", canaries[1]);
        fs::write(&env, &stale)?;
        let args = ["import", ".env", "--archive", "backups", "--archive-if-matching", "--json"];
        let (code, report) = run_env_json(&context, &args, &canaries)?;
        assert_eq!(code, 0);
        assert_eq!(report["imported"], 0, "{report}");
        assert_eq!(report["skipped_names"], serde_json::json!(["TOKEN"]));
        assert_eq!(report["mismatched_names"], serde_json::json!(["TOKEN"]));
        assert_eq!(report["delete_env"], "kept");
        assert!(fs::read(&env)?.as_slice().eq(stale.as_bytes()), "source changed");
        assert!(!user_local(&context)?, "a shadowed user-local row was written");

        // A plain import does not override the other source either.
        let (code, report) =
            run_env_json(&context, &["import", ".env", "--keep", "--json"], &canaries)?;
        assert_eq!(code, 0);
        assert_eq!(report["skipped_names"], serde_json::json!(["TOKEN"]));
        assert!(!user_local(&context)?, "a user-local override was written");

        // The effective value archives.
        fs::write(&env, format!("TOKEN={live}\n"))?;
        let (code, report) = run_env_json(&context, &args, &canaries)?;
        assert_eq!(code, 0, "{report}");
        assert_eq!(report["verified_matching_names"], serde_json::json!(["TOKEN"]));
        assert_eq!(report["delete_env"], "archived", "{report}");
        assert!(!env.exists());
    }
    Ok(())
}

#[test]
fn a_user_local_import_layers_over_a_team_managed_value_and_archives()
-> Result<(), Box<dyn std::error::Error>> {
    let canaries = ["layer-team-fixture", "layer-user-fixture"];
    let project = tempdir()?;
    let context = test_context(&project);
    let env = project.path().join(".env");
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &canaries)?;
    crate::set_secret_value(
        &context,
        &test_secret_write_args_for_source("TOKEN", crate::SecretSourceArg::TeamManaged),
        canaries[0],
        "manual",
        1000,
    )?;
    // user-local outranks team-managed, so the import writes and runtime
    // serves the imported value: the archive may go ahead.
    fs::write(&env, format!("TOKEN={}\n", canaries[1]))?;
    let args = ["import", ".env", "--archive", "backups", "--archive-if-matching", "--json"];
    let (code, report) = run_env_json(&context, &args, &canaries)?;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["imported_names"], serde_json::json!(["TOKEN"]), "{report}");
    assert_eq!(report["delete_env"], "archived", "{report}");
    assert!(!env.exists());
    let store = crate::open_store(&context)?;
    let project_id = store.list_projects()?.first().ok_or("project")?.id.clone();
    let profile = store.list_profiles(&project_id)?.first().ok_or("profile")?.id.clone();
    assert!(store.get_active_secret(&project_id, &profile, "TOKEN", "user-local")?.is_some());
    assert!(store.get_active_secret(&project_id, &profile, "TOKEN", "team-managed")?.is_some());
    Ok(())
}

#[test]
fn import_archive_if_matching_requires_archive() {
    let result = Cli::try_parse_from(["locket", "import", ".env", "--archive-if-matching"]);
    assert!(
        matches!(result, Err(error) if error.kind() == clap::error::ErrorKind::MissingRequiredArgument && error.to_string().contains("--archive <DIR>"))
    );
}

#[test]
fn import_verify_policy_requires_archive() {
    let args = ["locket", "import", ".env", "--verify-policy", "check"];
    assert!(matches!(
        Cli::try_parse_from(args),
        Err(error) if error.kind() == clap::error::ErrorKind::MissingRequiredArgument
            && error.to_string().contains("--archive <DIR>")
    ));
    assert!(Cli::try_parse_from(args.into_iter().chain(["--archive", "backups"])).is_ok());
}

#[test]
fn import_verify_timeout_requires_verify_policy() {
    let args = ["locket", "import", ".env", "--archive", "backups", "--verify-timeout", "1"];
    assert!(matches!(
        Cli::try_parse_from(args),
        Err(error) if error.kind() == clap::error::ErrorKind::MissingRequiredArgument
            && error.to_string().contains("--verify-policy <POLICY>")
    ));
}

#[test]
fn import_verify_timeout_rejects_out_of_range_values_upfront()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    for seconds in ["0", "601"] {
        let args = [
            "import",
            ".env",
            "--archive",
            "backups",
            "--verify-policy",
            "check",
            "--verify-timeout",
            seconds,
            "--json",
        ];
        for extra_args in [&[][..], &["--dry-run"][..]] {
            let (code, report) =
                run_env_json(&context, &[args.as_slice(), extra_args].concat(), &[])?;
            assert_eq!(code, locket_core::LocketError::MetadataInvalid.exit_code());
            assert_eq!(report["error"]["code"], "MetadataInvalid");
            assert!(report["error"]["message"].as_str().is_some_and(|message| {
                message.contains("--verify-timeout must be between 1 and 600 seconds")
            }));
        }
    }
    assert!(!context.store_path.exists());
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_verify_policy_dry_run_checks_approval_without_running()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    let canary = "verify-policy-dry-run-fixture";
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    fs::write(project.path().join(".env"), format!("TOKEN={canary}\n"))?;
    run_env_command(
        &context,
        &["policy", "add", "check", "--", "/bin/sh", "-c", "touch verification-ran"],
        &[],
    )?;
    let preview = |policy| {
        run_env_json(
            &context,
            &[
                "import",
                ".env",
                "--archive",
                "backups",
                "--dry-run",
                "--json",
                "--verify-policy",
                policy,
            ],
            &[canary],
        )
    };
    let (code, report) = preview("check")?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "would-archive");
    assert_eq!(report["verify_policy"], "check");
    assert_eq!(report["verify_policy_status"], "would-run");

    run_env_command(&context, &["import", ".env", "--keep"], &[canary])?;
    let (code, skipped) = preview("check")?;
    assert_eq!(code, 0);
    assert_eq!(skipped["delete_env"], "kept");
    assert_eq!(skipped["skipped"], 1);
    assert_eq!(skipped["verify_policy"], "check");
    assert_eq!(skipped["verify_policy_status"], "would-run");
    assert!(
        skipped["archive_blocked_reason"]
            .as_str()
            .is_some_and(|reason| { reason.contains("skipped keys exist") })
    );
    let (_, text) = run_env_command(
        &context,
        &[
            "import",
            ".env",
            "--archive",
            ".env",
            "--dry-run",
            "--verify-policy",
            "check",
            "--verify-timeout",
            "600",
        ],
        &[canary],
    )?;
    assert!(text.contains("verify_policy: check (would-run)\n"));
    assert!(text.contains("delete_env: kept\n"));

    let (code, missing) = preview("missing")?;
    assert_eq!(code, 0);
    assert_eq!(missing["delete_env"], "kept");
    assert!(
        missing["archive_blocked_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("command policy not found: missing"))
    );
    assert_eq!(missing["verify_policy"], "missing");
    assert_eq!(missing["verify_policy_status"], "blocked");

    let policy_path = project.path().join("locket.toml");
    let config = fs::read_to_string(&policy_path)?;
    fs::write(&policy_path, config.replace("touch verification-ran", "touch changed-command-ran"))?;
    let (code, unapproved) = preview("check")?;
    assert_eq!(code, 0);
    assert_eq!(unapproved["delete_env"], "kept");
    assert!(
        unapproved["archive_blocked_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("locket policy refresh check"))
    );
    assert_eq!(unapproved["verify_policy"], "check");
    assert_eq!(unapproved["verify_policy_status"], "blocked");
    let (_, text) = run_env_command(
        &context,
        &["import", ".env", "--archive", "backups", "--dry-run", "--verify-policy", "check"],
        &[canary],
    )?;
    assert!(text.contains("verify_policy: check (blocked)\n"));
    for path in ["verification-ran", "changed-command-ran", "backups"] {
        assert!(!project.path().join(path).exists());
    }
    assert!(project.path().join(".env").is_file());
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_verify_policy_runs_before_archiving() -> Result<(), Box<dyn std::error::Error>> {
    for expected_exit in [0, 1] {
        let project = tempdir()?;
        let context = test_context(&project);
        let canary = "verify-policy-delivery-fixture";
        let contents = format!("TOKEN={canary}\n");
        let source = project.path().join(".env");
        fs::write(&source, &contents)?;
        run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
        let script = format!(
            "test -f .env && test -n \"$TOKEN\" || exit 2; printf 'verification-child-stdout\\n%s\\n' \"$TOKEN\"; touch checked; exit {expected_exit}"
        );
        run_env_command(
            &context,
            &["policy", "add", "check", "--", "/bin/sh", "-c", &script],
            &[],
        )?;
        run_env_command(&context, &["policy", "require", "check", "TOKEN"], &[])?;
        let (code, report) = run_env_json(
            &context,
            &["import", ".env", "--archive", "backups", "--json", "--verify-policy", "check"],
            &[canary],
        )?;
        assert_eq!(code, expected_exit);
        assert_eq!(report["imported_names"], serde_json::json!(["TOKEN"]));
        assert_eq!(report["verify_policy"], "check");
        assert!(project.path().join("checked").is_file());
        if expected_exit == 0 {
            assert_eq!(report["verify_policy_status"], "passed");
            assert_eq!(report["delete_env"], "archived");
            assert!(report.get("verify_policy_exit_code").is_none());
            assert!(!source.exists());
            let backup = report["archived_to"].as_str().ok_or("missing backup path")?;
            assert!(fs::read(backup)?.as_slice().eq(contents.as_bytes()), "backup changed");
        } else {
            assert_eq!(report["verify_policy_status"], "failed");
            assert_eq!(report["verify_policy_exit_code"], expected_exit);
            assert_eq!(report["delete_env"], "kept");
            assert!(report["archive_error"].is_string());
            assert!(fs::read(source)?.as_slice().eq(contents.as_bytes()), "source changed");
            assert!(!project.path().join("backups").exists());
        }
        let store = crate::open_store(&context)?;
        let status: String = store.connection().query_row(
            "SELECT status FROM audit_log WHERE action = 'RUN_POLICY' ORDER BY sequence DESC LIMIT 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(status, if expected_exit == 0 { "SUCCESS" } else { "FAILED" });
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_verify_policy_keeps_child_output_off_json_stdout()
-> Result<(), Box<dyn std::error::Error>> {
    let output = std::process::Command::new(std::env::current_exe()?)
        .args([
            "--exact",
            "tests::history_purge_import::import_verify_policy_runs_before_archiving",
            "--nocapture",
        ])
        .output()?;
    assert!(output.status.success());
    let stdout = String::from_utf8(output.stdout)?;
    let stderr = String::from_utf8(output.stderr)?;
    assert!(stdout.contains("1 passed"), "verification fixture did not run");
    assert!(!stdout.contains("verification-child-stdout"));
    assert!(stderr.contains("verification-child-stdout"));
    assert!(!stderr.contains("verify-policy-delivery-fixture"));
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_verify_policy_timeout_keeps_source_and_reports_import()
-> Result<(), Box<dyn std::error::Error>> {
    use std::time::{Duration, Instant};

    let args = [
        "import",
        ".env",
        "--archive",
        "backups",
        "--verify-policy",
        "check",
        "--verify-timeout",
        "1",
    ];
    // The subprocess inherits the output pipes. Cover both a waiting shell and one that exits.
    for (script, extra_args) in [
        ("touch started; /bin/sleep 10 & wait", &["--json"][..]),
        ("touch started; /bin/sleep 10 &", &[][..]),
    ] {
        let project = tempdir()?;
        let context = test_context(&project);
        let source = project.path().join(".env");
        let canary = "verify-policy-timeout-fixture";
        let contents = format!("TOKEN={canary}\n");
        fs::write(&source, &contents)?;
        run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
        run_env_command(&context, &["policy", "add", "check", "--", "/bin/sh", "-c", script], &[])?;
        let start = Instant::now();
        let (code, output) =
            run_env_command(&context, &[args.as_slice(), extra_args].concat(), &[canary])?;
        assert!(start.elapsed() < Duration::from_secs(6), "verification exceeded its timeout");
        assert_ne!(code, 0);
        let message = "verify policy 'check' timed out after 1s; use a finite check policy such as test, typecheck, or build, or pass --verify-for for a long-running server";
        if extra_args.contains(&"--json") {
            let report: serde_json::Value = serde_json::from_str(&output)?;
            assert_eq!(report["imported_names"], serde_json::json!(["TOKEN"]));
            assert_eq!(report["verify_policy"], "check");
            assert_eq!(report["verify_policy_status"], "timed-out");
            assert_eq!(report["delete_env"], "kept");
            assert_eq!(report["archive_error"], message);
            assert_eq!(report["error"]["code"], "PolicyValidationIncomplete");
            assert_eq!(report["error"]["message"], message);
            assert!(report.get("verify_policy_exit_code").is_none());
        } else {
            assert!(output.contains("verify_policy: check (timed-out)\n"));
            assert!(output.contains("delete_env: kept\n"));
            assert!(output.contains(&format!("archive_error: {message}\n")));
        }
        assert!(fs::read(&source)?.as_slice().eq(contents.as_bytes()), "source changed");
        assert!(!project.path().join("backups").exists());
        assert!(project.path().join("started").is_file());
        let store = crate::open_store(&context)?;
        let ended_at: Option<i64> = store.connection().query_row(
            "SELECT ended_at FROM runtime_sessions WHERE policy_name = 'check'",
            [],
            |row| row.get(0),
        )?;
        assert!(ended_at.is_some());
    }
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_verify_policy_refuses_a_locked_vault()
-> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    use std::os::unix::fs::PermissionsExt;
    use std::time::{Duration, Instant};

    let project = tempdir()?;
    let context = test_context(&project);
    let source = project.path().join(".env");
    let contents = b"TOKEN=verify-policy-locked-fixture\n";
    fs::write(&source, contents)?;
    for args in [
        &["locket", "init", "--no-device", "--no-passkey"][..],
        &["locket", "policy", "add", "check", "--", "/bin/sh", "-c", "touch checked"],
    ] {
        run_with_context(Cli::try_parse_from(args)?, &context, &mut Vec::new())?;
    }

    let agent = tempfile::Builder::new().prefix("a").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent.path(), fs::Permissions::from_mode(0o700))?;
    let context = RuntimeContext { agent_data_dir: Some(agent.path().into()), ..context };
    let socket = crate::agent_socket_path(&context);
    // One Status request routes the import (agent first), one gates the verify policy.
    let server =
        super::agent_lifecycle::serve_status_requests(socket.clone(), env!("CARGO_PKG_VERSION"), 2);
    let deadline = Instant::now() + Duration::from_secs(3);
    while !socket.exists() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(10));
    }
    let mut output = Vec::new();
    let code = run_with_context(
        Cli::try_parse_from([
            "locket",
            "import",
            ".env",
            "--archive",
            "backups",
            "--verify-policy",
            "check",
            "--json",
        ])?,
        &context,
        &mut output,
    )?;
    assert_eq!(code, locket_core::LocketError::UnlockRequired.exit_code());
    let report: serde_json::Value = serde_json::from_slice(&output)?;
    assert_eq!(report["error"]["code"], "UnlockRequired");
    let message = report["error"]["message"].as_str().unwrap_or_default();
    assert!(message.contains("the vaults are locked in the agent"), "{report}");
    assert!(message.contains("run `locket unlock --project"), "{report}");
    assert_eq!(report["verify_policy_status"], "failed");
    assert_eq!(report["delete_env"], "kept");
    assert_eq!(report["imported"], 1);
    assert!(report.get("verify_policy_exit_code").is_none());
    assert!(fs::read(&source)?.as_slice().eq(contents), "source changed");
    assert!(!project.path().join("backups").exists());
    assert!(!project.path().join("checked").exists());
    server.join().map_err(|_| "serve thread panicked")??;
    Ok(())
}

#[test]
fn import_archive_requires_git_ignore_inside_project() -> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    run_git(project.path(), &["init", "-q"])?;
    let context = test_context(&project);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let directory = project.path().join("backups");
    let source = project.path().join(".env");
    let contents = "TOKEN=ignored-archive-fixture\n";
    fs::write(&source, contents)?;
    let (code, report) = run_env_json(
        &context,
        &["import", ".env", "--archive", "backups", "--json"],
        &["ignored-archive-fixture"],
    )?;
    assert_ne!(code, 0);
    assert_eq!(report["imported"], 1);
    assert_eq!(report["delete_env"], "kept");
    assert!(
        report["archive_error"]
            .as_str()
            .is_some_and(|message| message.contains("must be ignored by Git"))
    );
    assert!(
        report["error"]["message"]
            .as_str()
            .is_some_and(|message| message.contains("must be ignored by Git"))
    );
    assert_eq!(fs::read_to_string(&source)?, contents);
    assert_eq!(fs::read_dir(&directory)?.count(), 0);

    let mut gitignore =
        fs::OpenOptions::new().append(true).open(project.path().join(".gitignore"))?;
    writeln!(gitignore, "/backups/")?;
    let mut output = Vec::new();
    assert_eq!(
        run_with_context(
            Cli::try_parse_from([
                "locket",
                "import",
                ".env",
                "--archive",
                "backups",
                "--overwrite"
            ])?,
            &context,
            &mut output,
        )?,
        0
    );
    let output = String::from_utf8(output)?;
    assert!(output.contains("delete_env: archived"));
    assert!(output.contains("archived_to: "));
    assert!(!output.contains("ignored-archive-fixture"));
    assert!(!source.exists());
    assert_eq!(fs::read_dir(directory)?.count(), 1);
    Ok(())
}

#[test]
fn import_archive_checks_git_destinations_outside_the_monorepo_subpackage()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempdir()?;
    run_git(workspace.path(), &["init", "-q", "main"])?;
    let main = workspace.path().join("main");
    run_git(
        &main,
        &[
            "-c",
            "user.name=Test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "--allow-empty",
            "-qm",
            "initial",
        ],
    )?;
    run_git(&main, &["worktree", "add", "-qb", "monorepo", "../checkout"])?;
    let root = workspace.path().join("checkout");
    let app = root.join("apps/web");
    fs::create_dir_all(&app)?;
    assert!(root.join(".git").is_file());
    let context = RuntimeContext { cwd: app.clone(), ..test_context(&workspace) };
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    assert!(!root.join("locket.toml").exists());
    let source = app.join(".env");
    let canary = "monorepo-archive-value-fixture";
    let contents = format!("TOKEN={canary}\n");
    fs::write(&source, &contents)?;

    let args = ["import", ".env", "--archive", "../backups", "--json"];
    let preview = [args.as_slice(), &["--dry-run"]].concat();
    let destination = root.join("apps").join("backups");
    let (code, report) = run_env_json(&context, &preview, &[canary])?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "kept");
    assert_eq!(report["archive_directory"], destination.display().to_string());
    assert!(
        report["archive_blocked_reason"]
            .as_str()
            .is_some_and(|reason| reason.contains("must be ignored by Git"))
    );
    assert!(!destination.exists());
    let (code, report) = run_env_json(&context, &args, &[canary])?;
    assert_ne!(code, 0);
    assert_eq!(report["imported_names"], serde_json::json!(["TOKEN"]));
    assert_eq!(report["delete_env"], "kept");
    assert!(report["archive_error"].is_string());
    assert_eq!(fs::read_to_string(&source)?, contents);
    assert_eq!(fs::read_dir(&destination)?.count(), 0);
    fs::remove_dir(&destination)?;

    fs::write(root.join(".gitignore"), "/apps/backups/\n")?;
    let (code, report) = run_env_json(
        &context,
        &[preview.as_slice(), &["--archive-if-matching"]].concat(),
        &[canary],
    )?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "would-archive");
    assert_eq!(report["verified_matching"], 1);
    assert_eq!(report["archive_directory"], destination.display().to_string());
    assert!(!destination.exists());
    let (code, report) =
        run_env_json(&context, &[args.as_slice(), &["--archive-if-matching"]].concat(), &[canary])?;
    assert_eq!(code, 0);
    assert_eq!(report["delete_env"], "archived");
    assert!(report.get("archive_error").is_none());
    assert!(!source.exists());
    assert_eq!(fs::read_dir(destination)?.count(), 1);
    Ok(())
}

#[test]
fn import_archive_keeps_source_when_git_cannot_check_the_destination()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    let canary = "git-archive-error-value-fixture";
    let source = project.path().join(".env");
    fs::write(&source, format!("TOKEN={canary}\n"))?;
    let other = project.path().join("broken-worktree");
    fs::create_dir(&other)?;
    fs::write(other.join(".git"), "gitdir: missing\n")?;
    fs::write(other.join(".gitignore"), "/backups/\n")?;
    let args = ["import", ".env", "--archive", "broken-worktree/backups", "--json"];
    let (code, preview) =
        run_env_json(&context, &[args.as_slice(), &["--dry-run"]].concat(), &[canary])?;
    assert_eq!(code, 0);
    assert_eq!(preview["delete_env"], "kept");
    assert!(preview["archive_blocked_reason"].is_string());
    assert!(!other.join("backups").exists());
    let (code, report) = run_env_json(&context, &args, &[canary])?;
    assert_ne!(code, 0);
    assert_eq!(report["imported"], 1);
    assert_eq!(report["delete_env"], "kept");
    assert!(report["archive_error"].is_string());
    assert!(source.exists());
    assert_eq!(fs::read_dir(other.join("backups"))?.count(), 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_archive_rejects_symlink_destination_and_preserves_source()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let outside = tempdir()?;
    let context = test_context(&project);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let source = project.path().join(".env");
    let contents = "TOKEN=symlink-archive-fixture\n";
    fs::write(&source, contents)?;
    std::os::unix::fs::symlink(outside.path(), project.path().join("backups"))?;
    fs::write(project.path().join("file"), "not a directory")?;
    for destination in ["backups/", "backups/nested/out", "backups/../other", "file/nested"] {
        let (code, report) = run_env_json(
            &context,
            &["import", ".env", "--archive", destination, "--dry-run", "--json"],
            &["symlink-archive-fixture"],
        )?;
        assert_eq!(code, 0);
        assert_eq!(report["delete_env"], "kept");
        assert!(
            report["archive_blocked_reason"]
                .as_str()
                .is_some_and(|message| message.contains("archive destination must be a directory"))
        );
    }
    assert!(!project.path().join("other").exists());
    let mut output = Vec::new();
    let code = run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--archive", "backups/", "--json"])?,
        &context,
        &mut output,
    )?;
    assert_ne!(code, 0);
    let output = String::from_utf8(output)?;
    assert!(output.contains("archive destination must be a directory"));
    assert!(!output.contains("symlink-archive-fixture"));
    assert_eq!(fs::read_to_string(source)?, contents);
    assert_eq!(fs::read_dir(outside.path())?.count(), 0);
    let (code, output) = run_env_command(
        &context,
        &["import", ".env", "--archive", "backups/nested", "--overwrite"],
        &["symlink-archive-fixture"],
    )?;
    assert_ne!(code, 0);
    assert!(output.contains("overwritten: 1\n"));
    assert!(output.contains("delete_env: kept\n"));
    assert!(output.contains("archive_error: "));
    Ok(())
}

#[test]
fn env_import_selects_shared_keys_outside_a_project() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context_with_confirmation(&directory, "delete .env");
    let (_, shared) = run_env_json(&context, &["shared", "init", "--json"], &[])?;
    let canaries =
        ["provider-alpha-secret", "provider-beta-secret", "database-secret", "other-secret"];
    let env_path = directory.path().join(".env");
    std::fs::write(
        &env_path,
        format!(
            "OPENAI_API_KEY={}\nANTHROPIC_API_KEY={}\nDATABASE_URL={}\nOTHER={}\n",
            canaries[0], canaries[1], canaries[2], canaries[3]
        ),
    )?;
    let (code, report) = run_env_json(
        &context,
        &[
            "import",
            ".env",
            "--project",
            "@shared",
            "--only",
            "OPENAI_API_KEY,ANTHROPIC_API_KEY",
            "--only",
            "DATABASE_URL",
            "--exclude",
            "DATABASE_URL",
            "--keep",
            "--json",
        ],
        &canaries,
    )?;
    assert_eq!(code, 0);
    assert_eq!(report["project_id"], shared["project_id"]);
    assert_eq!(report["project_name"], "@shared");
    assert_eq!(report["profile"], "default");
    assert_eq!(report["source"], "user-local");
    assert_eq!(report["imported"], 2);
    assert_eq!(
        report["imported_names"],
        serde_json::json!(["ANTHROPIC_API_KEY", "OPENAI_API_KEY"])
    );
    assert_eq!(report["filtered_out"], 2);
    assert_eq!(report["filtered_out_names"], serde_json::json!(["DATABASE_URL", "OTHER"]));
    assert_eq!(report["delete_env"], "kept");
    assert_eq!(report["metadata_only"], true);
    assert!(env_path.is_file());
    for file in ["locket.toml", ".env.example", ".gitignore"] {
        assert!(!directory.path().join(file).exists());
    }

    let project_id = shared["project_id"].as_str().ok_or("missing project id")?;
    let store = locket_store::Store::open_read_only(&context.store_path)?;
    let profile = store.get_profile_by_name(project_id, "default")?.ok_or("missing profile")?;
    assert_eq!(
        crate::active_profile_secret_names(&store, project_id, &profile.id)?,
        BTreeSet::from(["ANTHROPIC_API_KEY".to_owned(), "OPENAI_API_KEY".to_owned()])
    );
    let audit_metadata: Vec<String> = store
        .connection()
        .prepare("SELECT metadata_json FROM audit_log WHERE action='IMPORT'")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    assert_eq!(audit_metadata.len(), 2);
    assert!(audit_metadata.iter().all(|entry| canaries.iter().all(|value| !entry.contains(value))));
    Ok(())
}

#[test]
fn env_import_dry_run_keeps_vault_and_project_files_untouched()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    crate::set_secret_value(&context, &test_secret_write_args("EXISTS"), "old", "manual", 1000)?;
    let canaries =
        ["existing-plaintext-fixture", "new-plaintext-fixture", "excluded-plaintext-fixture"];
    let env_text =
        format!("EXISTS={}\nNEW={}\nEXCLUDE_ME={}\n", canaries[0], canaries[1], canaries[2]);
    let env_path = directory.path().join(".env");
    std::fs::write(&env_path, &env_text)?;
    for file in [".env.example", ".gitignore"] {
        std::fs::remove_file(directory.path().join(file))?;
    }
    let original_store = std::fs::read(&context.store_path)?;
    let locked = RuntimeContext { key_store: Arc::new(UnavailableMasterKeyStore), ..context };
    for overwrite in [false, true] {
        let mut args = vec!["import", ".env", "--exclude", "EXCLUDE_ME", "--dry-run", "--json"];
        if overwrite {
            args.push("--overwrite");
        }
        let (code, report) = run_env_json(&locked, &args, &canaries)?;
        assert_eq!(code, 0);
        assert_eq!(report["dry_run"], true);
        assert_eq!(report["imported"], 1);
        assert_eq!(report["imported_names"], serde_json::json!(["NEW"]));
        assert_eq!(report["skipped"], usize::from(!overwrite));
        assert_eq!(report["overwritten"], usize::from(overwrite));
        assert_eq!(report["filtered_out"], 1);
        assert_eq!(report["filtered_out_names"], serde_json::json!(["EXCLUDE_ME"]));
        assert_eq!(report["missing_in_profile"], serde_json::json!([]));
        assert_eq!(report["delete_env"], "kept");
    }
    let store_unchanged = std::fs::read(&locked.store_path)? == original_store;
    assert!(store_unchanged, "dry run changed the vault database");
    assert_eq!(std::fs::read_to_string(env_path)?, env_text);
    for file in [".env.example", ".gitignore"] {
        assert!(!directory.path().join(file).exists());
    }
    Ok(())
}

#[test]
fn env_keys_reports_strict_metadata_without_a_project() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let canaries = ["first-value-fixture", "replacement-value-fixture", "expansion-fixture"];
    std::fs::write(
        directory.path().join(".env"),
        format!("TOKEN={}\nTOKEN={}\nEXPANDED=${{{}}}\n", canaries[0], canaries[1], canaries[2]),
    )?;
    let args = ["env", "keys", ".env", "--json"];
    let (code, report) = run_env_json(&context, &args, &canaries)?;
    assert_eq!(code, 0);
    assert_eq!(report["keys"], serde_json::json!(["TOKEN"]));
    assert_eq!(report["warnings"][0]["line"], 2);
    assert!(report["warnings"][0]["message"].is_string());
    assert_eq!(report["invalid"], 1);
    assert_eq!(report["metadata_only"], true);
    let (_, literal) =
        run_env_json(&context, &["env", "keys", ".env", "--literal", "--json"], &canaries)?;
    assert_eq!(literal["keys"], serde_json::json!(["EXPANDED", "TOKEN"]));
    assert_eq!(literal["invalid"], 0);
    assert!(!context.store_path.exists());
    Ok(())
}

#[test]
fn env_scan_groups_keys_across_repos_and_ignores_templates()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let root = directory.path();
    let canaries = ["scan-one-fixture", "scan-two-fixture", "scan-three-fixture"];
    std::fs::create_dir_all(root.join("one/.git"))?;
    std::fs::create_dir_all(root.join("one/src"))?;
    std::fs::create_dir_all(root.join("one/node_modules/package"))?;
    std::fs::create_dir_all(root.join("two"))?;
    std::fs::create_dir_all(root.join("three"))?;
    std::fs::write(root.join("two/locket.toml"), "")?;
    std::fs::write(root.join("three/locket.toml"), "")?;
    std::fs::write(
        root.join("one/src/.env.production"),
        format!(
            "BOTH={}\nOPENAI_API_KEY={}\nSAME_ROOT={}\n",
            canaries[0], canaries[0], canaries[0]
        ),
    )?;
    std::fs::write(root.join("one/.env.local"), format!("SAME_ROOT={}\n", canaries[1]))?;
    std::fs::write(root.join("two/.env.staging"), format!("BOTH={}\n", canaries[2]))?;
    for path in [
        "one/node_modules/package/.env",
        "one/.git/.env",
        "two/.env.example",
        "two/.env.local.example",
        "two/.env.prod.SAMPLE",
        "two/.env.json",
        "two/.env.schema.json",
        "two/.env.ts",
        "two/.env.yaml",
        "two/.env.local.bak",
    ] {
        std::fs::write(root.join(path), "IGNORED=fixture\n")?;
    }
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("two"), root.join("link"))?;

    let (code, report) = run_env_json(&context, &["env", "scan", ".", "--json"], &canaries)?;
    assert_eq!(code, 0);
    assert_eq!(report["metadata_only"], true);
    assert_eq!(report["total_files"], 3);
    assert_eq!(report["total_keys"], 5);
    for field in ["migrated_projects", "staged_projects", "uninitialized_projects"] {
        assert_eq!(report[field], 1);
    }
    assert_eq!(
        report["migrated_project_roots"],
        serde_json::json!([root.join("three").canonicalize()?]),
    );
    let staged = root.join("two").canonicalize()?;
    let uninitialized = root.join("one").canonicalize()?;
    assert_eq!(report["staged_project_roots"], serde_json::json!([staged]));
    assert_eq!(report["uninitialized_project_roots"], serde_json::json!([uninitialized]));
    let (_, remaining) =
        run_env_json(&context, &["env", "scan", "--remaining", "--json"], &canaries)?;
    let mut expected_remaining = report.clone();
    expected_remaining
        .as_object_mut()
        .ok_or("missing scan report")?
        .remove("migrated_project_roots");
    assert_eq!(remaining, expected_remaining);
    let files = report["files"].as_array().ok_or("missing files")?;
    assert_eq!(files[0]["suggested_profile"], "dev");
    assert_eq!(files[0]["suggested_source"], "user-local");
    assert_eq!(files[1]["suggested_profile"], "prod");
    assert_eq!(files[1]["has_locket_config"], false);
    assert_eq!(files[1]["project_root"], files[0]["project_root"]);
    assert_eq!(files[2]["suggested_profile"], "staging");
    assert_eq!(files[2]["has_locket_config"], true);
    let candidates = report["shared_candidates"].as_array().ok_or("missing candidates")?;
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0]["key"], "BOTH");
    assert_eq!(candidates[0]["projects"].as_array().map(Vec::len), Some(2));
    assert_eq!(candidates[0]["files"].as_array().map(Vec::len), Some(2));
    assert_eq!(candidates[1]["key"], "OPENAI_API_KEY");
    let (_, shallow) =
        run_env_json(&context, &["env", "scan", "--depth", "2", "--json"], &canaries)?;
    assert_eq!(shallow["total_files"], 2);
    let (code, text) = run_env_command(&context, &["env", "scan"], &canaries)?;
    assert_eq!(code, 0);
    assert!(text.contains(
        "total_files: 3  total_keys: 5\nprojects: 1 migrated, 1 staged, 1 uninitialized\n"
    ));
    let project_lists = format!(
        "projects: 1 migrated, 1 staged, 1 uninitialized\nstaged_projects:\n  {staged:?}\nuninitialized_projects:\n  {uninitialized:?}\n"
    );
    let migrated = root.join("three").canonicalize()?;
    assert!(text.contains(&format!("{project_lists}migrated_projects:\n  {migrated:?}\n")));
    assert!(text.lines().any(|line| line.contains(".env.local\"") && line.contains("locket=no")));
    assert!(
        text.lines().any(|line| line.contains(".env.staging\"") && line.contains("locket=yes"))
    );
    let (_, text) = run_env_command(&context, &["env", "scan", "--remaining"], &canaries)?;
    assert!(text.contains(&project_lists));
    assert!(!text.contains("migrated_projects:\n"));
    let (_, explicit) =
        run_env_json(&context, &["env", "keys", "two/.env.json", "--json"], &canaries)?;
    assert_eq!(explicit["keys"], serde_json::json!(["IGNORED"]));
    assert!(!context.store_path.exists());
    Ok(())
}

#[test]
fn env_keys_rejects_unsafe_inputs_without_a_project() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let canary = "dotenv-unsafe-input-fixture";
    let mut invalid_utf8 = format!("TOKEN={canary}").into_bytes();
    invalid_utf8.push(0xff);
    std::fs::write(directory.path().join(".env.invalid"), invalid_utf8)?;
    std::fs::File::create(directory.path().join(".env.oversize"))?.set_len(1024 * 1024 + 1)?;
    std::fs::create_dir(directory.path().join(".env.directory"))?;
    #[cfg(unix)]
    std::os::unix::fs::symlink(".env.invalid", directory.path().join(".env.link"))?;
    for (file, message) in [
        (".env.invalid", "UTF-8"),
        (".env.oversize", "1 MiB"),
        (".env.directory", "regular file"),
        #[cfg(unix)]
        (".env.link", "regular file"),
    ] {
        let (code, report) = run_env_json(&context, &["env", "keys", file, "--json"], &[canary])?;
        assert_ne!(code, 0);
        assert!(report["error"]["message"].as_str().is_some_and(|error| error.contains(message)));
    }
    assert!(!context.store_path.exists());
    Ok(())
}

#[test]
fn env_import_refreshes_the_selected_folder_and_keeps_plaintext()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let outside = test_context_with_confirmation(&directory, "delete .env");
    let project_root = directory.path().join("app");
    std::fs::create_dir(&project_root)?;
    let inside = RuntimeContext { cwd: project_root.clone(), ..outside.clone() };
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &inside,
        &mut Vec::new(),
    )?;
    let canary = "dotenv-folder-value-fixture";
    let source = directory.path().join(".env");
    std::fs::write(&source, format!("KEY={canary}\n"))?;
    std::fs::remove_file(project_root.join(".gitignore"))?;
    let mut output = Vec::new();
    assert_eq!(
        run_with_context(
            Cli::try_parse_from(["locket", "import", ".env", "--project", "app", "--keep"])?,
            &outside,
            &mut output,
        )?,
        0
    );
    let output = String::from_utf8(output)?;
    assert!(output.contains("delete_env: kept"));
    assert!(!output.contains("delete_env_prompt"));
    assert!(!output.contains(canary));
    assert!(source.exists());
    assert!(project_root.join(".gitignore").exists());
    let example = std::fs::read_to_string(project_root.join(".env.example"))?;
    assert!(example.contains("KEY=\n"));
    assert!(!example.contains(canary));
    assert!(!directory.path().join(".env.example").exists());
    assert!(!directory.path().join(".gitignore").exists());
    Ok(())
}

#[test]
fn import_overwrite_checks_the_current_profile_policy_before_mutating()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::commands::secrets::import::{EnvImportOptions, import_env_to_target};
    use crate::commands::secrets::set::select_target;
    use crate::{SecretSourceArg, open_store};
    use locket_core::LocketError;

    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    let path = directory.path().join(".env");
    std::fs::write(&path, "TOKEN=first-fixture\n")?;
    let mut store = open_store(&context)?;
    let target = select_target(&context, &store, None, None)?;
    let mut options = EnvImportOptions {
        only: Vec::new(),
        exclude: Vec::new(),
        overwrite: false,
        literal: false,
        dry_run: false,
        archive: None,
        link_shared: false,
        promote_duplicates: false,
        confirmed_profiles: Vec::new(),
        source: SecretSourceArg::UserLocal,
    };
    import_env_to_target(&context, &mut store, &target, std::fs::File::open(&path)?, &options)?;
    assert!(store.set_profile_dangerous(&target.project.id, &target.profile.name, true)?);
    std::fs::write(&path, "TOKEN=second-fixture\n")?;
    options.overwrite = true;
    options.dry_run = true;
    let preview =
        import_env_to_target(&context, &mut store, &target, std::fs::File::open(&path)?, &options)?;
    assert_eq!(preview["overwritten"], 1);
    options.dry_run = false;
    let error =
        import_env_to_target(&context, &mut store, &target, std::fs::File::open(&path)?, &options)
            .err()
            .ok_or("overwrite needed confirmation after the policy change")?;
    assert_eq!(error.exit_code(), LocketError::DangerousProfileConfirmationRequired.exit_code());
    let current = store
        .get_secret_by_source(&target.project.id, &target.profile.id, "TOKEN", "user-local")?
        .ok_or("missing fixture secret")?;
    assert_eq!(current.current_version, 1);
    options.confirmed_profiles = vec![target.profile.name.clone()];
    let report =
        import_env_to_target(&context, &mut store, &target, std::fs::File::open(&path)?, &options)?;
    assert_eq!(report["overwritten"], 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn import_verify_policy_under_another_profile_is_refused() -> Result<(), Box<dyn std::error::Error>>
{
    let project = tempdir()?;
    let context = test_context(&project);
    let canary = "verify-policy-profile-fixture";
    run_env_command(&context, &["init", "--no-device", "--no-passkey"], &[])?;
    run_env_command(&context, &["profile", "create", "prod"], &[])?;
    let source = project.path().join(".env.prod");
    fs::write(&source, format!("TOKEN={canary}\n"))?;
    run_env_command(
        &context,
        &["policy", "add", "check", "--", "/bin/sh", "-c", "touch verification-ran"],
        &[],
    )?;
    // `check` runs under the default profile, so it cannot verify a prod import.
    let args = [
        "import",
        ".env.prod",
        "--profile",
        "prod",
        "--archive",
        "backups",
        "--json",
        "--verify-policy",
        "check",
    ];
    for extra_args in [&["--dry-run"][..], &[][..]] {
        let (code, report) = run_env_json(&context, &[&args[..], extra_args].concat(), &[canary])?;
        assert_ne!(code, 0, "{report}");
        let message = report["error"]["message"].as_str().unwrap_or_default().to_owned();
        assert!(message.contains("profile 'prod'"), "{report}");
        assert_ne!(report["delete_env"], "archived", "{report}");
    }
    let store = locket_store::Store::open(&context.store_path)?;
    let project_id = crate::require_project(&context)?.config.project_id;
    let prod = store.get_profile_by_name(project_id.as_str(), "prod")?.ok_or("prod")?;
    assert!(
        store.get_active_secret(project_id.as_str(), &prod.id, "TOKEN", "user-local")?.is_none(),
        "the refused import wrote a value"
    );
    for path in ["verification-ran", "backups"] {
        assert!(!project.path().join(path).exists());
    }
    assert!(source.is_file());
    Ok(())
}
