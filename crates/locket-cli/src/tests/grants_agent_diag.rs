#[allow(unused_imports)]
use super::*;

#[test]
fn secret_commands_require_trusted_project_root() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut output,
    )?;
    let args = test_secret_write_args("DATABASE_URL");
    crate::set_secret_value(&context, &args, "postgres://localhost/app", "manual", 1_000)?;
    std::fs::OpenOptions::new()
        .append(true)
        .open(directory.path().join("locket.toml"))?
        .write_all(
            br#"
[commands.env_check]
argv = ["/bin/sh", "-c", "true"]
required_secrets = ["DATABASE_URL"]
"#,
        )?;

    let mut roots_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "project", "list-roots"])?,
        &context,
        &mut roots_output,
    )?;
    let root_hash = String::from_utf8(roots_output)?
        .lines()
        .find_map(|line| line.strip_prefix("root_hash: "))
        .ok_or("root hash should be listed")?
        .to_owned();
    let mut untrust_output = Vec::new();
    let untrust_context = context_with_confirmation(&context, &format!("{root_hash}\n"));
    run_with_context(
        Cli::try_parse_from(["locket", "project", "untrust-root", root_hash.as_str()])?,
        &untrust_context,
        &mut untrust_output,
    )?;

    let mut list_output = Vec::new();
    let list_result =
        run_with_context(Cli::try_parse_from(["locket", "list"])?, &context, &mut list_output);
    assert_error_contains(list_result, "ProjectRootNotTrusted");

    let mut get_output = Vec::new();
    let get_result = run_with_context(
        Cli::try_parse_from(["locket", "get", "DATABASE_URL", "--reveal", "--force"])?,
        &context,
        &mut get_output,
    );
    assert_error_contains(get_result, "ProjectRootNotTrusted");

    let missing_args = test_secret_write_args("API_KEY");
    assert_error_contains(
        crate::set_secret_value(&context, &missing_args, "sk_test", "manual", 2_000),
        "ProjectRootNotTrusted",
    );

    let mut run_output = Vec::new();
    let run_result = run_with_context(
        Cli::try_parse_from(["locket", "run", "env_check"])?,
        &context,
        &mut run_output,
    );
    assert_error_contains(run_result, "ProjectRootNotTrusted");

    Ok(())
}

#[test]
fn agent_status_and_stop_report_stopped_when_no_daemon_is_running()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);

    let mut status_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "agent", "status"])?,
        &context,
        &mut status_output,
    )?;
    let status_output = String::from_utf8(status_output)?;
    assert!(status_output.contains("agent: stopped"), "{status_output}");
    assert!(status_output.contains("running: no"), "{status_output}");
    assert!(status_output.contains("last_known_pid: -"), "{status_output}");
    assert!(status_output.contains("socket:"), "{status_output}");

    // Seed a stale pid file so `agent stop` exercises the cleanup path.
    let pid_path = crate::agent_pid_path(&context);
    crate::prepare_agent_log_dir(&context)?;
    fs::write(&pid_path, "999999999\n")?;

    let mut stop_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "agent", "stop"])?,
        &context,
        &mut stop_output,
    )?;
    let stop_output = String::from_utf8(stop_output)?;
    assert!(stop_output.contains("agent: stopped"), "{stop_output}");
    assert!(stop_output.contains("running: no"), "{stop_output}");
    assert!(stop_output.contains("removed_stale_pid: yes"), "{stop_output}");
    assert!(!pid_path.exists(), "stop should remove stale pid file");

    // After stop without a pid file, the next stop reports a clean
    // no-op without flagging removed_stale_pid.
    let mut second_stop_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "agent", "stop"])?,
        &context,
        &mut second_stop_output,
    )?;
    let second_stop_output = String::from_utf8(second_stop_output)?;
    assert!(second_stop_output.contains("agent: stopped"), "{second_stop_output}");
    assert!(second_stop_output.contains("removed_stale_pid: no"), "{second_stop_output}");

    let mut logs_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "agent", "logs"])?,
        &context,
        &mut logs_output,
    )?;
    let logs_output = String::from_utf8(logs_output)?;
    assert!(logs_output.contains("\"action\":\"stop\""), "{logs_output}");
    assert!(!logs_output.contains("secret"));

    let mut limited_logs_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "agent", "logs", "--lines", "1"])?,
        &context,
        &mut limited_logs_output,
    )?;
    let limited_logs_output = String::from_utf8(limited_logs_output)?;
    assert!(limited_logs_output.contains("\"action\":\"stop\""), "{limited_logs_output}");
    Ok(())
}

#[test]
fn agent_logs_filter_redact_rotate_and_harden_local_files() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);
    let base = 1_700_000_000_i64 * crate::NANOS_PER_SECOND;
    crate::prepare_agent_log_dir(&context)?;
    let log_path = crate::agent_log_path(&context);
    let old_path = crate::agent_rotated_log_path(&context, 1);
    for index in 2..=crate::AGENT_LOG_RETAINED_FILES {
        fs::write(
            crate::agent_rotated_log_path(&context, index),
            format!(
                "{}\n",
                json!({
                    "timestamp": base,
                    "action": format!("rotated-{index}"),
                    "message": "retained",
                })
            ),
        )?;
    }
    fs::write(
        &old_path,
        format!(
            "{}\n",
            json!({
                "timestamp": base,
                "action": "old",
                "message": "older",
            })
        ),
    )?;
    fs::write(
        &log_path,
        format!(
            "{}\n{}\n",
            json!({
                "timestamp": base + crate::NANOS_PER_SECOND,
                "action": "token",
                "message": "sk_test_sampleTokenValue123",
                "path": directory.path().join("project/.env").display().to_string(),
                "grant_token": "grant-token-value",
                "env": {"DATABASE_URL": "postgres://localhost/app"},
            }),
            json!({
                "timestamp": "2024-01-01T00:00:02Z",
                "action": "new",
                "message": "done",
            }),
        ),
    )?;

    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "agent", "logs", "--since", "2023-11-14T22:13:21Z"])?,
        &context,
        &mut output,
    )?;
    let output = String::from_utf8(output)?;
    assert!(!output.contains("\"action\":\"old\""));
    assert!(output.contains("\"action\":\"token\""));
    assert!(output.contains("\"action\":\"new\""));
    assert!(output.contains("lk_redacted_PROVIDER_TOKEN"));
    assert!(output.contains("path_hash"));
    assert!(!output.contains("sk_test_sampleTokenValue123"));
    assert!(!output.contains(directory.path().to_string_lossy().as_ref()));
    assert!(!output.contains("grant-token-value"));
    assert!(!output.contains("postgres://localhost/app"));

    let mut unix_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "agent", "logs", "--since", "1700000001"])?,
        &context,
        &mut unix_output,
    )?;
    assert!(!String::from_utf8(unix_output)?.contains("\"action\":\"old\""));

    fs::write(&log_path, "x".repeat(usize::try_from(crate::AGENT_LOG_MAX_BYTES)? + 1))?;
    crate::append_agent_log(&context, "rotated", "ok", "safe")?;
    assert!(crate::agent_rotated_log_path(&context, 1).exists());
    assert!(crate::agent_rotated_log_path(&context, crate::AGENT_LOG_RETAINED_FILES).exists());
    assert!(
        !crate::agent_data_dir(&context)
            .join(format!("agent.log.{}", crate::AGENT_LOG_RETAINED_FILES + 1))
            .exists()
    );
    assert!(fs::read_to_string(&log_path)?.contains("\"action\":\"rotated\""));
    assert!(
        fs::read_to_string(crate::agent_rotated_log_path(
            &context,
            crate::AGENT_LOG_RETAINED_FILES
        ))?
        .contains("\"action\":\"rotated-4\"")
    );
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(fs::metadata(&log_path)?.permissions().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(crate::agent_data_dir(&context))?.permissions().mode() & 0o777,
            0o700
        );
    }
    Ok(())
}

#[test]
fn agent_logs_rejects_excessive_line_count() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "agent", "logs", "--lines", "10001"])?,
        &context,
        &mut output,
    );
    let Err(error) = result else {
        return Err("agent logs --lines over cap should fail".into());
    };
    assert_eq!(error.exit_code(), 64);
    assert!(error.to_string().contains("capped at 10000"));

    let mut since_output = Vec::new();
    let since_result = run_with_context(
        Cli::try_parse_from(["locket", "agent", "logs", "--since", "not-a-timestamp"])?,
        &context,
        &mut since_output,
    );
    let Err(since_error) = since_result else {
        return Err("invalid agent logs --since should fail".into());
    };
    assert_eq!(since_error.exit_code(), 64);
    assert!(since_error.to_string().contains("RFC3339 UTC or Unix seconds"));
    Ok(())
}

#[test]
fn doctor_reports_locked_safe_diagnostics_and_exit_codes() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);

    let mut missing_output = Vec::new();
    let code = run_with_context(
        Cli::try_parse_from(["locket", "doctor"])?,
        &context,
        &mut missing_output,
    )?;
    assert_eq!(code, 1);
    let missing_output = String::from_utf8(missing_output)?;
    assert!(missing_output.contains("fail project_resolution"));
    assert!(missing_output.contains("pass store_open_schema_bootstrap"));

    let mut init_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut init_output,
    )?;
    run_git(directory.path(), &["init"])?;
    let mut hook_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "install-hooks"])?,
        &context,
        &mut hook_output,
    )?;

    let mut doctor_output = Vec::new();
    let code =
        run_with_context(Cli::try_parse_from(["locket", "doctor"])?, &context, &mut doctor_output)?;
    assert_eq!(code, 0);
    let doctor_output = String::from_utf8(doctor_output)?;
    assert!(doctor_output.contains("pass locket_toml_parseability"));
    assert!(doctor_output.contains("pass sqlite_integrity"));
    assert!(doctor_output.contains("pass bundle_conflict_index"));
    assert!(doctor_output.contains("pass trusted_roots"));
    assert!(doctor_output.contains("skip audit_hmac_verification"));
    #[cfg(not(windows))]
    assert!(doctor_output.contains("skip agent_socket_path_spec"));
    #[cfg(windows)]
    assert!(doctor_output.contains("pass agent_socket_path_spec"));
    // The hardening check must surface every shipped mitigation. Tests
    // run as a child of cargo, so both helpers have been called at
    // process startup; the line is
    // `pass hardening: core_dumps=active memory_lock=active` on Unix
    // when both succeed and `warn` otherwise.
    let Some(hardening_line) = doctor_output.lines().find(|line| line.contains(" hardening:"))
    else {
        return Err("doctor must include a hardening check".into());
    };
    assert!(hardening_line.contains("core_dumps="));
    assert!(hardening_line.contains("memory_lock="));
    assert!(doctor_output.contains("summary:"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let doctor_metadata = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'DOCTOR'",
        [],
        |row| row.get::<_, String>(0),
    )?;
    let doctor_metadata: serde_json::Value = serde_json::from_str(&doctor_metadata)?;
    assert_eq!(doctor_metadata["action"], "DOCTOR");
    assert_eq!(doctor_metadata["status"], "SUCCESS");
    assert_eq!(doctor_metadata["fail_count"], 0);
    // Windows validates its named-pipe path above; Unix skips the socket check
    // when this isolated test has no agent data directory.
    assert_eq!(doctor_metadata["skip_count"], if cfg!(windows) { 6 } else { 7 });
    assert!(
        doctor_metadata["check_names"]
            .as_array()
            .is_some_and(|names| names.iter().any(|name| name == "sqlite_integrity"))
    );
    assert!(
        doctor_metadata["check_names"]
            .as_array()
            .is_some_and(|names| names.iter().any(|name| name == "bundle_conflict_index"))
    );
    assert!(
        doctor_metadata["check_names"]
            .as_array()
            .is_some_and(|names| names.iter().any(|name| name == "degraded_audit_log"))
    );
    assert!(
        doctor_metadata["check_names"]
            .as_array()
            .is_some_and(|names| names.iter().any(|name| name == "agent_socket_path_spec"))
    );
    assert!(!doctor_metadata.to_string().contains(directory.path().to_string_lossy().as_ref()));
    assert!(doctor_output.contains("pass degraded_audit_log: absent"));
    assert!(doctor_output.contains("skip agent_version_match: agent is not running"));
    Ok(())
}

#[test]
fn doctor_warns_when_degraded_audit_log_is_non_empty() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut init_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut init_output,
    )?;
    run_git(directory.path(), &["init"])?;

    // Seed the degraded-audit log with two metadata-only refusal rows.
    // Write at 0600 to mirror the production logger; otherwise the
    // `degraded_audit_log_perms` check would `fail` (non-critical) and
    // trip the exit code, masking the warn-only behavior under test.
    let degraded_log = directory.path().join(locket_platform::DEGRADED_AUDIT_LOG_FILENAME);
    fs::write(
        &degraded_log,
        "{\"schema_version\":1,\"action\":\"REVEAL\",\"status\":\"DENIED_LOCKED\",\"ts_unix_nanos\":1700000000000000000,\"failure_reason\":\"vault_locked\",\"command\":\"get --reveal\"}\n\
         {\"schema_version\":1,\"action\":\"COPY\",\"status\":\"DENIED_LOCKED\",\"ts_unix_nanos\":1700000000000000001,\"failure_reason\":\"vault_locked\",\"command\":\"agent.Copy\"}\n",
    )?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut perms = fs::metadata(&degraded_log)?.permissions();
        perms.set_mode(0o600);
        fs::set_permissions(&degraded_log, perms)?;
    }
    let bytes = fs::metadata(&degraded_log)?.len();

    let mut doctor_output = Vec::new();
    let code =
        run_with_context(Cli::try_parse_from(["locket", "doctor"])?, &context, &mut doctor_output)?;
    // `warn` alone does not trip the exit code; without other failures
    // `doctor` exits 0.
    assert_eq!(code, 0);
    let doctor_output = String::from_utf8(doctor_output)?;
    assert!(doctor_output.contains("warn degraded_audit_log:"));
    assert!(doctor_output.contains(&format!("bytes={bytes}")));
    assert!(doctor_output.contains("lines=2"));
    Ok(())
}

#[test]
fn open_store_rejects_older_store_without_writing_backups() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);
    let store_path = directory.path().join("store.db");
    {
        let older = locket_store::Store::open(&store_path)?;
        older.connection().execute("CREATE TABLE older_metadata(id TEXT PRIMARY KEY)", [])?;
    }

    let Err(error) = crate::open_store(&context) else {
        return Err("an older store must not open".into());
    };
    assert!(error.to_string().contains("does not migrate older stores"), "{error}");
    assert!(!directory.path().join("pre-migration-backups").exists());
    Ok(())
}

fn insert_expired_runtime_session_for_doctor(
    context: &RuntimeContext,
    root: &Path,
) -> Result<locket_store::Store, Box<dyn std::error::Error>> {
    let resolved = crate::resolve_project(&context.cwd)?.ok_or("project should resolve")?;
    let store = locket_store::Store::open(root.join("store.db"))?;
    let profile = store
        .get_profile_by_name(resolved.config.project_id.as_str(), "dev")?
        .ok_or("default profile should exist")?;
    store.insert_runtime_session(&locket_store::RuntimeSessionRecord {
        id: "lk_sess_expired_cli".to_owned(),
        project_id: resolved.config.project_id.to_string(),
        profile_id: profile.id,
        policy_name: Some("env_check".to_owned()),
        process_id: 42,
        process_start_time: 90,
        started_at: 1_000,
        ended_at: Some(2_000),
        exit_status: Some(0),
        secret_names: vec!["DATABASE_URL".to_owned()],
        spawn_audit_sequence: Some(1),
        completion_audit_sequence: Some(2),
    })?;
    Ok(store)
}

#[derive(Debug, Eq, PartialEq)]
struct ExpiredRuntimeSessionFields {
    policy_name: String,
    process_id: u32,
    process_start_time: i64,
    started_at: i64,
    ended_at: i64,
    exit_status: i32,
    secret_names_json: String,
    spawn_audit_sequence: u64,
    completion_audit_sequence: u64,
}

fn expired_runtime_session_preserved_fields(
    store: &locket_store::Store,
) -> Result<ExpiredRuntimeSessionFields, Box<dyn std::error::Error>> {
    Ok(store.connection().query_row(
        "SELECT policy_name, process_id, process_start_time, started_at, ended_at, exit_status,
                secret_names_json, spawn_audit_sequence, completion_audit_sequence
         FROM runtime_sessions
         WHERE id = 'lk_sess_expired_cli'",
        [],
        |row| {
            Ok(ExpiredRuntimeSessionFields {
                policy_name: row.get(0)?,
                process_id: row.get(1)?,
                process_start_time: row.get(2)?,
                started_at: row.get(3)?,
                ended_at: row.get(4)?,
                exit_status: row.get(5)?,
                secret_names_json: row.get(6)?,
                spawn_audit_sequence: row.get::<_, i64>(7)?.cast_unsigned(),
                completion_audit_sequence: row.get::<_, i64>(8)?.cast_unsigned(),
            })
        },
    )?)
}

#[test]
fn doctor_reports_and_prunes_expired_runtime_session_secret_names()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "config",
            "set",
            "runtime.session_secret_name_retention",
            "1s",
        ])?,
        &context,
        &mut Vec::new(),
    )?;
    let store = insert_expired_runtime_session_for_doctor(&context, directory.path())?;

    let mut report_output = Vec::new();
    let report_code =
        run_with_context(Cli::try_parse_from(["locket", "doctor"])?, &context, &mut report_output)?;
    assert_eq!(report_code, 0);
    let report_output = String::from_utf8(report_output)?;
    assert!(
        report_output
            .contains("warn runtime_session_secret_name_retention: expired_secret_name_rows=1"),
        "{report_output}"
    );
    assert!(
        report_output.contains("prune_with=locket doctor --prune-runtime-session-secret-names")
    );
    assert!(!report_output.contains("DATABASE_URL"));

    let retained: String = store.connection().query_row(
        "SELECT secret_names_json FROM runtime_sessions WHERE id = 'lk_sess_expired_cli'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(retained, r#"["DATABASE_URL"]"#);

    let mut prune_output = Vec::new();
    let prune_code = run_with_context(
        Cli::try_parse_from(["locket", "doctor", "--prune-runtime-session-secret-names"])?,
        &context,
        &mut prune_output,
    )?;
    assert_eq!(prune_code, 0);
    let prune_output = String::from_utf8(prune_output)?;
    assert!(
        prune_output.contains(
            "pass runtime_session_secret_name_retention: expired_secret_name_rows=1 pruned_secret_name_rows=1"
        ),
        "{prune_output}"
    );
    assert!(!prune_output.contains("DATABASE_URL"));

    let preserved = expired_runtime_session_preserved_fields(&store)?;
    assert_eq!(
        preserved,
        ExpiredRuntimeSessionFields {
            policy_name: "env_check".to_owned(),
            process_id: 42,
            process_start_time: 90,
            started_at: 1_000,
            ended_at: 2_000,
            exit_status: 0,
            secret_names_json: "[]".to_owned(),
            spawn_audit_sequence: 1,
            completion_audit_sequence: 2,
        }
    );

    let doctor_metadata = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'DOCTOR' ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get::<_, String>(0),
    )?;
    let doctor_metadata: serde_json::Value = serde_json::from_str(&doctor_metadata)?;
    assert!(doctor_metadata["check_names"].as_array().is_some_and(|names| {
        names.iter().any(|name| name == "runtime_session_secret_name_retention")
    }));
    assert!(!doctor_metadata.to_string().contains("DATABASE_URL"));
    Ok(())
}

#[test]
fn debug_bundle_redacted_writes_metadata_only_summary() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = RuntimeContext {
        agent_data_dir: Some(directory.path().join("custom-agent-dir")),
        ..test_context(&directory)
    };
    let mut init_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut init_output,
    )?;
    let output_path = directory.path().join("bundle.tar.gz");

    let mut bundle_output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "debug",
            "bundle",
            "--redacted",
            "--output",
            output_path.to_str().ok_or("utf8 path")?,
        ])?,
        &context,
        &mut bundle_output,
    )?;
    assert!(String::from_utf8(bundle_output)?.contains("redacted: yes"));

    let bundle = read_debug_bundle_json(&output_path)?;
    assert!(bundle.contains("\"redacted\": true"));
    assert!(bundle.contains("\"project\""));
    assert!(bundle.contains("\"diagnostics\""));
    assert!(bundle.contains("\"store_path_hash\""));
    assert!(!bundle.contains("custom-agent-dir"));
    assert!(!bundle.contains(directory.path().to_string_lossy().as_ref()));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let mode = fs::metadata(&output_path)?.permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
    }
    Ok(())
}

#[test]
fn debug_bundle_uses_privacy_aliases_when_configured() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut init_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut init_output,
    )?;
    let mut config_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "config", "set", "privacy.redact_names", "true"])?,
        &context,
        &mut config_output,
    )?;
    let output_path = directory.path().join("private-bundle.tar.gz");

    let mut bundle_output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "debug",
            "bundle",
            "--redacted",
            "--output",
            output_path.to_str().ok_or("utf8 path")?,
        ])?,
        &context,
        &mut bundle_output,
    )?;

    let bundle = read_debug_bundle_json(&output_path)?;
    assert!(bundle.contains("project-"));
    assert!(bundle.contains("profile-"));
    assert!(!bundle.contains("\"app\""));
    assert!(!bundle.contains("\"dev\""));
    assert!(!bundle.contains("name=app"));
    assert!(!bundle.contains("name=dev"));
    Ok(())
}

#[test]
fn debug_bundle_default_output_uses_user_diagnostics_dir() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut init_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut init_output,
    )?;

    let mut bundle_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "debug", "bundle", "--redacted"])?,
        &context,
        &mut bundle_output,
    )?;
    let bundle_output = String::from_utf8(bundle_output)?;
    let path_line = bundle_output
        .lines()
        .find_map(|line| line.strip_prefix("debug_bundle: "))
        .ok_or("missing debug bundle path")?;
    let output_path = PathBuf::from(path_line);
    assert!(output_path.starts_with(directory.path().join("diagnostics")));
    assert_eq!(output_path.extension().and_then(OsStr::to_str), Some("gz"));
    assert!(!output_path.starts_with(directory.path().join(".git")));
    assert!(bundle_output.contains("redacted: yes"));

    let bundle = read_debug_bundle_json(&output_path)?;
    assert!(bundle.contains("\"redacted\": true"));
    assert!(!bundle.contains(directory.path().to_string_lossy().as_ref()));
    Ok(())
}

#[test]
#[cfg(unix)]
fn debug_bundle_explicit_output_keeps_parent_permissions() -> Result<(), Box<dyn std::error::Error>>
{
    use std::os::unix::fs::PermissionsExt;

    let directory = tempdir()?;
    let context = test_context(&directory);
    let parent = directory.path().join("exports");
    fs::create_dir(&parent)?;
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o750))?;
    let path = parent.join("report.tar.gz");
    let args = ["locket", "debug", "bundle", "--redacted", "--output", "exports/report.tar.gz"];
    run_with_context(Cli::try_parse_from(args)?, &context, &mut Vec::new())?;
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(&parent)?.permissions().mode() & 0o777, 0o750);
    assert_error_contains(
        run_with_context(Cli::try_parse_from(args)?, &context, &mut Vec::new()).map(|_| ()),
        "debug bundle output already exists",
    );
    assert_eq!(fs::metadata(&parent)?.permissions().mode() & 0o777, 0o750);
    Ok(())
}

#[test]
fn doctor_reports_metadata_checks_when_master_key_is_unavailable()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let locked = test_context_with_key_store(&directory, Arc::new(UnavailableMasterKeyStore));
    let mut output = Vec::new();
    let code = run_with_context(Cli::try_parse_from(["locket", "doctor"])?, &locked, &mut output)?;
    assert!(code <= 1, "unexpected critical status {code}");
    let output = String::from_utf8(output)?;
    assert!(output.contains("pass sqlite_integrity"));
    assert!(output.contains("skip audit_hmac_verification"));
    assert!(output.contains("summary:"));
    Ok(())
}

#[test]
fn debug_bundle_refuses_to_overwrite_existing_output() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let output_path = directory.path().join("existing.tar.gz");
    fs::write(&output_path, "existing")?;

    let mut bundle_output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from([
            "locket",
            "debug",
            "bundle",
            "--redacted",
            "--output",
            output_path.to_str().ok_or("utf8 path")?,
        ])?,
        &context,
        &mut bundle_output,
    );
    assert_error_contains(result.map(|_| ()), "debug bundle output already exists");
    assert_eq!(fs::read_to_string(output_path)?, "existing");
    Ok(())
}

#[test]
fn doctor_reports_damaged_metadata_and_untrusted_clone_without_values()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let source = directory.path().join("source");
    let clone = directory.path().join("clone");
    fs::create_dir(&source)?;
    fs::create_dir(&clone)?;
    let context = test_context_with_secret_value(&directory, "doctor-synthetic-canary");
    let source_context = RuntimeContext { cwd: source.clone(), ..context.clone() };
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--no-passkey", "--no-device"])?,
        &source_context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "set", "SERVICE_KEY"])?,
        &source_context,
        &mut Vec::new(),
    )?;
    fs::copy(source.join("locket.toml"), clone.join("locket.toml"))?;
    run_git(&clone, &["init", "-q"])?;
    let store = crate::open_store(&context)?;
    store.connection().execute("DROP INDEX secrets_bundle_conflict_idx", [])?;
    store
        .connection()
        .execute("CREATE INDEX secrets_bundle_conflict_idx ON secrets(project_id, name)", [])?;
    fs::write(&context.config_path, "[runtime]\nsession_secret_name_retention = false\n")?;
    let mut output = Vec::new();
    let context = RuntimeContext { cwd: clone, ..context };
    let code = run_with_context(Cli::try_parse_from(["locket", "doctor"])?, &context, &mut output)?;
    assert_eq!(code, 2);
    let output = String::from_utf8(output)?;
    for diagnostic in [
        "fail bundle_conflict_index: unexpected secrets_bundle_conflict_idx columns=project_id,name",
        "fail trusted_roots: current_root_trusted=no",
        "fail runtime_session_secret_name_retention:",
        "warn .gitignore: missing",
        "warn pre_commit_hook: missing",
    ] {
        assert!(output.contains(diagnostic), "missing check {diagnostic:?}");
    }
    assert!(!output.contains("doctor-synthetic-canary"));
    assert_eq!(
        store.connection().query_row(
            "SELECT status FROM audit_log WHERE action = 'DOCTOR' ORDER BY sequence DESC LIMIT 1",
            [],
            |row| row.get::<_, String>(0)
        )?,
        "FAILED",
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn agent_status_removes_unreachable_live_pid_metadata_without_signaling()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let pid_path = crate::agent_pid_path(&context);
    let pid = std::process::id();
    fs::write(&pid_path, format!("{pid}\n"))?;
    let mut output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "agent", "status"])?, &context, &mut output)?;
    let text = String::from_utf8(output)?;
    assert!(text.contains("agent: stopped"));
    assert!(text.contains(&format!("last_known_pid: {pid}")));
    assert!(text.contains("lock_state: unknown"));
    assert!(text.contains("active_profile: dev"));
    assert!(!pid_path.exists());

    // An unparsable identifier cannot be mistaken for a process to terminate.
    fs::write(&pid_path, "no-pid\n")?;
    let mut output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "agent", "stop"])?, &context, &mut output)?;
    assert!(String::from_utf8(output)?.contains("removed_stale_pid: yes"));
    assert!(!pid_path.exists());
    Ok(())
}

#[test]
fn agent_logs_accepts_minimum_unix_nanosecond_timestamp() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);
    fs::write(
        crate::agent_log_path(&context),
        format!(
            "{}\n",
            json!({"timestamp": 1, "action": "fixture", "grant_token": "log-synthetic-canary"})
        ),
    )?;
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "agent", "logs", "--since=-9223372036854775808"])?,
        &context,
        &mut output,
    )?;
    let output = String::from_utf8(output)?;
    let event: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(event["action"], "fixture");
    assert!(!output.contains("log-synthetic-canary"));
    Ok(())
}

#[test]
fn doctor_reports_legacy_automation_client_records_once_from_any_directory()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let store = crate::open_store(&context)?;
    store.insert_project_if_absent("legacy-project", "legacy", 1)?;
    store.connection().execute_batch(
        "INSERT INTO automation_clients(
            id, project_id, name, public_key, fingerprint, storage, allowed_actions_json,
            allowed_policies_json, created_at, revoked_at
         ) VALUES
            ('old-active', 'legacy-project', 'active', zeroblob(32), 'active', 'external', '[]', '[]', 1, NULL),
            ('old-revoked', 'legacy-project', 'revoked', zeroblob(32), 'revoked', 'external', '[]', '[]', 1, 2);",
    )?;
    let mut output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "doctor", "--json"])?, &context, &mut output)?;
    let report: serde_json::Value = serde_json::from_slice(&output)?;
    let notices: Vec<_> = report["checks"]
        .as_array()
        .ok_or("missing checks")?
        .iter()
        .filter(|check| check["name"] == "legacy_automation_clients")
        .collect();
    assert_eq!(notices.len(), 1);
    assert_eq!(
        notices[0]["detail"],
        "2 automation client records remain from before 0.4; they no longer grant access (run `locket doctor --fix` to remove them)"
    );
    assert_eq!(store.count_legacy_automation_clients()?, 2);
    output.clear();
    run_with_context(
        Cli::try_parse_from(["locket", "doctor", "--fix", "--json"])?,
        &context,
        &mut output,
    )?;
    let report: serde_json::Value = serde_json::from_slice(&output)?;
    assert!(report["checks"].as_array().ok_or("missing checks")?.iter().any(|check| {
        check["name"] == "legacy_automation_clients"
            && check["detail"] == "removed 2 legacy automation client record(s) and 0 stored key(s)"
    }));
    assert_eq!(store.count_legacy_automation_clients()?, 0);
    output.clear();
    run_with_context(Cli::try_parse_from(["locket", "doctor", "--json"])?, &context, &mut output)?;
    let report: serde_json::Value = serde_json::from_slice(&output)?;
    assert!(
        !report["checks"]
            .as_array()
            .ok_or("missing checks")?
            .iter()
            .any(|check| { check["name"] == "legacy_automation_clients" })
    );
    Ok(())
}

#[test]
fn check_summary_uses_metadata_when_the_master_key_is_unavailable()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--profile", "dev", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let resolved = crate::require_project(&context)?;
    context.key_store.delete_master_key(resolved.config.project_id.as_str())?;
    let mut output = Vec::new();
    assert_eq!(
        run_with_context(Cli::try_parse_from(["locket", "check"])?, &context, &mut output)?,
        0
    );
    assert_eq!(
        String::from_utf8(output)?,
        "Vault projects: 1\nIndexed duplicate groups: 0\ndev: 0 missing, 0 stale, 0 expired, 0 expiring soon\n"
    );
    Ok(())
}
