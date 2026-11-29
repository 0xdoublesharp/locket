//! `RUN_POLICY` audit capability acquired before the child spawns.
//!
//! With the agent holding the vault unlocked, `locket run` reserves its audit
//! row in the agent: the CLI reads no keychain item and a run that outlives
//! the unlock still records its outcome.
#![cfg(unix)]
#[allow(unused_imports)]
use super::*;

use super::agent_fixture::{FixtureAgent, RefusingKeyStore};
use crate::CliError;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

fn run(context: &RuntimeContext, args: &[&str]) -> Result<(u8, String), CliError> {
    let mut output = Vec::new();
    let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))
        .map_err(|error| crate::invalid_reference_error(error.to_string()))?;
    let code = run_with_context(cli, context, &mut output)?;
    Ok((code, String::from_utf8_lossy(&output).into_owned()))
}

struct RunFixture {
    project: tempfile::TempDir,
    _agent_dir: tempfile::TempDir,
    keys: Arc<RefusingKeyStore>,
    context: RuntimeContext,
}

/// A project with an imported `API_KEY` and an agent-aware context.
fn fixture() -> TestResult<RunFixture> {
    use std::os::unix::fs::PermissionsExt;

    let project = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let local = test_context_with_key_store(&project, keys.clone());
    run(&local, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
    fs::write(project.path().join(".env"), "API_KEY=run-audit-fixture-value\n")?;
    run(&local, &["import", ".env", "--keep"])?;
    let agent_dir = tempfile::Builder::new().prefix("r").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let context = RuntimeContext {
        agent_data_dir: Some(agent_dir.path().into()),
        ..test_context_with_key_store(&project, keys.clone())
    };
    Ok(RunFixture { project, _agent_dir: agent_dir, keys, context })
}

fn run_policy_rows(context: &RuntimeContext) -> TestResult<Vec<(String, serde_json::Value)>> {
    let store = locket_store::Store::open(&context.store_path)?;
    let mut statement = store.connection().prepare(
        "SELECT status, metadata_json FROM audit_log WHERE action = 'RUN_POLICY' ORDER BY sequence",
    )?;
    let rows = statement
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(status, metadata)| Ok((status, serde_json::from_str(&metadata)?)))
        .collect()
}

#[test]
fn agent_unlocked_run_writes_its_audit_row_without_keychain_reads() -> TestResult {
    let fixture = fixture()?;
    let agent = FixtureAgent::start(&fixture.context)?;
    // The agent accepts policy snapshots only while the vault is unlocked.
    FixtureAgent::unlock(&fixture.context)?;
    run(&fixture.context, &["policy", "add", "dev", "--", "/bin/sh", "-c", "exit 0"])?;
    fixture.keys.start_refusing();

    let result = run(&fixture.context, &["run", "dev"]);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(loads, 0, "an agent-unlocked run must not read the keychain");

    let rows = run_policy_rows(&fixture.context)?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (status, metadata) = &rows[0];
    assert_eq!(status, "SUCCESS");
    assert_eq!(metadata["status"], "SUCCESS");
    assert_eq!(metadata["policy"], "dev");
    assert_eq!(metadata["ended_by"], "exit");
    assert!(!metadata.to_string().contains("run-audit-fixture-value"));
    Ok(())
}

#[test]
fn an_agent_reserved_verify_for_run_is_observed_by_the_agent() -> TestResult {
    let fixture = fixture()?;
    let agent = FixtureAgent::start(&fixture.context)?;
    FixtureAgent::unlock(&fixture.context)?;
    run(&fixture.context, &["policy", "add", "dev", "--", "/bin/sleep", "30"])?;
    fixture.keys.start_refusing();
    let result = run(&fixture.context, &["run", "dev", "--verify-for", "2s"]);
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    let rows = run_policy_rows(&fixture.context)?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let (status, metadata) = &rows[0];
    assert_eq!(status, "SUCCESS", "{metadata}");
    assert_eq!(metadata["ended_by"], "deadline", "{metadata}");
    assert_eq!(metadata["observed_by_agent"], true, "{metadata}");
    let observed = metadata["observed_uptime_ms"].as_u64().ok_or("observed_uptime_ms")?;
    assert!(observed >= 1_500, "{metadata}");
    Ok(())
}

#[test]
fn a_transient_agent_append_failure_is_retried_without_keychain_reads() -> TestResult {
    let fixture = fixture()?;
    let agent = FixtureAgent::start(&fixture.context)?;
    FixtureAgent::unlock(&fixture.context)?;
    run(&fixture.context, &["policy", "add", "dev", "--", "/bin/sh", "-c", "exit 0"])?;
    fixture.keys.start_refusing();
    // The agent's first append fails; the reservation must survive it.
    agent.fail_next_run_audit_appends(1)?;

    let result = run(&fixture.context, &["run", "dev"]);
    let loads = fixture.keys.loads();
    let live = agent.live_run_audits();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(loads, 0, "a retried record must not fall back to the keychain");
    assert_eq!(live?, 0, "the retry consumed the reservation");
    let rows = run_policy_rows(&fixture.context)?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "SUCCESS");
    Ok(())
}

#[test]
fn run_refuses_an_agent_of_another_version_before_anything_else() -> TestResult {
    use super::agent_fixture::{OLD_AGENT_VERSION, RESTART_HINT, ScriptedAgent};

    let fixture = fixture()?;
    let marker = fixture.project.path().join("spawned");
    let script = format!("touch '{}'", marker.display());
    run(&fixture.context, &["policy", "add", "dev", "--", "/bin/sh", "-c", &script])?;
    let project_id = crate::require_project(&fixture.context)?.config.project_id.to_string();
    for lock_state in ["unlocked", "locked"] {
        let agent = ScriptedAgent::status_then(
            &fixture.context,
            json!({
                "agent_version": OLD_AGENT_VERSION,
                "lock_state": lock_state,
                "project_id": project_id,
            }),
            locket_agent::ResponseEnvelope::Error(locket_agent::ErrorEnvelope::new(
                "x",
                "ProtocolError",
                "unknown agent method",
                false,
            )),
        )?;
        let reader = super::fleet_batch::ScriptedReader::new(&[], true);
        let context =
            RuntimeContext { confirmation_reader: reader.clone(), ..fixture.context.clone() };
        fixture.keys.start_refusing();
        let error = run(&context, &["run", "dev"]).err().ok_or("older agent was accepted")?;
        let message = error.to_string();
        assert!(message.contains(RESTART_HINT), "{lock_state}: {message}");
        assert!(message.contains(OLD_AGENT_VERSION), "{lock_state}: {message}");
        assert!(agent.only_status_requests(), "{lock_state}: {:?}", agent.methods());
        assert_eq!(reader.prompts(), Vec::<String>::new(), "{lock_state}");
        assert_eq!(fixture.keys.loads(), 0, "{lock_state}: no per-run keychain fallback");
        assert!(!marker.exists(), "{lock_state}: the child was spawned");
    }
    assert_eq!(run_policy_rows(&fixture.context)?, Vec::new());
    Ok(())
}

#[test]
fn run_that_outlives_the_agent_unlock_still_writes_its_audit_row() -> TestResult {
    let fixture = fixture()?;
    let started = fixture.project.path().join("started");
    let release = fixture.project.path().join("release");
    let script = "touch \"$0\"; i=0; while [ ! -f \"$1\" ] && [ \"$i\" -lt 200 ]; do sleep 0.05; i=$((i+1)); done";
    let agent = FixtureAgent::start(&fixture.context)?;
    FixtureAgent::unlock(&fixture.context)?;
    run(
        &fixture.context,
        &[
            "policy",
            "add",
            "dev",
            "--",
            "/bin/sh",
            "-c",
            script,
            started.to_str().ok_or("path")?,
            release.to_str().ok_or("path")?,
        ],
    )?;
    fixture.keys.start_refusing();
    let project_id = crate::require_project(&fixture.context)?.config.project_id.to_string();

    let context = fixture.context.clone();
    let child = std::thread::spawn(move || run(&context, &["run", "dev"]));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !started.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(started.exists(), "policy child never started");
    // The unlock TTL elapses while the child is still running.
    assert_eq!(agent.expire_all_unlocks()?, 1);
    assert!(!agent.is_unlocked(&project_id)?);
    fs::write(&release, "")?;
    let result = child.join().map_err(|_| "run thread panicked")?;
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(loads, 0, "recording the run must not fall back to the keychain");

    let rows = run_policy_rows(&fixture.context)?;
    assert_eq!(rows.len(), 1, "the run's audit row was lost: {rows:?}");
    assert_eq!(rows[0].0, "SUCCESS");
    assert_eq!(rows[0].1["ended_by"], "exit");
    Ok(())
}

#[test]
fn explicit_lock_during_a_run_spools_the_row_until_a_writer_holds_the_audit_key() -> TestResult {
    let fixture = fixture()?;
    let started = fixture.project.path().join("started");
    let release = fixture.project.path().join("release");
    let script = "touch \"$0\"; i=0; while [ ! -f \"$1\" ] && [ \"$i\" -lt 200 ]; do sleep 0.05; i=$((i+1)); done";
    let agent = FixtureAgent::start(&fixture.context)?;
    FixtureAgent::unlock(&fixture.context)?;
    run(
        &fixture.context,
        &[
            "policy",
            "add",
            "dev",
            "--",
            "/bin/sh",
            "-c",
            script,
            started.to_str().ok_or("path")?,
            release.to_str().ok_or("path")?,
        ],
    )?;
    fixture.keys.start_refusing();
    let project_id = crate::require_project(&fixture.context)?.config.project_id.to_string();

    let context = fixture.context.clone();
    let child = std::thread::spawn(move || run(&context, &["run", "dev"]));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !started.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    assert!(started.exists(), "policy child never started");
    let _: serde_json::Value = crate::commands::exec::run::agent_invoke(
        &fixture.context,
        locket_agent::AgentMethod::Lock,
        &json!({"project_id": project_id}),
        "lock during run test",
    )?;
    fs::write(&release, "")?;
    let result = child.join().map_err(|_| "run thread panicked")?;
    agent.stop()?;
    // The agent no longer holds the audit key, and the keychain refuses: the
    // run reports that its row could not be written, and spools it.
    assert!(result.is_err(), "{result:?}");
    assert_eq!(run_policy_rows(&fixture.context)?, Vec::new());
    let pending = locket_store::list_pending_run_audits(&fixture.context.store_path);
    assert_eq!(pending.len(), 1, "{pending:?}");
    let (path, row) = &pending[0];
    let row = row.as_ref().ok_or("pending row unreadable")?;
    assert_eq!(row.project_id, project_id);
    assert_eq!(row.metadata["ended_by"], "exit");
    assert!(!fs::read_to_string(path)?.contains("run-audit-fixture-value"));
    {
        use std::os::unix::fs::PermissionsExt as _;
        assert_eq!(fs::metadata(path)?.permissions().mode() & 0o777, 0o600);
    }

    // Doctor reports the spooled row while the keychain still refuses.
    let (_, report) = run(&fixture.context, &["doctor"])?;
    assert!(report.contains("warn run_audit_pending: 1 RUN_POLICY row(s)"), "{report}");
    assert!(path.exists());

    // The next run that holds the audit key records it once, delayed, with
    // its original timestamp, before its own row.
    fixture.keys.stop_refusing();
    let local = RuntimeContext { agent_data_dir: None, ..fixture.context.clone() };
    let (code, output) = run(&local, &["run", "dev"])?;
    assert_eq!(code, 0, "{output}");
    assert!(!path.exists(), "the spooled row was not flushed");
    let rows = run_policy_rows(&fixture.context)?;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].1["run_id"], row.run_id.as_str());
    assert_eq!(rows[0].1["delayed"], true);
    assert!(rows[1].1.get("delayed").is_none(), "{:?}", rows[1]);
    let timestamp: i64 =
        locket_store::Store::open(&fixture.context.store_path)?.connection().query_row(
            "SELECT timestamp FROM audit_log WHERE action = 'RUN_POLICY' ORDER BY sequence LIMIT 1",
            [],
            |sql_row| sql_row.get(0),
        )?;
    assert_eq!(timestamp, row.timestamp);
    // Flushed exactly once.
    run(&local, &["run", "dev"])?;
    assert_eq!(run_policy_rows(&fixture.context)?.len(), 3);
    let (_, report) = run(&local, &["doctor"])?;
    assert!(report.contains("pass run_audit_pending: none"), "{report}");
    Ok(())
}

#[test]
fn the_agent_records_a_spooled_row_when_it_next_reserves_one_for_the_project() -> TestResult {
    let fixture = fixture()?;
    let agent = FixtureAgent::start(&fixture.context)?;
    FixtureAgent::unlock(&fixture.context)?;
    run(&fixture.context, &["policy", "add", "dev", "--", "/bin/sh", "-c", "exit 0"])?;
    let project_id = crate::require_project(&fixture.context)?.config.project_id.to_string();
    let profile_id = crate::open_store(&fixture.context)?
        .get_profile_by_name(&project_id, "dev")?
        .ok_or("dev profile")?
        .id;
    let mut fields = run_audit_fields("lk_run_spooled_earlier");
    fields.status = locket_agent::RunPolicyAuditStatus::Failed;
    locket_store::write_pending_run_audit(
        &fixture.context.store_path,
        &locket_store::PendingRunAudit {
            project_id,
            profile_id,
            run_id: fields.run_id.clone(),
            status: "FAILED".to_owned(),
            metadata: fields.metadata_json(),
            timestamp: 1_000,
        },
    )?;
    fixture.keys.start_refusing();
    let result = run(&fixture.context, &["run", "dev"]);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(loads, 0, "the agent path read the keychain");
    let rows = run_policy_rows(&fixture.context)?;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].1["run_id"], "lk_run_spooled_earlier");
    assert_eq!(rows[0].1["delayed"], true);
    assert_eq!(locket_store::list_pending_run_audits(&fixture.context.store_path), Vec::new());
    Ok(())
}

fn run_audit_fields(run_id: &str) -> locket_agent::RunPolicyAudit {
    locket_agent::RunPolicyAudit {
        run_id: run_id.to_owned(),
        policy_digest: None,
        status: locket_agent::RunPolicyAuditStatus::Success,
        policy: "dev".to_owned(),
        command_type: locket_agent::RunCommandType::Argv,
        env_mode: "minimal".to_owned(),
        override_behavior: "locket".to_owned(),
        override_explicit: false,
        secret_names: Vec::new(),
        secrets: Vec::new(),
        allowed_secret_names: Vec::new(),
        required_secret_names: Vec::new(),
        external_env_sources: Vec::new(),
        external_env_names: Vec::new(),
        confirmation_source: None,
        user_verification: locket_agent::RunUserVerificationAudit {
            required: false,
            satisfied: false,
            method: None,
        },
        child_exit: Some(0),
        insecure_argv: false,
        run_end: None,
        grant: None,
        failure_reason: None,
    }
}

#[test]
fn a_lost_record_reply_does_not_make_the_fallback_write_a_second_row() -> TestResult {
    let fixture = fixture()?;
    let agent = FixtureAgent::start(&fixture.context)?;
    FixtureAgent::unlock(&fixture.context)?;
    run(&fixture.context, &["policy", "add", "dev", "--", "/bin/sh", "-c", "exit 0"])?;
    fixture.keys.start_refusing();
    let (code, output) = run(&fixture.context, &["run", "dev"])?;
    assert_eq!(code, 0, "{output}");
    let rows = run_policy_rows(&fixture.context)?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let run_id = rows[0].1["run_id"].as_str().ok_or("run id")?.to_owned();
    assert!(rows[0].1["policy_digest"].as_str().is_some_and(|digest| digest.len() == 64));

    // The agent committed the row, but the CLI never saw the reply: its
    // record call fails and it falls back. The fallback finds the run's row
    // and writes no second one, without reading the keychain.
    let resolved = crate::require_project(&fixture.context)?;
    let mut store = crate::open_store(&fixture.context)?;
    let profile = store
        .get_profile_by_name(resolved.config.project_id.as_str(), "dev")?
        .ok_or("dev profile")?;
    let process = locket_platform::current_process_binding()?;
    let writer = crate::commands::exec::run_audit::RunAuditWriter::Agent {
        reservation_id: "lk_runaudit_lost_reply".to_owned(),
        binding: locket_agent::GrantBinding::new(process.pid, process.process_start_time),
    };
    let loads = fixture.keys.loads();
    let result =
        writer.write(&fixture.context, &mut store, &resolved, &profile, &run_audit_fields(&run_id));
    let fallback_loads = fixture.keys.loads() - loads;
    agent.stop()?;
    result?;
    assert_eq!(fallback_loads, 0, "a recorded run must not reach for the keychain");
    assert_eq!(run_policy_rows(&fixture.context)?.len(), 1);

    // A run whose row is genuinely missing still falls back to the keychain.
    let writer = crate::commands::exec::run_audit::RunAuditWriter::Agent {
        reservation_id: "lk_runaudit_lost_reply".to_owned(),
        binding: locket_agent::GrantBinding::new(process.pid, "start"),
    };
    let missing = writer.write(
        &fixture.context,
        &mut store,
        &resolved,
        &profile,
        &run_audit_fields("lk_run_never_recorded"),
    );
    assert!(missing.is_err(), "the refusing keychain must surface: {missing:?}");
    assert_eq!(run_policy_rows(&fixture.context)?.len(), 1);
    Ok(())
}

#[test]
fn the_local_writer_appends_one_row_per_run_id() -> TestResult {
    let fixture = fixture()?;
    let resolved = crate::require_project(&fixture.context)?;
    let mut store = crate::open_store(&fixture.context)?;
    let project_id = resolved.config.project_id.to_string();
    let profile = store.get_profile_by_name(&project_id, "dev")?.ok_or("dev profile")?;
    let key = || {
        crate::load_project_key(
            &fixture.context,
            &store,
            &project_id,
            locket_crypto::KeyPurpose::Audit,
        )
    };
    let first = crate::commands::exec::run_audit::RunAuditWriter::Local(key()?);
    let second = crate::commands::exec::run_audit::RunAuditWriter::Local(key()?);
    let fields = run_audit_fields("lk_run_once");
    first.write(&fixture.context, &mut store, &resolved, &profile, &fields)?;
    second.write(&fixture.context, &mut store, &resolved, &profile, &fields)?;
    assert_eq!(run_policy_rows(&fixture.context)?.len(), 1);
    Ok(())
}

#[test]
fn a_shared_secret_policy_still_reserves_its_audit_row_in_the_agent() -> TestResult {
    let fixture = fixture()?;
    let started = fixture.project.path().join("started");
    let release = fixture.project.path().join("release");
    let writer = RuntimeContext {
        secret_value_reader: Arc::new(StaticSecretValueReader::new("shared-run-fixture-value")),
        ..fixture.context.clone()
    };
    run(&writer, &["shared", "init"])?;
    run(&writer, &["set", "GLOBAL_TOKEN", "--project", "@shared"])?;
    let script = format!(
        "test \"$GLOBAL_TOKEN\" = shared-run-fixture-value || exit 3; touch '{}'; i=0; \
         while [ ! -f '{}' ] && [ \"$i\" -lt 200 ]; do sleep 0.05; i=$((i+1)); done",
        started.display(),
        release.display()
    );
    let argv = toml::Value::try_from(vec!["/bin/sh", "-c", &script])?;
    let toml_path = fixture.project.path().join("locket.toml");
    let source = fs::read_to_string(&toml_path)?;
    fs::write(
        &toml_path,
        format!("{source}\n[commands.check]\nargv={argv}\nshared_secrets=['GLOBAL_TOKEN']\n"),
    )?;
    let project_id = crate::require_project(&fixture.context)?.config.project_id.to_string();
    let shared_id = {
        let store = crate::open_store(&fixture.context)?;
        crate::commands::secrets::links::shared_vault_target(&store)?.0.id
    };

    let agent = FixtureAgent::start(&fixture.context)?;
    FixtureAgent::unlock(&fixture.context)?;
    FixtureAgent::unlock_vault(&fixture.context, &shared_id)?;
    // The agent accepts policy snapshots only while the vault is unlocked.
    super::approve_test_policy(&fixture.context, "check")?;
    // A fresh process: no master key cached from the setup above.
    let context = RuntimeContext {
        master_key_cache: crate::runtime::context::MasterKeyCache::new(),
        ..fixture.context.clone()
    };
    let before = fixture.keys.loads_for(&project_id);
    let child = std::thread::spawn(move || run(&context, &["run", "check"]));
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
    while !started.exists() && std::time::Instant::now() < deadline && !child.is_finished() {
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
    let reserved = agent.live_run_audits();
    fs::write(&release, "")?;
    let result = child.join().map_err(|_| "run thread panicked")?;
    let project_loads = fixture.keys.loads_for(&project_id) - before;
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert!(started.exists(), "policy child never started");
    // A local writer never reserves, so a live reservation mid-run shows the
    // audit key stayed in the agent.
    assert_eq!(reserved?, 1, "the run's audit row must be reserved in the agent");
    // The one read left is `@shared` value delivery proving access to the
    // consuming vault (`require_consumer_vault_access`), not the audit key.
    assert!(project_loads <= 1, "{project_loads} keychain reads for the project");
    let rows = run_policy_rows(&fixture.context)?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "SUCCESS");
    assert!(!rows[0].1.to_string().contains("shared-run-fixture-value"));
    Ok(())
}
