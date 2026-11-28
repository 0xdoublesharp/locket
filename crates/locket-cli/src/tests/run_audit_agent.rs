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
    run(&fixture.context, &["policy", "allow", "dev", "API_KEY"])?;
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
    assert_eq!(metadata["secret_names"], json!(["API_KEY"]));
    assert!(!metadata.to_string().contains("run-audit-fixture-value"));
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
fn explicit_lock_during_a_run_discards_the_audit_reservation() -> TestResult {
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
    // run reports the lost audit row instead of writing it.
    assert!(result.is_err(), "{result:?}");
    assert_eq!(run_policy_rows(&fixture.context)?, Vec::new());
    Ok(())
}
