//! `fleet verify` readiness probes, env probes, logs, resume and summary.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use super::fleet_batch::{Fleet, audit_rows, cli, cli_result};
#[allow(unused_imports)]
use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Adds a service policy `dev` that sleeps, approved.
fn add_dev_policy(ctx: &RuntimeContext) -> TestResult {
    let (code, out) = cli(ctx, &["policy", "add", "dev", "--", "/bin/sleep", "30"])?;
    assert_eq!(code, 0, "{out}");
    Ok(())
}

/// Sets `ready_when` on the `dev` policy by editing `locket.toml`.
fn set_ready_when(ctx: &RuntimeContext, ready_when: &str) -> TestResult {
    let path = ctx.cwd.join("locket.toml");
    let mut document: toml::Table = toml::from_str(&fs::read_to_string(&path)?)?;
    let dev = document
        .get_mut("commands")
        .and_then(|commands| commands.get_mut("dev"))
        .and_then(toml::Value::as_table_mut)
        .ok_or("commands.dev")?;
    dev.insert("ready_when".to_owned(), toml::from_str(ready_when)?);
    fs::write(&path, toml::to_string(&document)?)?;
    Ok(())
}

/// A loopback HTTP responder answering every request with `status` until dropped.
struct Responder {
    port: u16,
    stop: Arc<AtomicBool>,
}

impl Responder {
    fn start(status: &'static str) -> TestResult<Self> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        listener.set_nonblocking(true)?;
        let port = listener.local_addr()?.port();
        let stop = Arc::new(AtomicBool::new(false));
        let flag = Arc::clone(&stop);
        std::thread::spawn(move || {
            while !flag.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        let _ignored = stream.set_nonblocking(false);
                        let mut request = [0_u8; 512];
                        let _ignored = stream.read(&mut request);
                        let _ignored =
                            write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
                    }
                    Err(_) => std::thread::sleep(std::time::Duration::from_millis(20)),
                }
            }
        });
        Ok(Self { port, stop })
    }
}

impl Drop for Responder {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

fn closed_port() -> TestResult<u16> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    Ok(listener.local_addr()?.port())
}

/// Runs `fleet verify --verify-for 2s --json` and returns the one result
/// and the `ready_when` the run's audit row recorded.
fn verify_with_probe(fleet: &Fleet) -> TestResult<(serde_json::Value, serde_json::Value)> {
    let (_, out) = cli_result(&fleet.base, &["fleet", "verify", "--verify-for", "2s", "--json"])?;
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    let result = verify["results"][0].clone();
    let rows = audit_rows(&fleet.base, "RUN_POLICY")?;
    let row = rows.last().ok_or_else(|| format!("no RUN_POLICY row: {out}"))?;
    Ok((result, row.1["ready_when"].clone()))
}

#[test]
fn ready_when_tcp_passes_only_when_the_port_answers() -> TestResult {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let open = listener.local_addr()?.port();
    for (port, expected) in [(open, "passed"), (closed_port()?, "failed")] {
        let fleet = Fleet::new()?;
        let alpha = fleet.project("alpha")?;
        add_dev_policy(&alpha)?;
        set_ready_when(&alpha, &format!("tcp = {port}"))?;
        approve_test_policy(&alpha, "dev")?;
        let (result, recorded) = verify_with_probe(&fleet)?;
        assert_eq!(result["status"], expected, "{result}");
        assert_eq!(result["ready_when"], expected, "{result}");
        assert_eq!(recorded, expected);
    }
    drop(listener);
    Ok(())
}

#[test]
fn ready_when_http_passes_on_2xx_and_fails_on_5xx() -> TestResult {
    for (status, expected) in [("200 OK", "passed"), ("503 Service Unavailable", "failed")] {
        let responder = Responder::start(status)?;
        let fleet = Fleet::new()?;
        let alpha = fleet.project("alpha")?;
        add_dev_policy(&alpha)?;
        set_ready_when(&alpha, &format!("http = 'http://localhost:{}/health'", responder.port))?;
        approve_test_policy(&alpha, "dev")?;
        let (result, recorded) = verify_with_probe(&fleet)?;
        assert_eq!(result["status"], expected, "{status}: {result}");
        assert_eq!(recorded, expected, "{status}");
        let rows = audit_rows(&fleet.base, "RUN_POLICY")?;
        let expected_row = if expected == "passed" { "SUCCESS" } else { "FAILED" };
        assert_eq!(rows.last().map(|row| row.0.as_str()), Some(expected_row));
    }
    Ok(())
}

#[test]
fn ready_when_needs_reapproval_and_refuses_a_non_loopback_target() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    add_dev_policy(&alpha)?;
    assert_eq!(fleet.state("alpha")?, "staged");
    set_ready_when(&alpha, "tcp = 3000")?;
    assert_eq!(fleet.state("alpha")?, "pending_approval", "a ready_when edit changes the digest");
    approve_test_policy(&alpha, "dev")?;
    assert_eq!(fleet.state("alpha")?, "staged");

    set_ready_when(&alpha, "http = 'http://example.com/health'")?;
    let (result, out) = cli_result(&alpha, &["policy", "refresh", "dev"])?;
    assert!(result.is_err(), "a non-loopback ready_when must be refused: {out}");
    let parsed = locket_core::PolicyDocument::from_toml_str(&fs::read_to_string(
        alpha.cwd.join("locket.toml"),
    )?);
    let message = parsed.err().map(|error| error.to_string()).unwrap_or_default();
    assert!(message.contains("ready_when"), "{message}");
    assert!(message.contains("other hosts are refused"), "{message}");
    Ok(())
}

/// Adds a check policy `test` running `script` with `API_KEY` allowed.
fn add_test_policy(ctx: &RuntimeContext, script: &str) -> TestResult {
    let (code, out) = cli(ctx, &["policy", "add", "test", "--", "/bin/sh", "-c", script])?;
    assert_eq!(code, 0, "{out}");
    let (code, out) = cli(ctx, &["policy", "allow", "test", "API_KEY"])?;
    assert_eq!(code, 0, "{out}");
    Ok(())
}

fn env_file_status(fleet: &Fleet, project: &str) -> TestResult<serde_json::Value> {
    let (_, out) = cli(&fleet.base, &["status", "--fleet", "--json"])?;
    let status: serde_json::Value = serde_json::from_str(&out)?;
    let row = status["projects"]
        .as_array()
        .ok_or("projects")?
        .iter()
        .find(|row| row["name"] == project)
        .ok_or("project row")?;
    Ok(row["env_files_on_disk"][0].clone())
}

#[test]
fn env_only_passes_on_matching_values_without_running_the_command() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    add_test_policy(&alpha, "touch ran-marker")?;

    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--env-only", "--json"])?;
    assert_eq!(code, 0, "{out}");
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    let result = &verify["results"][0];
    assert_eq!(result["kind"], "env_probe", "{result}");
    assert_eq!(result["status"], "passed", "{result}");
    assert_eq!(result["counted"], true, "{result}");
    assert_eq!(result["env_probe"]["checked"], serde_json::json!(["API_KEY"]), "{result}");
    assert!(!alpha.cwd.join("ran-marker").exists(), "the policy's command must not run");

    let rows = audit_rows(&fleet.base, "RUN_POLICY")?;
    let (status, metadata) = rows.last().ok_or("no RUN_POLICY row")?;
    assert_eq!(status, "SUCCESS");
    assert_eq!(metadata["verification"], "env_probe", "{metadata}");
    assert_eq!(metadata["env_probe"]["files"], serde_json::json!([".env"]), "{metadata}");
    assert!(!metadata.to_string().contains("alpha-fixture-value"), "{metadata}");

    assert_eq!(env_file_status(&fleet, "alpha")?["ready_by"], "env_probe");
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    let (_, text) = cli(&fleet.base, &["status", "--fleet"])?;
    assert!(text.contains(".env [ready by env probe, app start not verified"), "{text}");

    let archive_root = fleet.root().join("archive");
    let reader = super::fleet_batch::ScriptedReader::new(&[], false);
    let (_, out) = cli_result(
        &fleet.with_reader(&reader),
        &["archive", "--fleet", "--archive-root", archive_root.to_str().ok_or("path")?],
    )?;
    assert!(
        out.contains("alpha/.env [dev] -> ")
            && out.contains("(ready by env probe, app start not verified;"),
        "{out}"
    );

    // A real run still upgrades a file that is ready only by an env probe.
    let (_, out) = cli(&fleet.base, &["fleet", "verify", "--json"])?;
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(verify["results"][0]["kind"], "check", "{verify}");
    assert_eq!(verify["results"][0]["status"], "passed", "{verify}");
    assert!(alpha.cwd.join("ran-marker").exists());
    assert_eq!(env_file_status(&fleet, "alpha")?["ready_by"], "verified_run");
    Ok(())
}

#[test]
fn env_only_fails_naming_a_mismatched_key_and_never_its_value() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    add_test_policy(&alpha, "touch ran-marker")?;
    fs::write(alpha.cwd.join(".env"), "API_KEY=edited-after-import\n")?;

    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--env-only"])?;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("-> failed value differs from the file: API_KEY"), "{out}");
    assert!(!out.contains("edited-after-import") && !out.contains("alpha-fixture-value"), "{out}");
    assert!(out.contains("next: locket fleet verify --env-only --project alpha"), "{out}");
    assert!(out.contains("next: locket archive --fleet --without-verify alpha"), "{out}");
    assert!(!alpha.cwd.join("ran-marker").exists());
    assert_eq!(env_file_status(&fleet, "alpha")?["ready_by"], serde_json::Value::Null);
    let rows = audit_rows(&fleet.base, "RUN_POLICY")?;
    let (status, metadata) = rows.last().ok_or("no RUN_POLICY row")?;
    assert_eq!(status, "FAILED");
    assert_eq!(metadata["env_probe"]["mismatched"], serde_json::json!(["API_KEY"]));
    Ok(())
}

/// Points `[verify] log_dir` at `dir` with `keep_runs`.
fn configure_logs(fleet: &Fleet, dir: &Path, keep_runs: usize) -> TestResult {
    fs::write(
        &fleet.base.config_path,
        format!("[verify]\nlog_dir = {:?}\nkeep_runs = {keep_runs}\n", dir.display().to_string()),
    )?;
    Ok(())
}

#[test]
fn a_failed_run_shows_its_last_lines_on_a_fresh_line_and_logs_them_privately() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    add_test_policy(
        &alpha,
        "printf 'key=%s host=localhost\\n' \"$API_KEY\"; printf 'pull 10%%\\rpull 99%%'; exit 3",
    )?;
    let logs = fleet.root().join("verify-logs");
    configure_logs(&fleet, &logs, 2)?;
    fs::create_dir_all(&logs)?;
    for old in ["20200101T000000Z", "20200102T000000Z", "20200103T000000Z-2", "keep-me"] {
        fs::create_dir(logs.join(old))?;
    }
    fs::write(logs.join("notes.txt"), "not a batch")?;

    let (code, out) = cli(&fleet.base, &["fleet", "verify"])?;
    assert_eq!(code, 1, "{out}");
    assert!(
        out.contains("verify: alpha [dev] test (check) ... -> failed ended_by=exit\n"),
        "{out}"
    );
    assert!(
        out.contains(
            "  last 2 lines:\n    | key=[REDACTED:locket] host=localhost\n    | pull 99%\n"
        ),
        "{out}"
    );
    assert!(!out.contains("alpha-fixture-value"), "{out}");
    assert!(out.contains("next: locket fleet verify --project alpha"), "{out}");
    assert!(out.contains("next: locket fleet verify --env-only --project alpha"), "{out}");
    assert!(
        out.contains("note: --without-verify archives files with no readiness evidence"),
        "{out}"
    );
    assert!(out.contains("summary:\n  project  profile  kind   result  ended_by  counted\n  alpha    dev      check  failed  exit      no"), "{out}");

    let mut batches: Vec<String> = fs::read_dir(&logs)?
        .filter_map(Result::ok)
        .filter_map(|entry| entry.file_name().into_string().ok())
        .collect();
    batches.sort();
    // keep_runs = 2: the newest older batch and this one stay; other entries are untouched.
    assert_eq!(batches.len(), 4, "{batches:?}");
    assert!(batches.contains(&"20200103T000000Z-2".to_owned()), "{batches:?}");
    assert!(batches.contains(&"keep-me".to_owned()) && batches.contains(&"notes.txt".to_owned()));
    let batch = batches
        .iter()
        .find(|name| name.starts_with("20") && name.as_str() != "20200103T000000Z-2")
        .ok_or("new batch")?;
    let log = logs.join(batch).join("alpha-test.log");
    assert!(out.contains(&format!("  log: {}", log.display())), "{out}");
    assert_eq!(fs::metadata(&log)?.permissions().mode() & 0o777, 0o600);
    assert_eq!(fs::metadata(logs.join(batch))?.permissions().mode() & 0o777, 0o700);
    let logged = fs::read_to_string(&log)?;
    assert!(logged.contains("key=[REDACTED:locket] host=localhost"), "{logged}");
    assert!(logged.contains("pull 10%\rpull 99%"), "{logged}");
    assert!(!logged.contains("alpha-fixture-value"), "{logged}");
    Ok(())
}

#[test]
fn verified_runs_are_skipped_until_rerun_and_an_abort_lists_runs_not_started() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    add_test_policy(&alpha, "test -n \"$API_KEY\"")?;
    let (code, out) = cli(&fleet.base, &["fleet", "verify"])?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("next: locket archive --fleet"), "{out}");

    let (code, out) = cli(&fleet.base, &["fleet", "verify"])?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("fleet_verify: 0 runs, 1 already verified"), "{out}");
    assert!(out.contains("skipped (verified for current digest)"), "{out}");
    assert!(!out.contains("verify: alpha"), "{out}");
    assert_eq!(audit_rows(&fleet.base, "RUN_POLICY")?.len(), 1);

    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--rerun"])?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("verify: alpha [dev] test (check) ... -> passed"), "{out}");
    assert_eq!(audit_rows(&fleet.base, "RUN_POLICY")?.len(), 2);

    // A Ctrl-C (exit 130) stops the batch; the rest show as not started.
    let beta = fleet.project("beta")?;
    add_test_policy(&beta, "exit 130")?;
    let gamma = fleet.project("gamma")?;
    add_test_policy(&gamma, "true")?;
    let (result, out) = cli_result(&fleet.base, &["fleet", "verify", "--json"])?;
    assert_eq!(result, Ok(130), "{out}");
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    let summary = verify["summary"].as_array().ok_or("summary")?;
    let row = |project: &str| summary.iter().find(|row| row["project"] == project).cloned();
    assert_eq!(row("alpha").ok_or("alpha")?["result"], "skipped (verified for current digest)");
    assert_eq!(row("beta").ok_or("beta")?["result"], "interrupted");
    assert_eq!(row("gamma").ok_or("gamma")?["result"], "not started");
    assert_eq!(verify["next"][0], "locket fleet verify", "{verify}");
    Ok(())
}

#[test]
fn a_deadline_pass_without_a_readiness_probe_is_labelled_in_the_summary() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    add_dev_policy(&alpha)?;
    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--verify-for", "2s", "--json"])?;
    assert_eq!(code, 0, "{out}");
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(verify["summary"][0]["result"], "passed (deadline, no readiness probe)", "{verify}");
    assert_eq!(verify["summary"][0]["kind"], "service", "{verify}");
    Ok(())
}

#[test]
fn ready_when_gates_only_passes_by_uptime() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    // A service policy that exits 0 on its own before the deadline.
    let (code, out) = cli(&alpha, &["policy", "add", "dev", "--", "/bin/sh", "-c", "exit 0"])?;
    assert_eq!(code, 0, "{out}");
    set_ready_when(&alpha, &format!("tcp = {}", closed_port()?))?;
    approve_test_policy(&alpha, "dev")?;
    let (result, recorded) = verify_with_probe(&fleet)?;
    assert_eq!(result["kind"], "service", "{result}");
    assert_eq!(result["ended_by"], "exit", "{result}");
    assert_eq!(result["status"], "passed", "{result}");
    assert_eq!(result["ready_when"], serde_json::Value::Null, "{result}");
    assert_eq!(recorded, serde_json::Value::Null);
    Ok(())
}

#[test]
fn env_only_through_the_agent_records_and_counts_the_probe() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    use super::agent_fixture::FixtureAgent;

    let fleet = Fleet::new()?;
    let agent_dir = tempfile::Builder::new().prefix("o").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let fleet = Fleet {
        base: RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..fleet.base },
        workspace: fleet.workspace,
    };
    let alpha = fleet.project("alpha")?;
    let agent = FixtureAgent::start(&fleet.base)?;
    let result = (|| -> TestResult<String> {
        FixtureAgent::unlock(&alpha)?;
        add_test_policy(&alpha, "touch ran-marker")?;
        let (code, out) = cli(&fleet.base, &["fleet", "verify", "--env-only", "--json"])?;
        assert_eq!(code, 0, "{out}");
        Ok(out)
    })();
    agent.stop()?;
    let verify: serde_json::Value = serde_json::from_str(&result?)?;
    let run = &verify["results"][0];
    assert_eq!(run["status"], "passed", "{run}");
    assert_eq!(run["counted"], true, "{run}");
    assert!(!alpha.cwd.join("ran-marker").exists());
    assert_eq!(env_file_status(&fleet, "alpha")?["ready_by"], "env_probe");
    let rows = audit_rows(&fleet.base, "RUN_POLICY")?;
    let (status, metadata) = rows.last().ok_or("no RUN_POLICY row")?;
    assert_eq!(status, "SUCCESS");
    assert_eq!(metadata["verification"], "env_probe", "{metadata}");
    assert_eq!(metadata["env_probe"]["checked"], serde_json::json!(["API_KEY"]), "{metadata}");
    // The agent reserved and wrote the row: it watched the probe child.
    assert_eq!(metadata["observed_by_agent"], true, "{metadata}");
    Ok(())
}

#[test]
fn a_prompt_during_a_run_moves_its_result_to_a_fresh_line() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    add_test_policy(&alpha, "test -n \"$API_KEY\"")?;
    let path = alpha.cwd.join("locket.toml");
    let mut document: toml::Table = toml::from_str(&fs::read_to_string(&path)?)?;
    document
        .get_mut("commands")
        .and_then(|commands| commands.get_mut("test"))
        .and_then(toml::Value::as_table_mut)
        .ok_or("commands.test")?
        .insert("confirm".to_owned(), toml::Value::Boolean(true));
    fs::write(&path, toml::to_string(&document)?)?;
    approve_test_policy(&alpha, "test")?;

    let reader = super::fleet_batch::ScriptedReader::new(&["run test"], true);
    let (code, out) = cli(&fleet.with_reader(&reader), &["fleet", "verify"])?;
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("verify: alpha [dev] test (check) ...\n  -> passed ended_by=exit"),
        "{out}"
    );
    Ok(())
}
