//! `locket run` supervision: interrupts, `--verify-for` deadlines, and the
//! uptime rule that scores service runs.
#[allow(unused_imports)]
use super::*;
use std::time::Duration;

fn run_args(args: &[&str]) -> Result<crate::RunArgs, Box<dyn std::error::Error>> {
    match Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?.command {
        Some(crate::Command::Run(args)) => Ok(args),
        _ => Err("expected a run command".into()),
    }
}

#[test]
fn verify_for_parses_before_or_after_the_policy_and_runner()
-> Result<(), Box<dyn std::error::Error>> {
    let after = run_args(&["run", "dev", "--verify-for", "20s"])?;
    assert_eq!(after.policy.as_deref(), Some("dev"));
    assert!(after.runner_args.is_empty(), "{:?}", after.runner_args);
    assert_eq!(after.verify_for, Some(Duration::from_secs(20)));

    let before = run_args(&["run", "--verify-for", "2m", "dev"])?;
    assert_eq!(before.policy.as_deref(), Some("dev"));
    assert_eq!(before.verify_for, Some(Duration::from_secs(120)));

    let runner = run_args(&["run", "--verify-for", "15", "npm", "dev"])?;
    assert_eq!(runner.policy.as_deref(), Some("npm"));
    assert_eq!(runner.runner_args, ["dev"]);
    assert_eq!(runner.verify_for, Some(Duration::from_secs(15)));

    // After a runner target, arguments belong to the runner.
    let passthrough = run_args(&["run", "npm", "dev", "--verify-for", "20s"])?;
    assert_eq!(passthrough.runner_args, ["dev", "--verify-for", "20s"]);
    assert_eq!(passthrough.verify_for, None);
    Ok(())
}

#[test]
fn verify_for_rejects_out_of_range_and_malformed_durations() {
    for value in ["0", "0s", "601", "11m", "1h", "", "20x", "-5", "1.5s"] {
        let parsed = Cli::try_parse_from(["locket", "run", "dev", "--verify-for", value]);
        let error = parsed.err().map(|error| error.to_string()).unwrap_or_default();
        assert!(error.contains("expected 1s to 600s"), "{value:?}: {error}");
    }
    for value in ["1", "1s", "600", "600s", "10m"] {
        assert!(
            Cli::try_parse_from(["locket", "run", "dev", "--verify-for", value]).is_ok(),
            "{value:?}"
        );
    }
}

#[test]
fn import_verify_for_requires_verify_policy_and_excludes_verify_timeout() {
    let base = ["locket", "import", ".env", "--archive", "backups"];
    let missing_policy = Cli::try_parse_from([&base[..], &["--verify-for", "20s"]].concat());
    assert!(missing_policy.is_err());
    let both = Cli::try_parse_from(
        [&base[..], &["--verify-policy", "dev", "--verify-for", "20s", "--verify-timeout", "5"]]
            .concat(),
    );
    assert!(both.is_err());
    assert!(
        Cli::try_parse_from(
            [&base[..], &["--verify-policy", "dev", "--verify-for", "20s"]].concat()
        )
        .is_ok()
    );
}

#[test]
fn run_verified_applies_the_uptime_rule() {
    use crate::commands::exec::run::{DEFAULT_READY_AFTER, EndedBy, run_verified};

    let ready = Some(DEFAULT_READY_AFTER);
    let before = Duration::from_secs(3);
    let after = Duration::from_secs(16);
    // A child that exits on its own is scored by its exit status alone.
    assert!(run_verified(EndedBy::Exit, true, before, ready));
    assert!(!run_verified(EndedBy::Exit, false, after, ready));
    // Interrupts and deadlines pass only after the threshold, whatever the exit status.
    assert!(run_verified(EndedBy::Interrupt, false, after, ready));
    assert!(run_verified(EndedBy::Interrupt, false, DEFAULT_READY_AFTER, ready));
    assert!(!run_verified(EndedBy::Interrupt, false, before, ready));
    assert!(!run_verified(EndedBy::Interrupt, true, before, ready));
    assert!(run_verified(EndedBy::Deadline, false, after, ready));
    assert!(!run_verified(EndedBy::Deadline, true, before, ready));
    // Finite verification has no uptime threshold, and timeouts never pass.
    assert!(!run_verified(EndedBy::Interrupt, true, after, None));
    assert!(!run_verified(EndedBy::Timeout, true, after, ready));
}

#[test]
fn classify_child_end_distinguishes_deadlines_interrupts_and_exits() {
    use crate::commands::exec::run::{ChildLimit, EndedBy, classify_child_end};

    let verify_for = Some(ChildLimit::VerifyFor(Duration::from_secs(2)));
    let timeout = Some(ChildLimit::Timeout(Duration::from_secs(2)));
    assert_eq!(classify_child_end(verify_for, true, false, false), EndedBy::Deadline);
    assert_eq!(classify_child_end(verify_for, true, false, true), EndedBy::Deadline);
    // An interrupt received before the deadline wins over the deadline.
    assert_eq!(classify_child_end(verify_for, true, true, false), EndedBy::Interrupt);
    assert_eq!(classify_child_end(timeout, true, false, false), EndedBy::Timeout);
    assert_eq!(classify_child_end(timeout, true, false, true), EndedBy::Timeout);
    assert_eq!(classify_child_end(verify_for, false, false, false), EndedBy::Exit);
    assert_eq!(classify_child_end(verify_for, false, true, false), EndedBy::Interrupt);
    assert_eq!(classify_child_end(None, false, true, false), EndedBy::Interrupt);
    assert_eq!(classify_child_end(None, false, false, true), EndedBy::Interrupt);
    assert_eq!(classify_child_end(None, false, false, false), EndedBy::Exit);
}

#[cfg(unix)]
mod unix {
    use super::*;
    use std::time::Instant;

    fn locket(context: &RuntimeContext, args: &[&str]) -> Result<u8, crate::CliError> {
        let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))
            .map_err(|error| crate::runtime::error::metadata_invalid_error(error.to_string()))?;
        run_with_context(cli, context, &mut Vec::new())
    }

    fn init_with_policy(
        context: &RuntimeContext,
        script: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        locket(context, &["init", "--no-device", "--no-passkey"])?;
        locket(context, &["policy", "add", "serve", "--", test_shell(), "-c", script])?;
        Ok(())
    }

    fn last_run_policy(
        root: &Path,
    ) -> Result<(String, serde_json::Value), Box<dyn std::error::Error>> {
        let store = locket_store::Store::open(root.join("store.db"))?;
        let (status, metadata): (String, String) = store.connection().query_row(
            "SELECT status, metadata_json FROM audit_log WHERE action = 'RUN_POLICY'
             ORDER BY sequence DESC LIMIT 1",
            [],
            |row| Ok((row.get(0)?, row.get(1)?)),
        )?;
        Ok((status, serde_json::from_str(&metadata)?))
    }

    #[test]
    fn verify_for_stops_a_server_at_the_deadline_and_records_success()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempdir()?;
        let context = test_context(&project);
        // The server ignores nothing: SIGINT to its process group ends it.
        init_with_policy(&context, "touch started; exec /bin/sleep 30")?;
        let start = Instant::now();
        let code = locket(&context, &["run", "serve", "--verify-for", "2s"])?;
        let elapsed = start.elapsed();
        assert_eq!(code, 0);
        assert!(elapsed >= Duration::from_secs(2), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(6), "{elapsed:?}");
        assert!(project.path().join("started").is_file());
        let (status, metadata) = last_run_policy(project.path())?;
        assert_eq!(status, "SUCCESS");
        assert_eq!(metadata["ended_by"], "deadline");
        assert_eq!(metadata["ready_after_ms"], 2000);
        assert!(metadata["uptime_ms"].as_u64().is_some_and(|uptime| uptime >= 2000), "{metadata}");
        Ok(())
    }

    #[test]
    fn verify_for_escalates_to_sigkill_when_the_server_ignores_the_interrupt()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempdir()?;
        let context = test_context(&project);
        init_with_policy(&context, "trap '' INT; while :; do /bin/sleep 1; done")?;
        let start = Instant::now();
        let code = locket(&context, &["run", "serve", "--verify-for", "1"])?;
        let elapsed = start.elapsed();
        assert_eq!(code, 0);
        assert!(elapsed >= Duration::from_secs(6), "{elapsed:?}");
        assert!(elapsed < Duration::from_secs(10), "{elapsed:?}");
        let (status, metadata) = last_run_policy(project.path())?;
        assert_eq!(status, "SUCCESS");
        assert_eq!(metadata["ended_by"], "deadline");
        Ok(())
    }

    #[test]
    fn verify_for_fails_a_server_that_exits_before_the_deadline()
    -> Result<(), Box<dyn std::error::Error>> {
        let project = tempdir()?;
        let context = test_context(&project);
        init_with_policy(&context, "/bin/sleep 0.5; exit 1")?;
        let start = Instant::now();
        let error = locket(&context, &["run", "serve", "--verify-for", "2s"])
            .err()
            .ok_or("a crashing server must fail verification")?;
        // Well short of deadline + grace (7 s); uptime_ms below pins the timing.
        assert!(start.elapsed() < Duration::from_secs(6), "{:?}", start.elapsed());
        assert_eq!(error.exit_code(), 1);
        let (status, metadata) = last_run_policy(project.path())?;
        assert_eq!(status, "FAILED");
        assert_eq!(metadata["ended_by"], "exit");
        assert_eq!(metadata["child_exit"], 1);
        assert!(metadata["uptime_ms"].as_u64().is_some_and(|uptime| uptime < 2000), "{metadata}");
        Ok(())
    }

    #[test]
    fn plain_run_records_exit_metadata() -> Result<(), Box<dyn std::error::Error>> {
        let project = tempdir()?;
        let context = test_context(&project);
        init_with_policy(&context, "exit 0")?;
        assert_eq!(locket(&context, &["run", "serve"])?, 0);
        let (status, metadata) = last_run_policy(project.path())?;
        assert_eq!(status, "SUCCESS");
        assert_eq!(metadata["ended_by"], "exit");
        assert_eq!(metadata["ready_after_ms"], 15_000);
        assert!(metadata["uptime_ms"].is_u64());
        Ok(())
    }

    const SIGNAL_FIXTURE_ROOT: &str = "LOCKET_RUN_SIGNAL_FIXTURE_ROOT";
    const SIGNAL_FIXTURE_VERIFY_FOR: &str = "LOCKET_RUN_SIGNAL_FIXTURE_VERIFY_FOR";
    const SIGNAL_FIXTURE_SCRIPT: &str = "LOCKET_RUN_SIGNAL_FIXTURE_SCRIPT";
    const SIGNAL_FIXTURE_FAIL_SESSION: &str = "LOCKET_RUN_SIGNAL_FIXTURE_FAIL_SESSION";
    const SIGNAL_FIXTURE_REPORT_KEYCHAIN: &str = "LOCKET_RUN_SIGNAL_FIXTURE_REPORT_KEYCHAIN";

    /// Runs `locket run serve` in a child test process with supervision
    /// enabled, as the real binary does. The parent test signals it.
    #[test]
    fn run_signal_fixture() -> Result<(), Box<dyn std::error::Error>> {
        let Some(root) = std::env::var_os(SIGNAL_FIXTURE_ROOT).map(PathBuf::from) else {
            return Ok(());
        };
        crate::commands::exec::child_signals::enable();
        let scratch = tempdir()?;
        let context = RuntimeContext {
            cwd: root.clone(),
            store_path: root.join("store.db"),
            config_path: root.join("config.toml"),
            template_dir: root.join(".locket").join("templates"),
            ..test_context(&scratch)
        };
        // Create the marker with a builtin: if the forwarded SIGINT landed while
        // sh waited on an external `touch`, sh would ignore it (wait-and-
        // cooperative-exit) and go on to run sleep.
        let result = if let Ok(script) = std::env::var(SIGNAL_FIXTURE_SCRIPT) {
            init_with_policy(&context, &script)?;
            if std::env::var_os(SIGNAL_FIXTURE_FAIL_SESSION).is_some() {
                locket_store::Store::open(&context.store_path)?.connection().execute_batch(
                    "CREATE TRIGGER fixture_fail_session BEFORE INSERT ON runtime_sessions
                     BEGIN SELECT RAISE(ABORT, 'fixture session failure'); END;",
                )?;
            }
            let verify_for = std::env::var(SIGNAL_FIXTURE_VERIFY_FOR).ok();
            let mut args = vec!["run", "serve"];
            if std::env::var_os(SIGNAL_FIXTURE_REPORT_KEYCHAIN).is_some() {
                args.push("--report-keychain");
            }
            if let Some(verify_for) = verify_for.as_deref() {
                args.extend(["--verify-for", verify_for]);
            }
            locket(&context, &args)
        } else if let Some(verify_for) = std::env::var_os(SIGNAL_FIXTURE_VERIFY_FOR) {
            // A server that ignores SIGINT keeps running past the deadline.
            init_with_policy(&context, "trap '' INT; : > ready; exec /bin/sleep 30")?;
            let verify_for = verify_for.to_str().ok_or("non-UTF-8 duration")?;
            locket(&context, &["run", "serve", "--verify-for", verify_for])
        } else {
            init_with_policy(&context, ": > ready; exec /bin/sleep 30")?;
            if std::env::var_os(SIGNAL_FIXTURE_REPORT_KEYCHAIN).is_some() {
                locket(&context, &["run", "--report-keychain", "serve"])
            } else {
                locket(&context, &["run", "serve"])
            }
        };
        let code = result.unwrap_or_else(|error| error.exit_code());
        fs::write(root.join("fixture-exit"), code.to_string())?;
        Ok(())
    }

    struct SignalFixtureResult {
        exit: String,
        status: String,
        metadata: serde_json::Value,
        /// Time from the SIGINT until the fixture exited.
        finished_after: Duration,
        /// `RUN_POLICY` rows the run wrote.
        rows: i64,
        /// Lines the child appended to `interrupts`, one per SIGINT it saw.
        child_interrupts: usize,
        /// The fixture's stderr.
        stderr: String,
    }

    /// How the fixture runs and when the parent signals it.
    #[derive(Default)]
    struct FixtureOptions<'a> {
        /// Signal the whole process group, like a terminal Ctrl-C.
        whole_group: bool,
        verify_for: Option<&'a str>,
        /// Policy script instead of the default server.
        script: Option<&'a str>,
        /// Extra environment, such as test seams.
        env: &'a [(&'a str, &'a str)],
        /// File in the project root whose creation triggers the SIGINT;
        /// `ready` (written by the child) by default.
        signal_when: Option<&'a str>,
        /// Send the SIGINT from `/bin/kill`, a sibling of the fixture rather
        /// than its parent, so Locket does not see an ancestor as the sender.
        from_sibling: bool,
        /// Create `stop` in the project root this long after the SIGINT, for
        /// children that keep running until told to stop.
        stop_after: Option<Duration>,
        /// Send `SIGTERM` instead of `SIGINT`.
        terminate: bool,
    }

    /// Starts the fixture, waits for its child, sends SIGINT to the fixture
    /// (or its whole process group, like a terminal Ctrl-C), and returns the
    /// recorded `RUN_POLICY` row.
    fn interrupt_signal_fixture(
        whole_group: bool,
        verify_for: Option<&str>,
    ) -> Result<SignalFixtureResult, Box<dyn std::error::Error>> {
        run_signal_fixture_with(&FixtureOptions { whole_group, verify_for, ..Default::default() })
    }

    fn run_signal_fixture_with(
        options: &FixtureOptions<'_>,
    ) -> Result<SignalFixtureResult, Box<dyn std::error::Error>> {
        use rustix::process::{Pid, Signal, kill_process, kill_process_group};
        use std::os::unix::process::CommandExt as _;

        let FixtureOptions {
            whole_group,
            verify_for,
            script,
            env,
            signal_when,
            from_sibling,
            stop_after,
            terminate,
        } = *options;
        let project = tempdir()?;
        let root = project.path().canonicalize()?;
        let mut fixture = TestCommand::new(std::env::current_exe()?);
        fixture
            .args(["--exact", "tests::run_supervision::unix::run_signal_fixture", "--nocapture"])
            .env(SIGNAL_FIXTURE_ROOT, &root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if let Some(verify_for) = verify_for {
            fixture.env(SIGNAL_FIXTURE_VERIFY_FOR, verify_for);
        }
        if let Some(script) = script {
            fixture.env(SIGNAL_FIXTURE_SCRIPT, script);
        }
        for (name, value) in env {
            let value = value.replace("@root@", &root.display().to_string());
            fixture.env(name, value);
        }
        if whole_group {
            fixture.process_group(0);
        }
        let mut fixture = fixture.spawn()?;
        let start = Instant::now();
        while !root.join(signal_when.unwrap_or("ready")).is_file() {
            if fixture.try_wait()?.is_some() || start.elapsed() > Duration::from_secs(30) {
                let _ignored = fixture.kill();
                let output = fixture.wait_with_output()?;
                return Err(format!(
                    "fixture never started its child: {}",
                    String::from_utf8_lossy(&output.stderr)
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let pid = Pid::from_child(&fixture);
        let signal = if terminate { Signal::TERM } else { Signal::INT };
        if from_sibling {
            let target =
                if whole_group { format!("-{}", fixture.id()) } else { fixture.id().to_string() };
            let sent = TestCommand::new("/bin/kill").args(["-INT", "--", &target]).status()?;
            assert!(sent.success(), "/bin/kill failed: {sent}");
        } else if whole_group {
            kill_process_group(pid, signal)?;
        } else {
            kill_process(pid, signal)?;
        }
        let interrupted_at = Instant::now();
        if let Some(stop_after) = stop_after {
            std::thread::sleep(stop_after);
            fs::write(root.join("stop"), "")?;
        }
        while fixture.try_wait()?.is_none() {
            if interrupted_at.elapsed() > Duration::from_secs(30) {
                let _ignored = fixture.kill();
                let output = fixture.wait_with_output()?;
                return Err(format!(
                    "locket run did not finish after SIGINT (whole_group={whole_group}, fixture-exit={}):\n{}\n{}",
                    root.join("fixture-exit").exists(),
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr),
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let finished_after = interrupted_at.elapsed();
        let output = fixture.wait_with_output()?;
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(output.status.success(), "{stdout}\n{}", String::from_utf8_lossy(&output.stderr));
        assert!(stdout.contains("1 passed"), "{stdout}");
        let (status, metadata) = last_run_policy(&root)?;
        let rows: i64 = locket_store::Store::open(root.join("store.db"))?.connection().query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'RUN_POLICY'",
            [],
            |row| row.get(0),
        )?;
        Ok(SignalFixtureResult {
            exit: fs::read_to_string(root.join("fixture-exit"))?,
            status,
            metadata,
            finished_after,
            rows,
            child_interrupts: fs::read_to_string(root.join("interrupts"))
                .map_or(0, |text| text.lines().count()),
            stderr: String::from_utf8_lossy(&output.stderr).into_owned(),
        })
    }

    /// One `RunSupervisionTrace` replay: init, child up, then the interrupt and
    /// the recorded `RUN_POLICY` row. Metadata only.
    fn run_supervision_trace(whole_group: bool, result: &SignalFixtureResult) -> String {
        let tla_bool = |value: bool| if value { "TRUE" } else { "FALSE" };
        let observed = |rows: i64, status: &str, ended_by: &str, flags: [bool; 3]| {
            let [uptime_met, child_alive, exited] = flags.map(tla_bool);
            format!(
                "[rows |-> {rows}, status |-> {status:?}, endedBy |-> {ended_by:?}, \
                 uptimeMet |-> {uptime_met}, childAlive |-> {child_alive}, exited |-> {exited}]"
            )
        };
        let metadata = &result.metadata;
        let ended_by = metadata["ended_by"].as_str().unwrap_or("none");
        let uptime_met = metadata["uptime_ms"]
            .as_u64()
            .zip(metadata["ready_after_ms"].as_u64())
            .is_some_and(|(uptime, ready_after)| uptime >= ready_after);
        let mode = r#"[tty |-> FALSE, verifyFor |-> FALSE, behavior |-> "default"]"#;
        let rows = [
            format!(
                r#"[action |-> "init", input |-> {mode}, state |-> {}]"#,
                observed(0, "none", "none", [false, false, false])
            ),
            format!(
                r#"[action |-> "spawn", input |-> <<>>, state |-> {}]"#,
                observed(0, "none", "none", [false, true, false])
            ),
            format!(
                r#"[action |-> "interrupt", input |-> <<{}>>, state |-> {}]"#,
                tla_bool(whole_group),
                observed(result.rows, &result.status, ended_by, [uptime_met, false, true])
            ),
        ];
        rows.join(",\n    ")
    }

    /// Writes `RunSupervisionTraceData.tla` for `scripts/formal-trace-check.sh`
    /// when `LOCKET_TLA_TRACE_DIR` is set.
    fn emit_run_supervision_trace(group: &str, locket_only: &str) -> std::io::Result<()> {
        let Some(dir) = std::env::var_os("LOCKET_TLA_TRACE_DIR").map(PathBuf::from) else {
            return Ok(());
        };
        fs::create_dir_all(&dir)?;
        let data = format!(
            "---- MODULE RunSupervisionTraceData ----\nEXTENDS Sequences\n\n\
             RecordedTrace == <<\n    {group}\n>>\n\
             RejectedTrace == <<\n    {locket_only}\n>>\n\
             Trace == RecordedTrace\n====\n"
        );
        fs::write(dir.join("RunSupervisionTraceData.tla"), data)
    }

    /// `--report-keychain` prints its line when a dev server is stopped by
    /// Ctrl-C (the whole group) or `SIGTERM`, and the run's own exit status
    /// is kept.
    #[test]
    fn report_keychain_prints_on_sigint_and_sigterm() -> Result<(), Box<dyn std::error::Error>> {
        use crate::commands::exec::child_signals::test_seams::ASSUME_TERMINAL;
        let plain: &[(&str, &str)] = &[(SIGNAL_FIXTURE_REPORT_KEYCHAIN, "1")];
        // Stdin on a terminal: Locket does not forward the Ctrl-C the group got.
        let terminal: &[(&str, &str)] =
            &[(SIGNAL_FIXTURE_REPORT_KEYCHAIN, "1"), (ASSUME_TERMINAL, "1")];
        for (whole_group, terminate, env, expected_exit) in [
            (true, false, plain, "130"),
            (true, false, terminal, "130"),
            (false, false, plain, "130"),
            (false, true, plain, "143"),
            (true, true, plain, "143"),
        ] {
            let result = run_signal_fixture_with(&FixtureOptions {
                whole_group,
                env,
                terminate,
                ..Default::default()
            })?;
            let label = format!("whole_group={whole_group} terminate={terminate} env={env:?}");
            let lines =
                result.stderr.lines().filter(|line| line.starts_with("keychain: reads=")).count();
            assert_eq!(lines, 1, "{label}: {}", result.stderr);
            assert_eq!(result.exit.trim(), expected_exit, "{label}");
            assert_eq!(result.metadata["ended_by"], "interrupt", "{label}");
        }
        Ok(())
    }

    #[test]
    fn graceful_exit_on_an_early_ctrl_c_fails_even_when_the_listener_lags()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::commands::exec::child_signals::test_seams::DISPATCH_DELAY_MS;
        // The child exits 0 on SIGINT, and the listener records the interrupt
        // only after the child has been reaped. The handler-time flag still
        // scores the run as an early interrupt.
        let result = run_signal_fixture_with(&FixtureOptions {
            whole_group: true,
            script: Some("trap 'exit 0' INT; : > ready; while :; do /bin/sleep 1; done"),
            env: &[(DISPATCH_DELAY_MS, "600")],
            ..Default::default()
        })?;
        let metadata = &result.metadata;
        assert_eq!(result.status, "FAILED", "{metadata}");
        assert_eq!(metadata["ended_by"], "interrupt", "{metadata}");
        assert_eq!(metadata["child_exit"], 0, "{metadata}");
        assert!(metadata["uptime_ms"].as_u64().is_some_and(|uptime| uptime < 15_000), "{metadata}");
        Ok(())
    }

    #[test]
    fn an_early_interrupt_the_listener_misses_is_never_verified_by_a_slow_shutdown()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::commands::exec::child_signals::test_seams::DISPATCH_DELAY_MS;
        // Locket is interrupted well before the 2 s deadline, but its listener
        // records the interrupt only after the child has exited. The deadline
        // interrupt then makes the server shut down slowly past the deadline.
        // Timing the interrupt at the child's exit would score a deadline
        // success; with no listener time the run is capped below the threshold.
        let result = run_signal_fixture_with(&FixtureOptions {
            verify_for: Some("2s"),
            script: Some(
                "trap '/bin/sleep 3; exit 0' INT; : > ready; while :; do /bin/sleep 1; done",
            ),
            env: &[(DISPATCH_DELAY_MS, "7000")],
            ..Default::default()
        })?;
        let metadata = &result.metadata;
        assert_eq!(result.status, "FAILED", "{metadata}");
        assert_eq!(metadata["ended_by"], "interrupt", "{metadata}");
        assert_eq!(metadata["ready_after_ms"], 2000, "{metadata}");
        assert!(metadata["uptime_ms"].as_u64().is_some_and(|uptime| uptime < 2000), "{metadata}");
        Ok(())
    }

    #[test]
    fn a_session_insert_failure_after_a_ctrl_c_is_recorded_as_an_interrupt()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::commands::exec::child_signals::test_seams::PRE_SPAWN_MARKER;
        // The Ctrl-C lands just before the spawn, and then recording the
        // runtime session fails, so Locket kills and reaps the child. The row
        // is still FAILED with the reason, but scored as the interrupt.
        let result = run_signal_fixture_with(&FixtureOptions {
            script: Some("exec /bin/sleep 30"),
            env: &[(PRE_SPAWN_MARKER, "@root@/armed"), (SIGNAL_FIXTURE_FAIL_SESSION, "1")],
            signal_when: Some("armed"),
            ..Default::default()
        })?;
        let metadata = &result.metadata;
        assert!(result.finished_after < Duration::from_secs(10), "{metadata}");
        assert_eq!(result.status, "FAILED", "{metadata}");
        assert_eq!(metadata["failure_reason"], "runtime_session_insert_failed", "{metadata}");
        assert_eq!(metadata["ended_by"], "interrupt", "{metadata}");
        assert!(metadata["uptime_ms"].as_u64().is_some_and(|uptime| uptime < 15_000), "{metadata}");
        Ok(())
    }

    #[test]
    fn ctrl_c_between_the_pre_spawn_check_and_the_spawn_reaches_the_child()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::commands::exec::child_signals::test_seams::{
            ASSUME_TERMINAL, DISPATCH_DELAY_MS, PRE_SPAWN_MARKER,
        };
        // On a terminal Locket does not forward Ctrl-C. This one lands after
        // the pre-spawn check, before the child exists, so only Locket sees it.
        let result = run_signal_fixture_with(&FixtureOptions {
            script: Some("exec /bin/sleep 30"),
            // The listener lags, so only the handler-time flag knows of the
            // interrupt when the child is attached.
            env: &[
                (PRE_SPAWN_MARKER, "@root@/armed"),
                (ASSUME_TERMINAL, "1"),
                (DISPATCH_DELAY_MS, "600"),
            ],
            signal_when: Some("armed"),
            ..Default::default()
        })?;
        let metadata = &result.metadata;
        assert!(
            result.finished_after < Duration::from_secs(10),
            "the child ran on unsignalled for {:?}: {metadata}",
            result.finished_after
        );
        assert_eq!(result.status, "FAILED", "{metadata}");
        assert_eq!(metadata["ended_by"], "interrupt", "{metadata}");
        assert_eq!(result.exit, "130");
        Ok(())
    }

    /// A child that logs each SIGINT at once (`wait` returns on a trapped
    /// signal) and runs until `stop` appears.
    const COUNTING_CHILD: &str = "trap 'echo int >> interrupts' INT; : > ready; \
        while [ ! -f stop ]; do /bin/sleep 0.05 & wait $!; done";

    #[test]
    fn a_sigint_to_locket_alone_on_a_terminal_reaches_the_child_once_unless_an_ancestor_sent_it()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::commands::exec::child_signals::test_seams::ASSUME_TERMINAL;
        // `kill -INT <locket-pid>` from another shell: the terminal did not
        // send it, so the child must get it, exactly once.
        let sibling = run_signal_fixture_with(&FixtureOptions {
            script: Some(COUNTING_CHILD),
            env: &[(ASSUME_TERMINAL, "1")],
            from_sibling: true,
            stop_after: Some(Duration::from_millis(800)),
            ..Default::default()
        })?;
        assert_eq!(sibling.child_interrupts, 1, "{}", sibling.metadata);
        assert_eq!(sibling.rows, 1);
        assert_eq!(sibling.metadata["ended_by"], "interrupt", "{}", sibling.metadata);
        // The same SIGINT from an ancestor (the terminal or multiplexer that
        // writes the pty) already reached the foreground group: not forwarded.
        let ancestor = run_signal_fixture_with(&FixtureOptions {
            script: Some(COUNTING_CHILD),
            env: &[(ASSUME_TERMINAL, "1")],
            stop_after: Some(Duration::from_millis(800)),
            ..Default::default()
        })?;
        assert_eq!(ancestor.child_interrupts, 0, "{}", ancestor.metadata);
        assert_eq!(ancestor.rows, 1);
        assert_eq!(ancestor.metadata["ended_by"], "interrupt", "{}", ancestor.metadata);
        // A group SIGINT from an ancestor reaches the child by itself, once.
        let group = run_signal_fixture_with(&FixtureOptions {
            whole_group: true,
            script: Some(COUNTING_CHILD),
            env: &[(ASSUME_TERMINAL, "1")],
            stop_after: Some(Duration::from_millis(800)),
            ..Default::default()
        })?;
        assert_eq!(group.child_interrupts, 1, "{}", group.metadata);
        Ok(())
    }

    #[test]
    fn a_lagging_listener_still_times_the_interrupt_at_delivery()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::commands::exec::child_signals::test_seams::DISPATCH_DELAY_MS;
        // The child shuts down 3 s after Ctrl-C, and the listener dispatches
        // the interrupt 1.5 s late, while the child is still up. The interrupt
        // is timed when it was delivered, not when it was dispatched.
        let result = run_signal_fixture_with(&FixtureOptions {
            whole_group: true,
            script: Some(
                "trap '/bin/sleep 3; exit 0' INT; : > ready; while :; do /bin/sleep 1; done",
            ),
            env: &[(DISPATCH_DELAY_MS, "1500")],
            ..Default::default()
        })?;
        let metadata = &result.metadata;
        assert_eq!(metadata["ended_by"], "interrupt", "{metadata}");
        assert!(result.finished_after >= Duration::from_secs(2), "{metadata}");
        assert!(metadata["uptime_ms"].as_u64().is_some_and(|uptime| uptime < 1_000), "{metadata}");
        Ok(())
    }

    #[test]
    fn sigint_to_locket_run_still_writes_an_interrupt_audit_row()
    -> Result<(), Box<dyn std::error::Error>> {
        // Both a terminal-style Ctrl-C to the whole process group and a
        // SIGINT addressed only to Locket (forwarded because stdin is not a TTY).
        let mut traces = Vec::new();
        for whole_group in [true, false] {
            let result = interrupt_signal_fixture(whole_group, None)?;
            traces.push(run_supervision_trace(whole_group, &result));
            let metadata = &result.metadata;
            assert_eq!(result.rows, 1, "{metadata}");
            assert_eq!(result.exit, "130");
            // Interrupted well before the 15 s threshold, so not verified.
            assert_eq!(result.status, "FAILED", "{metadata}");
            assert_eq!(metadata["ended_by"], "interrupt");
            assert_eq!(metadata["ready_after_ms"], 15_000);
            assert!(
                metadata["uptime_ms"].as_u64().is_some_and(|uptime| uptime < 15_000),
                "{metadata}"
            );
        }
        if let [group, locket_only] = traces.as_slice() {
            emit_run_supervision_trace(group, locket_only)?;
        }
        Ok(())
    }

    #[test]
    fn interrupt_before_the_verify_for_deadline_fails_even_if_the_server_outlives_it()
    -> Result<(), Box<dyn std::error::Error>> {
        // The server ignores SIGINT, so it is still running at the 2 s deadline
        // and is killed after the grace period. The interrupt came first.
        let result = interrupt_signal_fixture(false, Some("2s"))?;
        let metadata = &result.metadata;
        assert_eq!(result.status, "FAILED", "{metadata}");
        assert_eq!(metadata["ended_by"], "interrupt");
        assert_eq!(metadata["ready_after_ms"], 2000);
        // Scored at the interrupt, not at the SIGKILL about 7 s later.
        assert!(metadata["uptime_ms"].as_u64().is_some_and(|uptime| uptime < 2000), "{metadata}");
        assert_eq!(result.exit, "137");
        Ok(())
    }

    fn import_json(
        context: &RuntimeContext,
        args: &[&str],
    ) -> Result<(u8, serde_json::Value), Box<dyn std::error::Error>> {
        let mut output = Vec::new();
        let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?;
        let code = run_with_context(cli, context, &mut output)?;
        Ok((code, serde_json::from_slice(&output)?))
    }

    #[test]
    fn import_verify_for_archives_after_a_server_stays_up() -> Result<(), Box<dyn std::error::Error>>
    {
        // A server that stays up, one that crashes early, and one whose
        // leader crashes while a background process keeps the output open.
        for (script, verified) in [
            ("test -n \"$TOKEN\" || exit 2; touch started; exec /bin/sleep 30", true),
            ("touch started; /bin/sleep 0.3; exit 1", false),
            ("touch started; /bin/sleep 30 & exit 1", false),
        ] {
            let project = tempdir()?;
            let context = test_context(&project);
            let source = project.path().join(".env");
            fs::write(&source, "TOKEN=verify-for-import-fixture\n")?;
            init_with_policy(&context, script)?;
            locket(&context, &["policy", "require", "serve", "TOKEN"])?;
            let args = [
                "import",
                ".env",
                "--archive",
                "backups",
                "--json",
                "--verify-policy",
                "serve",
                "--verify-for",
                "2s",
            ];
            let start = Instant::now();
            let (code, report) = import_json(&context, &args)?;
            assert!(start.elapsed() < Duration::from_secs(20), "{:?}", start.elapsed());
            assert!(project.path().join("started").is_file(), "{script}");
            let (status, metadata) = last_run_policy(project.path())?;
            if verified {
                assert_eq!(code, 0, "{report}");
                assert_eq!(report["verify_policy_status"], "passed");
                assert_eq!(report["delete_env"], "archived");
                assert!(!source.exists());
                assert_eq!(status, "SUCCESS");
                assert_eq!(metadata["ended_by"], "deadline");
            } else {
                assert_eq!(code, 1, "{script}: {report}");
                assert_eq!(report["verify_policy_status"], "failed");
                assert_eq!(report["verify_policy_exit_code"], 1);
                assert_eq!(report["delete_env"], "kept");
                assert!(source.is_file());
                assert_eq!(status, "FAILED");
                assert_eq!(metadata["ended_by"], "exit", "{script}");
            }
        }
        Ok(())
    }

    const STRESS_FIXTURE_ROOT: &str = "LOCKET_RUN_STRESS_FIXTURE_ROOT";
    /// How long the stress child sleeps before exiting 0 on its own.
    const STRESS_CHILD_MS: u64 = 150;

    /// Initializes a project, marks it armed, and runs `locket run serve` with
    /// supervision enabled. The parent signals it at a random moment.
    #[test]
    fn run_stress_fixture() -> Result<(), Box<dyn std::error::Error>> {
        let Some(root) = std::env::var_os(STRESS_FIXTURE_ROOT).map(PathBuf::from) else {
            return Ok(());
        };
        crate::commands::exec::child_signals::enable();
        let scratch = tempdir()?;
        let context = RuntimeContext {
            cwd: root.clone(),
            store_path: root.join("store.db"),
            config_path: root.join("config.toml"),
            template_dir: root.join(".locket").join("templates"),
            ..test_context(&scratch)
        };
        // `exec` so a forwarded SIGINT reaches the sleeping process itself.
        init_with_policy(&context, ": > ready; exec /bin/sleep 0.15")?;
        fs::write(root.join("armed"), "")?;
        let code = locket(&context, &["run", "serve"]).unwrap_or_else(|error| error.exit_code());
        fs::write(root.join("fixture-exit"), code.to_string())?;
        Ok(())
    }

    /// Small deterministic PRNG so the stress loop needs no new dependency.
    struct XorShift(u64);

    impl XorShift {
        const fn next_u64(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        const fn below(&mut self, bound: u64) -> u64 {
            self.next_u64() % bound
        }
    }

    fn env_u64(name: &str) -> Option<u64> {
        std::env::var(name).ok().and_then(|value| value.parse().ok())
    }

    fn count_rows(root: &Path, sql: &str) -> Result<i64, Box<dyn std::error::Error>> {
        let store = locket_store::Store::open(root.join("store.db"))?;
        Ok(store.connection().query_row(sql, [], |row| row.get(0))?)
    }

    /// Waits for `path` to appear, or for the fixture to exit first.
    fn wait_for_file(
        fixture: &mut std::process::Child,
        path: &Path,
        limit: Duration,
    ) -> Result<bool, Box<dyn std::error::Error>> {
        let start = Instant::now();
        loop {
            if path.is_file() {
                return Ok(true);
            }
            if fixture.try_wait()?.is_some() {
                return Ok(path.is_file());
            }
            if start.elapsed() > limit {
                let _ignored = fixture.kill();
                return Err(format!("{} never appeared", path.display()).into());
            }
            std::thread::sleep(Duration::from_millis(2));
        }
    }

    /// What one stress iteration observed.
    #[allow(clippy::struct_excessive_bools)]
    #[derive(Debug)]
    struct StressOutcome {
        whole_group: bool,
        aimed_at_exit: bool,
        /// Milliseconds from seeing `armed` to sending SIGINT.
        signalled_after_ms: u128,
        exited_before_signal: bool,
        exit: std::process::ExitStatus,
        fixture_exit: Option<String>,
        ready: bool,
        rows: i64,
        sessions: i64,
        run_policy: Option<(String, serde_json::Value)>,
    }

    fn stress_iteration(
        rng: &mut XorShift,
        iteration: u64,
    ) -> Result<StressOutcome, Box<dyn std::error::Error>> {
        use rustix::process::{Pid, Signal, kill_process, kill_process_group};
        use std::os::unix::process::CommandExt as _;

        let whole_group = rng.below(2) == 0;
        let aimed_at_exit = iteration % 2 == 1;
        let project = tempdir()?;
        let root = project.path().canonicalize()?;
        let mut command = TestCommand::new(std::env::current_exe()?);
        command
            .args(["--exact", "tests::run_supervision::unix::run_stress_fixture", "--nocapture"])
            .env(STRESS_FIXTURE_ROOT, &root)
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped());
        if whole_group {
            command.process_group(0);
        }
        let mut fixture = command.spawn()?;
        if !wait_for_file(&mut fixture, &root.join("armed"), Duration::from_secs(60))? {
            let output = fixture.wait_with_output()?;
            return Err(format!(
                "fixture exited before arming: {}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr)
            )
            .into());
        }
        let armed_seen = Instant::now();
        let delay = if aimed_at_exit {
            // Around the child's own exit: it sleeps STRESS_CHILD_MS after `ready`.
            wait_for_file(&mut fixture, &root.join("ready"), Duration::from_secs(60))?;
            Duration::from_millis(STRESS_CHILD_MS - 30 + rng.below(61))
        } else {
            Duration::from_millis(rng.below(301))
        };
        std::thread::sleep(delay);
        let exited_before_signal = fixture.try_wait()?.is_some();
        let signalled_after_ms = armed_seen.elapsed().as_millis();
        // `try_wait` reaps an exited fixture, so its PID may already be reused:
        // signal only a fixture that is still running (or an unreaped zombie).
        if !exited_before_signal {
            let pid = Pid::from_child(&fixture);
            let _sent = if whole_group {
                kill_process_group(pid, Signal::INT)
            } else {
                kill_process(pid, Signal::INT)
            };
        }
        let signalled_at = Instant::now();
        while fixture.try_wait()?.is_none() {
            if signalled_at.elapsed() > Duration::from_secs(30) {
                let _ignored = fixture.kill();
                let output = fixture.wait_with_output()?;
                return Err(format!(
                    "locket run hung after SIGINT (iteration {iteration}): {}\n{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                )
                .into());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        let output = fixture.wait_with_output()?;
        let rows = count_rows(&root, "SELECT COUNT(*) FROM audit_log WHERE action = 'RUN_POLICY'")?;
        let sessions = count_rows(&root, "SELECT COUNT(*) FROM runtime_sessions")?;
        let run_policy = if rows > 0 { Some(last_run_policy(&root)?) } else { None };
        Ok(StressOutcome {
            whole_group,
            aimed_at_exit,
            signalled_after_ms,
            exited_before_signal,
            exit: output.status,
            fixture_exit: fs::read_to_string(root.join("fixture-exit")).ok(),
            ready: root.join("ready").is_file(),
            rows,
            sessions,
            run_policy,
        })
    }

    /// Checks one iteration and returns its histogram bucket. Assertion
    /// failures panic; an outcome outside the expected space is an error.
    fn check_stress_outcome(outcome: &StressOutcome) -> Result<&'static str, String> {
        use std::os::unix::process::ExitStatusExt as _;

        // Exactly one RUN_POLICY row per spawned child, never more.
        assert!(outcome.rows <= 1, "{outcome:#?}");
        assert_eq!(outcome.rows, outcome.sessions, "a spawned child without a row: {outcome:#?}");
        if outcome.ready {
            assert_eq!(outcome.rows, 1, "the child ran but no row was written: {outcome:#?}");
        }
        let Some((status, metadata)) = &outcome.run_policy else {
            // No child: SIGINT arrived before Locket spawned one.
            assert!(!outcome.exited_before_signal, "{outcome:#?}");
            assert!(!outcome.ready, "{outcome:#?}");
            return match (
                outcome.exit.signal(),
                outcome.exit.code(),
                outcome.fixture_exit.as_deref(),
            ) {
                (Some(2), _, _) => Ok("killed_before_supervision"),
                (_, Some(130), _) => Ok("exited_130_before_watch"),
                (_, Some(0), Some("130")) => Ok("cancelled_before_spawn"),
                _ => Err(format!("unexpected exit without a child: {outcome:#?}")),
            };
        };
        // Locket survived to write the row, so the fixture finished normally.
        assert!(outcome.exit.success(), "{outcome:#?}");
        let ended_by = metadata["ended_by"].as_str().unwrap_or_default();
        let child_exit = metadata["child_exit"].as_i64();
        let uptime_ms = metadata["uptime_ms"].as_u64().unwrap_or(u64::MAX);
        match ended_by {
            "exit" => {
                assert_eq!(child_exit, Some(0), "{outcome:#?}");
                assert_eq!(status, "SUCCESS", "{outcome:#?}");
                assert_eq!(outcome.fixture_exit.as_deref(), Some("0"), "{outcome:#?}");
                assert!(uptime_ms >= STRESS_CHILD_MS - 50, "{outcome:#?}");
                Ok("exit")
            }
            "interrupt" => {
                // Well under the 15 s threshold, so never verified.
                assert_eq!(status, "FAILED", "{outcome:#?}");
                assert!(!outcome.exited_before_signal, "{outcome:#?}");
                // Scored at the interrupt: no later than the signal plus slack.
                let limit = u64::try_from(outcome.signalled_after_ms)
                    .unwrap_or(u64::MAX)
                    .saturating_add(500);
                assert!(uptime_ms <= limit, "{outcome:#?}");
                let expected_exit = if child_exit == Some(0) { "0" } else { "130" };
                assert_eq!(outcome.fixture_exit.as_deref(), Some(expected_exit), "{outcome:#?}");
                Ok(if child_exit == Some(0) { "interrupt_after_clean_exit" } else { "interrupt" })
            }
            other => Err(format!("unexpected ended_by {other:?}: {outcome:#?}")),
        }
    }

    /// Delivers SIGINT to `locket run` at random moments: before supervision,
    /// while the child runs, and around the child's own exit. Every spawned
    /// child must get exactly one `RUN_POLICY` row whose `ended_by` matches
    /// the timing. Run with `--ignored`; set `LOCKET_RUN_STRESS_SEED` to
    /// replay and `LOCKET_RUN_STRESS_ITERATIONS` to change the count.
    #[test]
    #[ignore = "signal-timing stress loop; run with --ignored"]
    fn sigint_timing_stress_writes_one_run_policy_row_per_child()
    -> Result<(), Box<dyn std::error::Error>> {
        let seed = env_u64("LOCKET_RUN_STRESS_SEED").unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0x9E37_79B9_7F4A_7C15, |since| {
                    u64::try_from(since.as_nanos() & u128::from(u64::MAX)).unwrap_or(1)
                })
        }) | 1;
        let iterations = env_u64("LOCKET_RUN_STRESS_ITERATIONS").unwrap_or(50);
        let mut log = std::io::stderr();
        writeln!(log, "sigint stress: seed={seed} iterations={iterations}")?;
        let mut rng = XorShift(seed);
        let mut histogram = std::collections::BTreeMap::<&str, usize>::new();
        for iteration in 0..iterations {
            let outcome = stress_iteration(&mut rng, iteration)
                .map_err(|error| format!("seed={seed} iteration={iteration}: {error}"))?;
            let bucket = check_stress_outcome(&outcome)
                .map_err(|error| format!("seed={seed} iteration={iteration}: {error}"))?;
            writeln!(
                log,
                "iteration {iteration}: {bucket} (group={}, aimed_at_exit={}, after={}ms)",
                outcome.whole_group, outcome.aimed_at_exit, outcome.signalled_after_ms
            )?;
            *histogram.entry(bucket).or_default() += 1;
        }
        writeln!(log, "sigint stress: seed={seed} outcomes={histogram:?}")?;
        let spawned: usize = histogram
            .iter()
            .filter(|(bucket, _)| {
                matches!(**bucket, "exit" | "interrupt" | "interrupt_after_clean_exit")
            })
            .map(|(_, count)| count)
            .sum();
        assert!(spawned > 0, "no iteration reached a child; seed={seed}: {histogram:?}");
        Ok(())
    }
}
