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
