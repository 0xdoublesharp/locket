//! Polls a policy's `ready_when` probe while a `--verify-for` child runs.
//!
//! The probe runs on its own thread, every 500 ms until it succeeds once or
//! the deadline passes, with short connect and read timeouts so it never
//! delays the child's supervision. It reaches loopback addresses only: the
//! policy parser refuses other hosts, and `localhost` is tried as
//! `127.0.0.1` and `::1` rather than resolved.

use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use locket_core::{HttpReadiness, ReadyWhen};

/// Time between probe attempts.
pub const POLL_INTERVAL: Duration = Duration::from_millis(500);
const CONNECT_TIMEOUT: Duration = Duration::from_millis(300);
const READ_TIMEOUT: Duration = Duration::from_secs(1);

/// A running probe. [`ReadinessProbe::finish`] stops it and reports whether
/// it succeeded before the deadline.
pub struct ReadinessProbe {
    passed: Arc<AtomicBool>,
    stop: Arc<AtomicBool>,
    worker: Option<JoinHandle<()>>,
}

impl ReadinessProbe {
    /// Starts polling `ready_when` until it succeeds or `deadline` passes.
    pub fn start(ready_when: &ReadyWhen, deadline: Instant) -> Self {
        let passed = Arc::new(AtomicBool::new(false));
        let stop = Arc::new(AtomicBool::new(false));
        let ready_when = ready_when.clone();
        let worker = {
            let (passed, stop) = (Arc::clone(&passed), Arc::clone(&stop));
            thread::Builder::new()
                .name("locket-ready-probe".to_owned())
                .spawn(move || {
                    while !stop.load(Ordering::SeqCst) && Instant::now() < deadline {
                        let attempt = Instant::now();
                        if probe_once(&ready_when) && Instant::now() <= deadline {
                            passed.store(true, Ordering::SeqCst);
                            return;
                        }
                        let next = attempt + POLL_INTERVAL;
                        while !stop.load(Ordering::SeqCst) && Instant::now() < next.min(deadline) {
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                })
                .ok()
        };
        Self { passed, stop, worker }
    }

    /// Stops polling and reports whether the probe succeeded before the deadline.
    pub fn finish(mut self) -> bool {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            let _ignored = worker.join();
        }
        self.passed.load(Ordering::SeqCst)
    }
}

impl Drop for ReadinessProbe {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
    }
}

/// One probe attempt.
pub fn probe_once(ready_when: &ReadyWhen) -> bool {
    match ready_when {
        ReadyWhen::Tcp(port) => loopback_addresses("localhost", *port)
            .iter()
            .any(|address| TcpStream::connect_timeout(address, CONNECT_TIMEOUT).is_ok()),
        ReadyWhen::Http(http) => {
            loopback_addresses(&http.host, http.port).iter().any(|address| http_ok(address, http))
        }
    }
}

/// Addresses a loopback host stands for, never resolved through DNS.
fn loopback_addresses(host: &str, port: u16) -> Vec<SocketAddr> {
    if host.eq_ignore_ascii_case("localhost") {
        return vec![
            SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), port),
        ];
    }
    host.parse::<IpAddr>()
        .ok()
        .filter(IpAddr::is_loopback)
        .map(|address| vec![SocketAddr::new(address, port)])
        .unwrap_or_default()
}

/// Whether a `GET` of the readiness target answers 2xx or 3xx.
fn http_ok(address: &SocketAddr, http: &HttpReadiness) -> bool {
    let Ok(mut stream) = TcpStream::connect_timeout(address, CONNECT_TIMEOUT) else {
        return false;
    };
    if stream.set_read_timeout(Some(READ_TIMEOUT)).is_err()
        || stream.set_write_timeout(Some(READ_TIMEOUT)).is_err()
    {
        return false;
    }
    let host = if http.host.contains(':') { format!("[{}]", http.host) } else { http.host.clone() };
    let request = format!(
        "GET {} HTTP/1.0\r\nHost: {host}:{}\r\nUser-Agent: locket-ready-probe\r\nConnection: close\r\n\r\n",
        http.target, http.port
    );
    if stream.write_all(request.as_bytes()).is_err() {
        return false;
    }
    let mut head = [0_u8; 32];
    let mut filled = 0;
    while filled < head.len() {
        match stream.read(&mut head[filled..]) {
            Ok(0) | Err(_) => break,
            Ok(count) => filled += count,
        }
        if head[..filled].contains(&b'\n') {
            break;
        }
    }
    status_is_ready(&head[..filled])
}

/// Parses `HTTP/1.x NNN` and accepts 200 to 399.
fn status_is_ready(head: &[u8]) -> bool {
    status_line_ready(String::from_utf8_lossy(head).lines().next().unwrap_or_default())
}

fn status_line_ready(line: &str) -> bool {
    let mut parts = line.split_whitespace();
    parts.next().is_some_and(|version| version.starts_with("HTTP/"))
        && parts
            .next()
            .and_then(|code| code.parse::<u16>().ok())
            .is_some_and(|code| (200..400).contains(&code))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    fn http(port: u16, target: &str) -> ReadyWhen {
        ReadyWhen::Http(HttpReadiness {
            url: format!("http://127.0.0.1:{port}{target}"),
            host: "127.0.0.1".to_owned(),
            port,
            target: target.to_owned(),
        })
    }

    /// Answers one request with `status` and returns the request line.
    fn serve_once(listener: TcpListener, status: &'static str) -> JoinHandle<String> {
        thread::spawn(move || {
            let Ok((mut stream, _)) = listener.accept() else { return String::new() };
            let mut request = [0_u8; 256];
            let read = stream.read(&mut request).unwrap_or(0);
            let _ignored = write!(stream, "HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n");
            String::from_utf8_lossy(&request[..read]).lines().next().unwrap_or_default().to_owned()
        })
    }

    #[test]
    fn tcp_probe_passes_when_a_port_listens_and_fails_when_closed()
    -> Result<(), Box<dyn std::error::Error>> {
        let listener = TcpListener::bind("127.0.0.1:0")?;
        let port = listener.local_addr()?.port();
        assert!(probe_once(&ReadyWhen::Tcp(port)));
        drop(listener);
        assert!(!probe_once(&ReadyWhen::Tcp(port)));
        Ok(())
    }

    #[test]
    fn http_probe_accepts_2xx_and_3xx_and_refuses_errors() -> Result<(), Box<dyn std::error::Error>>
    {
        for (status, expected) in
            [("200 OK", true), ("302 Found", true), ("404 Not Found", false), ("503 Busy", false)]
        {
            let listener = TcpListener::bind("127.0.0.1:0")?;
            let port = listener.local_addr()?.port();
            let server = serve_once(listener, status);
            assert_eq!(probe_once(&http(port, "/health?x=1")), expected, "{status}");
            let request = server.join().map_err(|_| "server panicked")?;
            assert_eq!(request, "GET /health?x=1 HTTP/1.0");
        }
        Ok(())
    }

    #[test]
    fn a_probe_stops_at_its_deadline_without_success() {
        let listener = TcpListener::bind("127.0.0.1:0").ok();
        let port = listener.as_ref().and_then(|l| l.local_addr().ok()).map_or(1, |a| a.port());
        drop(listener);
        let start = Instant::now();
        let probe =
            ReadinessProbe::start(&ReadyWhen::Tcp(port), start + Duration::from_millis(700));
        thread::sleep(Duration::from_millis(900));
        assert!(!probe.finish());
        assert!(start.elapsed() < Duration::from_secs(3));
    }

    #[test]
    fn non_loopback_addresses_are_never_probed() {
        assert_eq!(loopback_addresses("10.0.0.5", 80), Vec::<SocketAddr>::new());
        assert_eq!(loopback_addresses("example.com", 80), Vec::<SocketAddr>::new());
        assert_eq!(loopback_addresses("localhost", 80).len(), 2);
    }
}
