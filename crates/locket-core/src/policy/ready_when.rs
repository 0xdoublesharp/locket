//! Optional `ready_when` readiness probe of a command policy.
//!
//! `ready_when = { tcp = 3000 }` or
//! `ready_when = { http = "http://localhost:3000/health" }`. A `--verify-for`
//! pass by uptime also requires the probe to succeed at least once before the
//! deadline. Probes reach loopback addresses only.

use std::net::Ipv4Addr;

use serde::Deserialize;

use super::error::PolicyParseError;

/// Where a service policy reports that it is ready.
#[derive(Debug, Clone, Eq, PartialEq)]
pub enum ReadyWhen {
    /// A TCP connection to this loopback port succeeds.
    Tcp(u16),
    /// An HTTP `GET` of a loopback URL answers 2xx or 3xx.
    Http(HttpReadiness),
}

/// A validated loopback `http://` readiness URL.
#[derive(Debug, Clone, Eq, PartialEq)]
pub struct HttpReadiness {
    /// The URL as written in `locket.toml`.
    pub url: String,
    /// `localhost`, an IPv4 loopback address, or `::1` (without brackets).
    pub host: String,
    /// Port, 80 when the URL names none.
    pub port: u16,
    /// Request target: path and query, at least `/`.
    pub target: String,
}

impl ReadyWhen {
    /// The `ready_when` table as `locket.toml` holds it.
    #[must_use]
    pub fn to_toml(&self) -> toml::Value {
        let entry = match self {
            Self::Tcp(port) => ("tcp".to_owned(), toml::Value::Integer(i64::from(*port))),
            Self::Http(http) => ("http".to_owned(), toml::Value::String(http.url.clone())),
        };
        toml::Value::Table(toml::Table::from_iter([entry]))
    }

    /// Metadata-only description, such as `tcp 3000` or `http http://localhost:3000/health`.
    #[must_use]
    pub fn describe(&self) -> String {
        match self {
            Self::Tcp(port) => format!("tcp {port}"),
            Self::Http(http) => format!("http {}", http.url),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawReadyWhen {
    tcp: Option<i64>,
    http: Option<String>,
}

fn invalid(command: &str, message: &str) -> PolicyParseError {
    PolicyParseError::CommandSchema {
        command: command.to_owned(),
        message: format!("ready_when: {message}"),
    }
}

pub(super) fn parse_ready_when(
    command: &str,
    raw: Option<RawReadyWhen>,
) -> Result<Option<ReadyWhen>, PolicyParseError> {
    let Some(raw) = raw else { return Ok(None) };
    match (raw.tcp, raw.http) {
        (Some(port), None) => u16::try_from(port)
            .ok()
            .filter(|port| *port != 0)
            .map(|port| Some(ReadyWhen::Tcp(port)))
            .ok_or_else(|| invalid(command, "tcp must be a port from 1 to 65535")),
        (None, Some(url)) => parse_http(&url)
            .map(|http| Some(ReadyWhen::Http(http)))
            .map_err(|message| invalid(command, message)),
        _ => Err(invalid(command, "set exactly one of tcp or http")),
    }
}

/// Whether `host` (brackets removed) is a loopback host a probe may reach.
#[must_use]
pub fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host == "::1"
        || host.parse::<Ipv4Addr>().is_ok_and(|address| address.is_loopback())
}

fn parse_http(url: &str) -> Result<HttpReadiness, &'static str> {
    let rest = url
        .strip_prefix("http://")
        .ok_or("http must be an http:// URL (https is not supported for local probes)")?;
    if url.chars().any(|c| c.is_control() || c == ' ') {
        return Err("http must not contain spaces or control characters");
    }
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(end);
    if authority.contains('@') {
        return Err("http must not contain userinfo");
    }
    let (host, port) = if let Some(bracketed) = authority.strip_prefix('[') {
        let (host, after) = bracketed.split_once(']').ok_or("http has an unclosed IPv6 host")?;
        (host, after.strip_prefix(':'))
    } else {
        match authority.split_once(':') {
            Some((host, port)) => (host, Some(port)),
            None => (authority, None),
        }
    };
    if !is_loopback_host(host) {
        return Err("http must name localhost, 127.0.0.1, or [::1]; other hosts are refused");
    }
    let port = match port {
        None => 80,
        Some(port) => port
            .parse::<u16>()
            .ok()
            .filter(|port| *port != 0)
            .ok_or("http port must be from 1 to 65535")?,
    };
    let target = tail.split('#').next().unwrap_or_default();
    let target = if target.starts_with('/') { target.to_owned() } else { format!("/{target}") };
    Ok(HttpReadiness { url: url.to_owned(), host: host.to_owned(), port, target })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(tcp: Option<i64>, http: Option<&str>) -> Result<Option<ReadyWhen>, PolicyParseError> {
        parse_ready_when("dev", Some(RawReadyWhen { tcp, http: http.map(str::to_owned) }))
    }

    #[test]
    fn accepts_loopback_tcp_and_http() -> Result<(), PolicyParseError> {
        assert_eq!(parse(Some(3000), None)?, Some(ReadyWhen::Tcp(3000)));
        let Some(ReadyWhen::Http(http)) = parse(None, Some("http://localhost:3000/health?x=1"))?
        else {
            return Err(invalid("dev", "expected http"));
        };
        assert_eq!(
            (http.host.as_str(), http.port, http.target.as_str()),
            ("localhost", 3000, "/health?x=1")
        );
        let Some(ReadyWhen::Http(http)) = parse(None, Some("http://[::1]"))? else {
            return Err(invalid("dev", "expected http"));
        };
        assert_eq!((http.host.as_str(), http.port, http.target.as_str()), ("::1", 80, "/"));
        assert!(parse(None, Some("http://127.0.0.2:8080/"))?.is_some());
        Ok(())
    }

    #[test]
    fn refuses_other_hosts_schemes_and_shapes() {
        for (tcp, http) in [
            (Some(0), None),
            (Some(70_000), None),
            (Some(-1), None),
            (Some(3000), Some("http://localhost:3000")),
            (None, None),
            (None, Some("http://example.com/health")),
            (None, Some("http://10.0.0.5:3000/")),
            (None, Some("http://0.0.0.0:3000/")),
            (None, Some("https://localhost:3000/")),
            (None, Some("http://user:pw@localhost:3000/")),
            (None, Some("http://localhost:0/")),
            (None, Some("http://localhost.evil.test/")),
        ] {
            assert!(parse(tcp, http).is_err(), "{tcp:?} {http:?}");
        }
    }
}
