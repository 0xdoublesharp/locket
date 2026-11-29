//! Why and when the agent locked: the `LOCK` audit source, the `agent.log`
//! line every lock writes, and the `unlocked_until` time `unlock` and
//! `agent status` print.
#![cfg(unix)]
#[allow(unused_imports)]
use super::*;

use super::agent_fixture::FixtureAgent;
use super::fleet_batch::{Fleet, audit_rows, cli};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// One project in a fleet whose context talks to a fixture agent that logs
/// lock events to `agent.log`, as the daemon does.
struct Fixture {
    project: RuntimeContext,
    agent: Option<FixtureAgent>,
    fleet: Fleet,
    _agent_dir: tempfile::TempDir,
}

impl Fixture {
    fn new() -> TestResult<Self> {
        use std::os::unix::fs::PermissionsExt;

        let fleet = Fleet::new()?;
        let agent_dir = tempfile::Builder::new().prefix("l").rand_bytes(4).tempdir()?;
        fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
        let project = RuntimeContext {
            agent_data_dir: Some(agent_dir.path().into()),
            ..fleet.project("alpha")?
        };
        let log_path = crate::agent_log_path(&project);
        let agent = FixtureAgent::start_with(&project, move |state| {
            state.with_lock_observer(crate::commands::agent::agent_log_lock_observer(log_path))
        })?;
        Ok(Self { project, agent: Some(agent), fleet, _agent_dir: agent_dir })
    }

    fn agent(&self) -> TestResult<&FixtureAgent> {
        Ok(self.agent.as_ref().ok_or("agent stopped")?)
    }

    /// The `agent.log` lines with `action: "lock"`.
    fn lock_log_lines(&self) -> TestResult<Vec<serde_json::Value>> {
        let log = fs::read_to_string(crate::agent_log_path(&self.project)).unwrap_or_default();
        let mut lines = Vec::new();
        for line in log.lines() {
            let entry: serde_json::Value = serde_json::from_str(line)?;
            if entry["action"] == "lock" {
                lines.push(entry);
            }
        }
        Ok(lines)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        if let Some(agent) = self.agent.take() {
            let _ignored = agent.stop();
        }
    }
}

#[test]
fn a_ttl_expiry_writes_a_ttl_expired_lock_row_and_an_agent_log_line() -> TestResult {
    let fixture = Fixture::new()?;
    FixtureAgent::unlock(&fixture.project)?;
    assert_eq!(fixture.lock_log_lines()?, Vec::<serde_json::Value>::new());

    assert_eq!(fixture.agent()?.expire_all_unlocks()?, 1);

    let rows = audit_rows(&fixture.project, "LOCK")?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].1["source"], "ttl_expired", "{rows:?}");
    let lines = fixture.lock_log_lines()?;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert_eq!(line["reason"], "ttl_expired", "{line}");
    assert_eq!(line["vaults_cleared"], 1, "{line}");
    assert_eq!(line["component"], "agent", "{line}");
    assert_eq!(line["severity"], "info", "{line}");
    assert!(line["timestamp"].is_i64(), "{line}");
    // Metadata only: no project id or name.
    let project_id = crate::require_project(&fixture.project)?.config.project_id;
    let text = line.to_string();
    assert!(!text.contains(project_id.as_str()) && !text.contains("alpha"), "{text}");
    Ok(())
}

#[test]
fn an_explicit_lock_writes_an_explicit_agent_log_line() -> TestResult {
    let fixture = Fixture::new()?;
    FixtureAgent::unlock(&fixture.project)?;
    let (code, out) = cli(&fixture.project, &["lock"])?;
    assert_eq!(code, 0, "{out}");
    let lines = fixture.lock_log_lines()?;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["reason"], "explicit");
    assert_eq!(lines[0]["vaults_cleared"], 1);
    Ok(())
}

/// The agent's own `unlocked_until_unix` for `context`'s project.
fn agent_unlocked_until(context: &RuntimeContext) -> TestResult<i64> {
    let project_id = crate::require_project(context)?.config.project_id;
    let snapshot = crate::commands::agent::request_project_status_snapshot(
        &crate::agent_socket_path(context),
        project_id.as_str(),
    )?;
    Ok(snapshot["unlocked_until_unix"].as_i64().ok_or("unlocked_until_unix")?)
}

fn line_value<'a>(out: &'a str, key: &str) -> Option<&'a str> {
    out.lines().find_map(|line| line.strip_prefix(key)?.strip_prefix(": "))
}

#[test]
fn unlock_prints_when_the_unlock_expires() -> TestResult {
    let fixture = Fixture::new()?;
    let (code, out) = cli(&fixture.project, &["unlock", "--ttl", "600"])?;
    assert_eq!(code, 0, "{out}");
    let until = agent_unlocked_until(&fixture.project)?;
    assert_eq!(
        line_value(&out, "unlocked_until"),
        Some(crate::commands::agent::local_time_label(until).as_str()),
        "{out}"
    );
    let now = i64::try_from(current_nanos_for_test() / 1_000_000_000)?;
    assert!((now + 590..=now + 600).contains(&until), "{until} vs {now}");
    Ok(())
}

#[test]
fn unlock_all_prints_the_earliest_expiry() -> TestResult {
    let fixture = Fixture::new()?;
    let (code, out) = cli(&fixture.project, &["unlock", "--all", "--ttl", "900"])?;
    assert_eq!(code, 0, "{out}");
    let until = agent_unlocked_until(&fixture.project)?;
    assert_eq!(
        line_value(&out, "unlocked_until"),
        Some(crate::commands::agent::local_time_label(until).as_str()),
        "{out}"
    );
    Ok(())
}

#[test]
fn a_batch_unlock_prints_the_earliest_expiry() -> TestResult {
    let fixture = Fixture::new()?;
    let beta = RuntimeContext {
        agent_data_dir: fixture.project.agent_data_dir.clone(),
        ..fixture.fleet.project("beta")?
    };
    let (code, out) = cli(
        &fixture.project,
        &["unlock", "--project", "alpha", "--project", "beta", "--ttl", "900"],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("vault beta: unlocked"), "{out}");
    let alpha_until = agent_unlocked_until(&fixture.project)?;
    let beta_until = agent_unlocked_until(&beta)?;
    assert_eq!(
        line_value(&out, "unlocked_until"),
        Some(crate::commands::agent::local_time_label(alpha_until.min(beta_until)).as_str()),
        "{out}"
    );
    Ok(())
}

#[test]
fn agent_status_shows_unlocked_until_then_why_it_locked() -> TestResult {
    let fixture = Fixture::new()?;
    let (code, out) = cli(&fixture.project, &["unlock", "--ttl", "3600"])?;
    assert_eq!(code, 0, "{out}");
    let until = agent_unlocked_until(&fixture.project)?;
    let (_, status) = cli(&fixture.project, &["agent", "status"])?;
    assert_eq!(
        line_value(&status, "unlocked_until"),
        Some(crate::commands::agent::local_time_label(until).as_str()),
        "{status}"
    );
    assert!(line_value(&status, "last_lock").is_none(), "{status}");

    fixture.agent()?.expire_all_unlocks()?;
    let (_, status) = cli(&fixture.project, &["agent", "status"])?;
    assert_eq!(line_value(&status, "lock_state"), Some("locked"), "{status}");
    assert!(line_value(&status, "unlocked_until").is_none(), "{status}");
    let last_lock = line_value(&status, "last_lock").ok_or_else(|| status.clone())?;
    let expired_at = crate::commands::agent::local_time_label(until);
    assert!(
        last_lock.starts_with(&format!("ttl_expired at {expired_at} (unlocked at ")),
        "{status}"
    );
    assert!(last_lock.ends_with("with --ttl 3600)"), "{status}");
    Ok(())
}

fn current_nanos_for_test() -> i128 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| i128::try_from(elapsed.as_nanos()).unwrap_or(i128::MAX))
}
