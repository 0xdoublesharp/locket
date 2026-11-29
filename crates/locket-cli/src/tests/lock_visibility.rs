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
    _fleet: Fleet,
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
        Ok(Self { project, agent: Some(agent), _fleet: fleet, _agent_dir: agent_dir })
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
    assert!(fixture.lock_log_lines()?.is_empty());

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
