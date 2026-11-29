//! Keychain read counts for one command, split by process.
//!
//! [`with_keychain_counts`] counts this process's root and legacy Keychain
//! reads (see [`locket_platform::with_keychain_access_report`]) and adds the
//! counts the agent reports in its `Unlock` and `UnlockBatch` replies. `agent`
//! starts at zero and becomes unknown (`None`) when such a reply carries no
//! counts, for example from an older agent or an error reply.

use std::cell::RefCell;
use std::io::Write;

use locket_platform::{KeychainAccessReport, with_keychain_access_report};
use serde_json::{Value, json};

use crate::runtime::error::CliError;

/// The agent's counts in one scope; `known` turns false once a reply lacked them.
#[derive(Clone, Copy, Debug)]
struct AgentTotal {
    report: KeychainAccessReport,
    known: bool,
}

impl AgentTotal {
    fn zero() -> Self {
        Self { report: KeychainAccessReport::default(), known: true }
    }

    const fn add(&mut self, next: Option<KeychainAccessReport>) {
        match next {
            Some(next) => self.report.merge(&next),
            None => self.known = false,
        }
    }

    fn get(self) -> Option<KeychainAccessReport> {
        self.known.then_some(self.report)
    }
}

thread_local! {
    /// Agent counts for the active scope, or `None` outside any scope.
    static AGENT_REPORT: RefCell<Option<AgentTotal>> = const { RefCell::new(None) };
}

/// Keychain reads one command made, per process.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct KeychainCounts {
    /// Reads this CLI process made.
    pub cli: KeychainAccessReport,
    /// Reads the agent reported for this command's unlock requests, or `None`
    /// when an agent reply did not include them.
    pub agent: Option<KeychainAccessReport>,
}

impl KeychainCounts {
    /// Metadata-only JSON: `reads`, `root`, `legacy`, `migrated`, and the
    /// per-process read counts `cli` and `agent` (`null` when unknown).
    #[must_use]
    pub fn to_json(self) -> Value {
        let total = self.agent.map_or(self.cli, |agent| self.cli.combined(&agent));
        json!({
            "reads": total.reads(),
            "root": total.root_reads,
            "legacy": total.legacy_reads,
            "migrated": total.migrated,
            "cli": self.cli.reads(),
            "agent": self.agent.map(|agent| agent.reads()),
        })
    }

    /// Writes the `keychain: reads=N (root=R legacy=L) migrated=M cli=C agent=A`
    /// line that `locket unlock` prints.
    ///
    /// # Errors
    ///
    /// Returns write errors.
    pub fn write_line(self, output: &mut impl Write) -> Result<(), CliError> {
        crate::commands::vault::lock::write_keychain_report(output, &self.cli, self.agent.as_ref())
    }
}

/// Runs `operation` and returns the Keychain reads this process made and the
/// reads the agent reported while it ran. Scopes nest: an inner scope's agent
/// counts are also added to the enclosing scope.
pub fn with_keychain_counts<T>(operation: impl FnOnce() -> T) -> (T, KeychainCounts) {
    /// Restores the enclosing scope's total, which is `None` outside any scope.
    struct ScopeReset(Option<AgentTotal>);
    impl Drop for ScopeReset {
        fn drop(&mut self) {
            let previous = self.0.take();
            AGENT_REPORT.with(|slot| {
                let mut slot = slot.borrow_mut();
                let inner = slot.take().and_then(AgentTotal::get);
                *slot = previous.map(|mut outer| {
                    outer.add(inner);
                    outer
                });
            });
        }
    }

    let previous = AGENT_REPORT.with(|slot| slot.borrow_mut().replace(AgentTotal::zero()));
    let _reset = ScopeReset(previous);
    let (value, cli) = with_keychain_access_report(operation);
    let agent = AGENT_REPORT.with(|slot| slot.borrow().and_then(AgentTotal::get));
    (value, KeychainCounts { cli, agent })
}

/// Adds the `keychain` counts of an agent `Unlock` or `UnlockBatch` success
/// payload to the active scope. A payload without counts makes the agent's
/// total unknown.
pub fn record_agent_unlock_reply(payload: &Value) {
    let next = payload
        .get("keychain")
        .and_then(|value| serde_json::from_value::<KeychainAccessReport>(value.clone()).ok());
    record(next);
}

/// Marks the agent's counts unknown, for an unlock request that failed after
/// the agent may have read the Keychain.
pub fn record_agent_unlock_unknown() {
    record(None);
}

fn record(next: Option<KeychainAccessReport>) {
    AGENT_REPORT.with(|slot| {
        if let Some(total) = slot.borrow_mut().as_mut() {
            total.add(next);
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reads(root: u64, legacy: u64) -> KeychainAccessReport {
        KeychainAccessReport { root_reads: root, legacy_reads: legacy, ..Default::default() }
    }

    #[test]
    fn agent_counts_add_up_and_become_unknown_without_a_report() {
        let ((), counts) = with_keychain_counts(|| {
            record_agent_unlock_reply(&json!({ "keychain": reads(1, 2) }));
            record_agent_unlock_reply(&json!({ "keychain": reads(1, 0) }));
        });
        assert_eq!(counts.agent, Some(reads(2, 2)));
        assert_eq!(counts.to_json()["agent"], 4);
        assert_eq!(counts.to_json()["reads"], 4);
        assert_eq!(counts.to_json()["cli"], 0);

        let ((), counts) = with_keychain_counts(|| {
            record_agent_unlock_reply(&json!({ "batch_size": 0 }));
            record_agent_unlock_reply(&json!({ "keychain": reads(1, 0) }));
        });
        assert_eq!(counts.agent, None);
        assert_eq!(counts.to_json()["agent"], Value::Null);
    }

    #[test]
    fn nested_scopes_add_agent_counts_to_the_outer_scope() {
        record_agent_unlock_reply(&json!({ "keychain": reads(9, 9) }));
        let (inner, outer) = with_keychain_counts(|| {
            let ((), inner) = with_keychain_counts(|| {
                record_agent_unlock_reply(&json!({ "keychain": reads(1, 0) }));
            });
            record_agent_unlock_reply(&json!({ "keychain": reads(0, 1) }));
            inner
        });
        assert_eq!(inner.agent, Some(reads(1, 0)));
        assert_eq!(outer.agent, Some(reads(1, 1)));
        let mut line = Vec::new();
        assert!(outer.write_line(&mut line).is_ok());
        assert_eq!(
            String::from_utf8_lossy(&line),
            "keychain: reads=2 (root=1 legacy=1) migrated=0 cli=0 agent=2\n"
        );
    }
}
