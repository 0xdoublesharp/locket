//! What `LOCKET_HOME` selects, for `doctor` and `status`.
//!
//! When `LOCKET_HOME` is set, both commands print the home, the store, the
//! wrapped key file, and the agent socket, so a side-by-side rebuild shows
//! which store and which agent each command uses.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::OnceLock;

use serde_json::{Value, json};

use crate::{CliError, RuntimeContext, agent_socket_path};

/// Whether the `LOCKET_HOME` directory existed before `RuntimeContext`
/// created it, recorded once per process.
static EXISTED_AT_STARTUP: OnceLock<bool> = OnceLock::new();

/// Records whether `home` exists, before the runtime context creates it.
pub fn record_startup_existence(home: &Path) {
    let _ = EXISTED_AT_STARTUP.set(home.is_dir());
}

/// The paths `LOCKET_HOME` selects for this context.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LocketHomeReport {
    /// The `LOCKET_HOME` directory.
    pub home: PathBuf,
    /// Whether it is a side-by-side home (not the default data directory),
    /// which never reads legacy Keychain items.
    pub side_by_side: bool,
    /// Whether the directory existed before this process created it.
    pub existed: bool,
    /// `store.db`.
    pub store: PathBuf,
    /// `master-keys.v1.json`.
    pub wrapped_keys: PathBuf,
    /// The agent endpoint the CLI talks to.
    pub agent_socket: PathBuf,
}

impl LocketHomeReport {
    /// The report for `context`, when `LOCKET_HOME` is set and selects this
    /// context's store directory. `None` otherwise (including test contexts
    /// whose store lives elsewhere).
    pub fn for_context(context: &RuntimeContext) -> Option<Self> {
        let selection = locket_platform::locket_home_selection(&context.cwd)?;
        let data_dir = context.store_path.parent()?;
        if !locket_platform::same_directory(&selection.home, data_dir) {
            return None;
        }
        Some(Self {
            side_by_side: selection.is_side_by_side(),
            existed: EXISTED_AT_STARTUP.get().copied().unwrap_or_else(|| selection.home.is_dir()),
            store: context.store_path.clone(),
            wrapped_keys: data_dir.join(locket_platform::WRAPPED_MASTER_KEYS_FILE),
            agent_socket: agent_socket_path(context),
            home: selection.home,
        })
    }

    /// Warnings `doctor` raises about this home.
    pub fn warnings(&self) -> Vec<String> {
        let mut warnings = Vec::new();
        if !self.existed {
            warnings.push(format!(
                "LOCKET_HOME {} did not exist, so this run created it empty; check the path for a typo",
                self.home.display()
            ));
        }
        if !self.side_by_side {
            warnings.push(format!(
                "LOCKET_HOME {} is the default data directory, so this is the live store, not a side-by-side home; legacy Keychain items are still read here",
                self.home.display()
            ));
        }
        warnings
    }

    /// `home`, `store`, `wrapped_keys`, `agent_socket` and `side_by_side`
    /// as a JSON object.
    pub fn to_json(&self) -> Value {
        json!({
            "home": self.home.display().to_string(),
            "store": self.store.display().to_string(),
            "wrapped_keys": self.wrapped_keys.display().to_string(),
            "agent_socket": self.agent_socket.display().to_string(),
            "side_by_side": self.side_by_side,
        })
    }

    /// One `key: value` line per path, prefixed with `locket_home_`.
    pub fn write_text(&self, output: &mut impl Write) -> Result<(), CliError> {
        writeln!(output, "locket_home: {}", self.home.display())?;
        writeln!(output, "locket_home_store: {}", self.store.display())?;
        writeln!(output, "locket_home_wrapped_keys: {}", self.wrapped_keys.display())?;
        writeln!(output, "locket_home_agent_socket: {}", self.agent_socket.display())?;
        writeln!(
            output,
            "locket_home_side_by_side: {}",
            if self.side_by_side { "yes" } else { "no" }
        )?;
        Ok(())
    }

    /// The single-line detail `doctor` prints.
    pub fn detail(&self) -> String {
        format!(
            "home={} store={} wrapped_keys={} agent_socket={} side_by_side={}",
            self.home.display(),
            self.store.display(),
            self.wrapped_keys.display(),
            self.agent_socket.display(),
            if self.side_by_side { "yes" } else { "no" }
        )
    }
}

/// Adds the `locket_home` object to a `status --json` value when
/// `LOCKET_HOME` is set.
pub fn annotate_json(context: &RuntimeContext, value: &mut Value) {
    if let (Some(report), Some(object)) =
        (LocketHomeReport::for_context(context), value.as_object_mut())
    {
        object.insert("locket_home".to_owned(), report.to_json());
    }
}

/// Writes the `locket_home_*` lines of `status` when `LOCKET_HOME` is set.
pub fn write_status_text(
    context: &RuntimeContext,
    output: &mut impl Write,
) -> Result<(), CliError> {
    LocketHomeReport::for_context(context).map_or(Ok(()), |report| report.write_text(output))
}

#[cfg(test)]
mod tests {
    use super::LocketHomeReport;
    use std::path::PathBuf;

    fn report(existed: bool, side_by_side: bool) -> LocketHomeReport {
        let home = PathBuf::from("/tmp/locket-new");
        LocketHomeReport {
            store: home.join("store.db"),
            wrapped_keys: home.join("master-keys.v1.json"),
            agent_socket: home.join("agent.sock"),
            home,
            side_by_side,
            existed,
        }
    }

    #[test]
    fn a_missing_home_and_the_default_home_each_warn() {
        assert_eq!(report(true, true).warnings(), Vec::<String>::new());
        let missing = report(false, true).warnings();
        assert_eq!(missing.len(), 1);
        assert!(missing[0].contains("did not exist"), "{missing:?}");
        let default = report(true, false).warnings();
        assert_eq!(default.len(), 1);
        assert!(default[0].contains("default data directory"), "{default:?}");
    }

    #[cfg(unix)]
    #[test]
    fn text_json_and_detail_name_every_path() -> Result<(), Box<dyn std::error::Error>> {
        let report = report(true, true);
        let json = report.to_json();
        assert_eq!(json["home"], "/tmp/locket-new");
        assert_eq!(json["store"], "/tmp/locket-new/store.db");
        assert_eq!(json["wrapped_keys"], "/tmp/locket-new/master-keys.v1.json");
        assert_eq!(json["agent_socket"], "/tmp/locket-new/agent.sock");
        assert_eq!(json["side_by_side"], true);
        let mut text = Vec::new();
        report.write_text(&mut text)?;
        let text = String::from_utf8(text)?;
        assert!(text.contains("locket_home: /tmp/locket-new\n"), "{text}");
        assert!(text.contains("locket_home_agent_socket: /tmp/locket-new/agent.sock\n"), "{text}");
        assert!(report.detail().contains("wrapped_keys=/tmp/locket-new/master-keys.v1.json"));
        Ok(())
    }
}
