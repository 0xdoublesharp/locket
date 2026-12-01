//! `fleet verify --env-only`: checks what a policy delivers without running
//! the repository's command.
//!
//! Locket spawns its own probe child, `locket internal-env-probe`, in place
//! of the policy's command, under the same grant, environment construction
//! and working directory. The probe writes the names of the environment it
//! received, never a value, to its stdout, which is an anonymous temporary
//! file, not the redacted output path. The CLI then compares the values it
//! delivered, held in memory, with the source env files' values for the
//! policy's required and optional names the files provide, in constant time.
//! Only names are reported.

use std::collections::BTreeSet;
use std::io::{self, Read, Seek, Write};

use zeroize::Zeroizing;

use crate::commands::secrets::import::equal_value_bytes;

/// Frames the probe's report so other output on the same stream (a test
/// harness banner) is ignored.
const BEGIN: &[u8] = b"\0LOCKET_ENV_PROBE_BEGIN\0";
const END: &[u8] = b"\0LOCKET_ENV_PROBE_END\0";
/// The probe reports at most this many bytes of names.
const MAX_REPORT_BYTES: u64 = 1024 * 1024;

/// Writes the framed, NUL-separated names of this process's environment.
/// Values are never written.
///
/// # Errors
///
/// Returns write errors.
pub fn write_report(output: &mut impl Write) -> io::Result<()> {
    output.write_all(BEGIN)?;
    for (name, _) in std::env::vars_os() {
        let name = name.to_string_lossy();
        if !name.is_empty() && !name.contains('\0') {
            output.write_all(name.as_bytes())?;
            output.write_all(b"\0")?;
        }
    }
    output.write_all(END)?;
    output.flush()
}

/// Parses a report written by [`write_report`]. `None` when the frame is
/// missing or incomplete.
pub fn parse_report(bytes: &[u8]) -> Option<BTreeSet<String>> {
    let start = find(bytes, BEGIN)? + BEGIN.len();
    let end = start + find(&bytes[start..], END)?;
    Some(
        bytes[start..end]
            .split(|byte| *byte == 0)
            .filter(|name| !name.is_empty())
            .map(|name| String::from_utf8_lossy(name).into_owned())
            .collect(),
    )
}

fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|window| window == needle)
}

/// Reads a probe report from the child's stdout file.
///
/// # Errors
///
/// Returns read errors.
pub fn read_report(file: &mut std::fs::File) -> io::Result<Option<BTreeSet<String>>> {
    file.rewind()?;
    let mut bytes = Vec::new();
    file.take(MAX_REPORT_BYTES).read_to_end(&mut bytes)?;
    Ok(parse_report(&bytes))
}

/// The probe program and its arguments: this executable's hidden
/// `internal-env-probe` subcommand. Under `cargo test` the test harness is
/// the current executable, so it runs the report fixture test instead.
///
/// # Errors
///
/// Returns an error when the current executable cannot be found.
pub fn probe_command() -> io::Result<(String, Vec<String>)> {
    let program = std::env::current_exe()?.to_string_lossy().into_owned();
    #[cfg(not(test))]
    let args = vec!["internal-env-probe".to_owned()];
    #[cfg(test)]
    let args = [
        "--exact",
        "commands::exec::env_probe::tests::env_probe_report_fixture",
        "--nocapture",
        "--test-threads=1",
    ]
    .map(str::to_owned)
    .to_vec();
    Ok((program, args))
}

/// One env file's parsed entries, values kept in memory only.
pub type EnvFileValues = Vec<(String, Zeroizing<String>)>;

/// Values of the source env files a probe is compared against.
pub struct EnvProbeExpectation {
    /// Each file, relative to the project root, with its parsed values.
    pub files: Vec<(String, EnvFileValues)>,
}

impl std::fmt::Debug for EnvProbeExpectation {
    /// File names and key counts only; never a value.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_list()
            .entries(self.files.iter().map(|(file, values)| (file, values.len())))
            .finish()
    }
}

/// Compares what the probe child received with the source files.
///
/// `policy_names` are the policy's required, optional and `@shared` names.
/// `delivered` is the environment Locket built for the child. `arrived` is
/// the probe's report. Names only in the result.
pub fn compare(
    expected: &EnvProbeExpectation,
    policy_names: &BTreeSet<String>,
    delivered: &locket_exec::EnvMap,
    arrived: &BTreeSet<String>,
) -> locket_agent::RunEnvProbeAudit {
    let mut checked = BTreeSet::new();
    let mut missing = BTreeSet::new();
    let mut mismatched = BTreeSet::new();
    for (_, values) in &expected.files {
        for (name, value) in values {
            if !policy_names.contains(name) {
                continue;
            }
            checked.insert(name.clone());
            match delivered.get(name) {
                Some(_) if !arrived.contains(name) => {
                    missing.insert(name.clone());
                }
                None => {
                    missing.insert(name.clone());
                }
                Some(delivered) => {
                    if !equal_value_bytes(delivered.as_bytes(), value.as_bytes()) {
                        mismatched.insert(name.clone());
                    }
                }
            }
        }
    }
    locket_agent::RunEnvProbeAudit {
        files: expected.files.iter().map(|(file, _)| file.clone()).collect(),
        checked: checked.into_iter().collect(),
        missing: missing.into_iter().collect(),
        mismatched: mismatched.into_iter().collect(),
    }
}

/// Whether a probe result passes: it checked at least one name, and every
/// checked name arrived with the file's value.
pub const fn passed(result: &locket_agent::RunEnvProbeAudit) -> bool {
    !result.checked.is_empty() && result.missing.is_empty() && result.mismatched.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probe child under `cargo test`; see [`probe_command`]. Harmless
    /// in a normal test run: the report goes to captured stdout.
    #[test]
    fn env_probe_report_fixture() -> io::Result<()> {
        write_report(&mut io::stdout().lock())
    }

    #[test]
    fn a_report_round_trips_names_and_ignores_surrounding_output() {
        let mut bytes = b"running 1 test\n".to_vec();
        bytes.extend_from_slice(BEGIN);
        bytes.extend_from_slice(b"API_KEY\0HOST\0");
        bytes.extend_from_slice(END);
        bytes.extend_from_slice(b"test ok\n");
        let names = parse_report(&bytes).unwrap_or_default();
        assert_eq!(names.into_iter().collect::<Vec<_>>(), ["API_KEY", "HOST"]);
        let mut empty = BEGIN.to_vec();
        empty.extend_from_slice(END);
        assert_eq!(parse_report(&empty), Some(BTreeSet::new()));
        assert_eq!(parse_report(b"no frame"), None);
        let mut truncated = BEGIN.to_vec();
        truncated.extend_from_slice(b"API_KEY\0");
        assert_eq!(parse_report(&truncated), None);
    }

    #[test]
    fn write_report_never_writes_values() -> io::Result<()> {
        let mut output = Vec::new();
        write_report(&mut output)?;
        let names = parse_report(&output).unwrap_or_default();
        let has_path = names.contains("PATH")
            || (cfg!(windows) && names.iter().any(|name| name.eq_ignore_ascii_case("PATH")));
        assert!(has_path, "{names:?}");
        if let Some(path) = std::env::var_os("PATH").filter(|path| path.len() > 8) {
            let path = path.to_string_lossy().into_owned();
            assert!(!String::from_utf8_lossy(&output).contains(&path));
        }
        Ok(())
    }

    fn values(entries: &[(&str, &str)]) -> Vec<(String, Zeroizing<String>)> {
        entries.iter().map(|(n, v)| ((*n).to_owned(), Zeroizing::new((*v).to_owned()))).collect()
    }

    #[test]
    fn compare_reports_missing_and_mismatched_names_only() {
        let expected = EnvProbeExpectation {
            files: vec![(
                ".env".to_owned(),
                values(&[("API_KEY", "same"), ("DB_URL", "file"), ("TOKEN", "x"), ("EXTRA", "y")]),
            )],
        };
        let policy: BTreeSet<String> =
            ["API_KEY", "DB_URL", "TOKEN"].map(str::to_owned).into_iter().collect();
        let delivered: locket_exec::EnvMap =
            [("API_KEY", "same"), ("DB_URL", "vault"), ("TOKEN", "x")]
                .into_iter()
                .map(|(n, v)| (n.to_owned(), locket_exec::env_value(v.to_owned())))
                .collect();
        let arrived: BTreeSet<String> =
            ["API_KEY", "DB_URL"].map(str::to_owned).into_iter().collect();
        let result = compare(&expected, &policy, &delivered, &arrived);
        assert_eq!(result.checked, ["API_KEY", "DB_URL", "TOKEN"]);
        assert_eq!(result.missing, ["TOKEN"]);
        assert_eq!(result.mismatched, ["DB_URL"]);
        assert!(!passed(&result));
        let empty = compare(&expected, &BTreeSet::new(), &delivered, &arrived);
        assert!(!passed(&empty), "a probe that checks nothing fails closed");
    }
}
