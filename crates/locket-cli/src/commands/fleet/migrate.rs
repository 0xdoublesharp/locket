//! `locket migrate --fleet`: chain the fleet steps and stop at the first one
//! the user declines or that fails.

use std::io::Write;
use std::path::PathBuf;
use std::time::Duration;

use clap::Args;

use super::archive::{ArchiveArgs, archive_fleet};
use super::setup::{PolicySetupArgs, policy_setup_fleet};
use super::verify::{FleetVerifyArgs, fleet_verify};
use crate::UnlockArgs;
use crate::commands::agent::require_no_outdated_agent;
use crate::commands::vault::{keychain, lock};
use crate::runtime::RuntimeContext;
use crate::runtime::error::CliError;

/// Arguments for `locket migrate`.
#[derive(Debug, Args)]
pub struct MigrateArgs {
    /// Run `keychain migrate`, `unlock --all`, `policy setup --fleet`,
    /// `fleet verify`, and `archive --fleet` in order, stopping at the first
    /// step you decline or that fails.
    #[arg(long, required = true)]
    pub fleet: bool,
    /// Agent unlock lifetime in seconds for `unlock --all`. Defaults to the
    /// configured `agent.unlock_ttl`, as plain `locket unlock` does.
    #[arg(long, value_name = "SECONDS", value_parser = clap::value_parser!(u64).range(1..=86_400))]
    pub ttl: Option<u64>,
    /// How long a dev server must stay up during `fleet verify` (1s to 600s).
    #[arg(long, value_name = "DURATION", default_value = "20s", value_parser = crate::parse_verify_for)]
    pub verify_for: Duration,
    /// Seconds a finite check may run during `fleet verify` (1 to 600).
    #[arg(long, value_name = "SECONDS", default_value_t = 120, value_parser = clap::value_parser!(u64).range(1..=600))]
    pub verify_timeout: u64,
    /// Directory that receives one 0700 subdirectory per project, holding one
    /// timestamp directory per run.
    #[arg(long, value_name = "DIR", default_value = "~/.locket-archive")]
    pub archive_root: PathBuf,
    /// Projects whose live env files are archived without a verified run (repeatable).
    #[arg(long = "without-verify", value_name = "PROJECT")]
    pub without_verify: Vec<String>,
}

const STEPS: [&str; 5] =
    ["keychain migrate", "unlock --all", "policy setup --fleet", "fleet verify", "archive --fleet"];

/// `locket migrate --fleet`.
pub fn migrate_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &MigrateArgs,
) -> Result<u8, CliError> {
    // Every step writes vault state; an older agent would race those writes.
    require_no_outdated_agent(context, "run migrate --fleet")?;
    for (index, name) in STEPS.iter().enumerate() {
        writeln!(output, "== step {}/{}: locket {name}", index + 1, STEPS.len())?;
        output.flush()?;
        let step = run_step(context, output, args, index);
        let code = match step {
            Ok(0) => continue,
            Ok(code) => code,
            Err(error) => {
                writeln!(output, "migrate_fleet: stopped at step {} ({name}): {error}", index + 1)?;
                return Err(error);
            }
        };
        writeln!(output, "migrate_fleet: stopped at step {} ({name})", index + 1)?;
        return Ok(code);
    }
    writeln!(output, "migrate_fleet: completed")?;
    Ok(0)
}

fn run_step(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &MigrateArgs,
    index: usize,
) -> Result<u8, CliError> {
    match index {
        0 => {
            if context.key_store.legacy_migration().is_none() {
                writeln!(output, "skipped: this key store keeps no legacy Keychain items")?;
                return Ok(0);
            }
            if context.key_store.side_by_side_home().is_some() {
                writeln!(
                    output,
                    "skipped: this side-by-side LOCKET_HOME never reads legacy Keychain items"
                )?;
                return Ok(0);
            }
            keychain::migrate_command(context, output, false)
        }
        1 => {
            let unlock = UnlockArgs { all: true, ttl: args.ttl, ..UnlockArgs::default() };
            lock::unlock_command(context, output, &unlock).map(|()| 0)
        }
        2 => {
            let setup = PolicySetupArgs { fleet: true, projects: Vec::new(), json: false };
            policy_setup_fleet(context, output, &setup).map(|outcome| outcome.exit_code())
        }
        3 => {
            let verify = FleetVerifyArgs {
                verify_for: args.verify_for,
                verify_timeout: args.verify_timeout,
                projects: Vec::new(),
                json: false,
                env_only: false,
                rerun: false,
                show_output: false,
            };
            // A failed run leaves its files unready, so archiving skips them;
            // only a Ctrl-C stops the session here.
            let outcome = fleet_verify(context, output, &verify)?;
            Ok(if outcome.aborted { outcome.exit_code() } else { 0 })
        }
        _ => {
            let archive = ArchiveArgs {
                fleet: true,
                archive_root: args.archive_root.clone(),
                without_verify: args.without_verify.clone(),
                projects: Vec::new(),
                json: false,
            };
            Ok(archive_fleet(context, output, &archive)?.map_or(0, |outcome| outcome.exit_code()))
        }
    }
}
