//! Fleet-wide migration batch verbs: `policy setup --fleet`, `fleet verify`,
//! `archive --fleet`, and `migrate --fleet`.
//!
//! Each verb builds a metadata-only plan from `status --fleet` (shared with
//! `--json` and the read-only MCP tools) and then runs the existing
//! per-project operation from each project's root, so validation and
//! authorization stay in one place.

pub mod archive;
pub mod migrate;
pub mod setup;
pub mod verify;
pub mod verify_output;

use std::collections::BTreeSet;
use std::io::Write;
use std::path::{Path, PathBuf};

use clap::Subcommand;

use crate::commands::discovery::{require_metadata_store, select_project, trusted_project_config};
use crate::commands::project::status::{FleetProjectRow, collect_fleet_rows};
use crate::runtime::RuntimeContext;
use crate::runtime::error::{CliError, typed_cli_error};
use crate::{ResolvedProject, runtime::prompts::prompts_disabled};

/// `locket fleet` subcommands.
#[derive(Debug, Subcommand)]
pub enum FleetCommand {
    /// Run one verification policy per staged profile so its files become ready.
    Verify(verify::FleetVerifyArgs),
}

/// Dispatches `locket fleet`.
pub fn fleet_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    command: &FleetCommand,
) -> Result<u8, CliError> {
    match command {
        FleetCommand::Verify(args) => verify::fleet_verify_command(context, output, args),
    }
}

/// Fleet rows, narrowed to `selectors` (names, ids, or trusted roots) when given.
fn select_rows(
    context: &RuntimeContext,
    selectors: &[String],
) -> Result<Vec<FleetProjectRow>, CliError> {
    let rows = collect_fleet_rows(context)?;
    if selectors.is_empty() {
        return Ok(rows);
    }
    let ids = select_project_ids(context, selectors)?;
    Ok(rows.into_iter().filter(|row| ids.contains(&row.project_id)).collect())
}

fn select_project_ids(
    context: &RuntimeContext,
    selectors: &[String],
) -> Result<BTreeSet<String>, CliError> {
    if selectors.is_empty() {
        return Ok(BTreeSet::new());
    }
    let store = require_metadata_store(context)?;
    selectors
        .iter()
        .map(|selector| select_project(&store, &context.cwd, selector).map(|project| project.id))
        .collect()
}

/// The trusted project configuration behind a fleet row.
fn resolve_row(
    context: &RuntimeContext,
    row: &FleetProjectRow,
) -> Result<ResolvedProject, CliError> {
    let store = require_metadata_store(context)?;
    trusted_project_config(&store, &row.project_id)?.ok_or_else(|| {
        typed_cli_error(
            locket_core::LocketError::ProjectRootUntrusted,
            format!("project {} has no trusted root containing locket.toml", row.name),
        )
    })
}

/// The same context, working from `root`, as if the user had `cd`'d there.
fn project_context(context: &RuntimeContext, root: &Path) -> RuntimeContext {
    RuntimeContext { cwd: root.to_path_buf(), ..context.clone() }
}

fn row_root(row: &FleetProjectRow) -> Option<PathBuf> {
    row.root.as_deref().map(PathBuf::from)
}

/// Whether a human can confirm at this terminal.
pub(super) fn interactive(context: &RuntimeContext) -> bool {
    !prompts_disabled() && context.confirmation_reader.is_interactive()
}

/// Asks for `expected` up to three times, as `policy refresh --all` does.
fn confirm_phrase(
    context: &RuntimeContext,
    output: &mut impl Write,
    label: &str,
    expected: &str,
) -> Result<bool, CliError> {
    const MAX_ATTEMPTS: usize = 3;
    for attempt in 1..=MAX_ATTEMPTS {
        let confirmation = context.confirmation_reader.read_confirmation(label)?;
        if confirmation.trim_end_matches(['\r', '\n']) == expected {
            return Ok(true);
        }
        if attempt < MAX_ATTEMPTS {
            writeln!(
                output,
                "confirmation did not match; type '{expected}' (attempt {}/{MAX_ATTEMPTS}, Ctrl-C to cancel)",
                attempt + 1
            )?;
            output.flush()?;
        }
    }
    Ok(false)
}

fn plural(count: usize, singular: &str, plural: &str) -> String {
    if count == 1 { format!("1 {singular}") } else { format!("{count} {plural}") }
}

/// Command policies whose name marks a finite check, best first.
const CHECK_KINDS: &[&str] = &["test", "build", "typecheck"];

/// Rank of a finite check policy name (`test`, `cargo-test`, `pytest`, ...).
fn check_rank(name: &str) -> Option<usize> {
    let lower = name.to_ascii_lowercase();
    if lower == "pytest" {
        return Some(0);
    }
    let base = ["cargo-", "make-", "forge-", "python-", "pnpm-", "npm-"]
        .iter()
        .find_map(|prefix| lower.strip_prefix(prefix))
        .unwrap_or(&lower);
    let base = if base == "type-check" { "typecheck" } else { base };
    CHECK_KINDS.iter().position(|kind| *kind == base)
}

/// Whether a policy name marks a long-running dev server.
fn is_service_name(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "dev" | "start" | "make-dev" | "serve" | "develop")
}
