//! `locket keychain migrate`: wrap every legacy per-project OS Keychain key
//! under `root:local-v1` in one pass, without unlocking any vault.

use std::io::{self, Write};

use locket_core::LocketError;
use locket_platform::{
    KeychainAccessReport, LegacyKeyMigrationStatus, PlatformError, ROOT_KEK_ITEM,
    legacy_migration_keychain_reads_bound, with_keychain_access_report,
};
use serde_json::json;

use crate::commands::agent::exclude_agent_startup;
use crate::commands::vault::lock::write_keychain_report;
use crate::runtime::error::typed_cli_error;
use crate::{CliError, RuntimeContext, open_store};

const STATUSES: [LegacyKeyMigrationStatus; 4] = [
    LegacyKeyMigrationStatus::Migrated,
    LegacyKeyMigrationStatus::AlreadyWrapped,
    LegacyKeyMigrationStatus::MissingLegacy,
    LegacyKeyMigrationStatus::Failed,
];

/// A side-by-side `LOCKET_HOME` reads no legacy item, so there is nothing
/// to migrate there.
fn refuse_in_side_by_side_home(context: &RuntimeContext) -> Result<(), CliError> {
    context.key_store.side_by_side_home().map_or(Ok(()), |home| {
        Err(typed_cli_error(
            LocketError::MetadataInvalid,
            format!(
                "LOCKET_HOME {} is a side-by-side home, which never reads legacy Keychain items; create each vault here with `locket init` in its folder (with this LOCKET_HOME set) and re-import its .env files",
                home.display()
            ),
        ))
    })
}

/// Runs `locket keychain migrate`. Returns exit code 1 when any vault failed.
pub fn migrate_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    json_output: bool,
) -> Result<u8, CliError> {
    let Some(migration) = context.key_store.legacy_migration() else {
        return Err(typed_cli_error(
            LocketError::MetadataInvalid,
            "this key store has no legacy per-project Keychain items to migrate",
        ));
    };
    refuse_in_side_by_side_home(context)?;
    // No agent may start while the Keychain items are rewritten.
    let _startup = exclude_agent_startup(context, "migrate legacy Keychain items")?;
    let store = open_store(context)?;
    let projects = store.list_projects()?;
    let project_ids: Vec<String> = projects.iter().map(|project| project.id.clone()).collect();
    let wrapped = migration.wrapped_project_ids()?;
    // Passphrase-only vaults have no Keychain item and add no dialog, as in
    // `doctor` and `unlock --all`.
    let pending = project_ids
        .iter()
        .filter(|id| !wrapped.contains(*id))
        .filter(|id| !context.passphrase_store.contains_project(id).unwrap_or(false))
        .count();
    if pending > 0 {
        // One dialog per unwrapped vault, plus root:local-v1 itself (read a
        // second time under the lock while no key is wrapped yet).
        let notice = format!(
            "this will show up to {} Keychain dialogs once; later unlocks need 1",
            legacy_migration_keychain_reads_bound(pending, wrapped.len())
        );
        if json_output {
            writeln!(io::stderr(), "locket: {notice}")?;
        } else {
            writeln!(output, "{notice}")?;
            output.flush()?;
        }
    }

    let (result, keychain) =
        with_keychain_access_report(|| migration.migrate_legacy_keys(&project_ids));
    let report = result.map_err(|error| match error {
        PlatformError::KeyringInteractionRequired => typed_cli_error(
            LocketError::UnlockRequired,
            format!(
                "reading the {ROOT_KEK_ITEM} OS Keychain item needs approval in an interactive terminal (LOCKET_NO_PROMPT is set or the dialog was blocked); run `locket keychain migrate` from an interactive desktop terminal"
            ),
        ),
        other => other.into(),
    })?;
    let name_of = |id: &str| {
        projects.iter().find(|project| project.id == id).map_or("", |project| project.name.as_str())
    };
    let failed = report.count(LegacyKeyMigrationStatus::Failed);

    if json_output {
        let vaults: Vec<_> = report
            .outcomes
            .iter()
            .map(|outcome| {
                json!({
                    "project_id": outcome.project_id,
                    "name": name_of(&outcome.project_id),
                    "status": outcome.status.as_str(),
                    "detail": outcome.detail,
                })
            })
            .collect();
        let summary: serde_json::Map<_, _> = STATUSES
            .iter()
            .map(|status| (status.as_str().to_owned(), json!(report.count(*status))))
            .collect();
        let body = json!({
            "vaults": vaults,
            "summary": summary,
            "keychain": keychain_json(&keychain, &KeychainAccessReport::default()),
        });
        writeln!(output, "{}", serde_json::to_string_pretty(&body)?)?;
    } else {
        writeln!(output, "keychain migrate")?;
        for outcome in &report.outcomes {
            let name = name_of(&outcome.project_id);
            match &outcome.detail {
                Some(detail) => writeln!(
                    output,
                    "vault {} ({name}): {} ({detail})",
                    outcome.project_id,
                    outcome.status.as_str()
                )?,
                None => writeln!(
                    output,
                    "vault {} ({name}): {}",
                    outcome.project_id,
                    outcome.status.as_str()
                )?,
            }
        }
        let summary: Vec<String> = STATUSES
            .iter()
            .map(|status| format!("{}={}", status.as_str(), report.count(*status)))
            .collect();
        writeln!(output, "summary: {}", summary.join(" "))?;
        write_keychain_report(output, &keychain, Some(&KeychainAccessReport::default()))?;
        if failed > 0 {
            writeln!(
                output,
                "hint: failed vaults keep their legacy Keychain item; rerun `locket keychain migrate` to retry them"
            )?;
        }
    }
    Ok(u8::from(failed > 0))
}

/// JSON form of the `keychain:` report line.
fn keychain_json(cli: &KeychainAccessReport, agent: &KeychainAccessReport) -> serde_json::Value {
    let total = cli.combined(agent);
    json!({
        "reads": total.reads(),
        "root_reads": total.root_reads,
        "root_creates": total.root_creates,
        "legacy_reads": total.legacy_reads,
        "migrated": total.migrated,
        "cli": cli,
        "agent": agent,
    })
}
