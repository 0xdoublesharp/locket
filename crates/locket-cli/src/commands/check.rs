//! The locked-safe check overview uses only metadata already in the local store.

use std::io::Write;

use crate::{CliError, RuntimeContext, resolve_project};

use super::{discovery, parity};

pub fn summary(context: &RuntimeContext, output: &mut impl Write) -> Result<(), CliError> {
    let Some(store) = discovery::read_metadata_store(context)? else {
        writeln!(output, "No local vault yet.")?;
        return Ok(());
    };

    let projects = store.list_project_summaries()?;
    let duplicates = store.list_duplicate_value_groups()?;
    writeln!(output, "Vault projects: {}", projects.len())?;
    writeln!(output, "Indexed duplicate groups: {}", duplicates.len())?;

    if resolve_project(&context.cwd)?.is_some() {
        let report = match parity::parity_report(context, &parity::ParityArgs::default()) {
            Ok(report) => report,
            Err(error)
                if error.locket_kind() == Some(locket_core::LocketError::ProjectRootUntrusted) =>
            {
                writeln!(
                    output,
                    "Current project root is not trusted; run `locket project trust-root` to inspect profile parity."
                )?;
                return Ok(());
            }
            Err(error) => return Err(error),
        };
        for profile in report["profiles"].as_array().into_iter().flatten() {
            let name = profile["profile"].as_str().unwrap_or_default();
            let count = |field: &str| profile[field].as_array().map_or(0, Vec::len);
            writeln!(
                output,
                "{name}: {} missing, {} stale, {} expired, {} expiring soon",
                count("missing"),
                count("stale"),
                count("expired"),
                count("expiring_soon")
            )?;
        }
    }
    Ok(())
}
