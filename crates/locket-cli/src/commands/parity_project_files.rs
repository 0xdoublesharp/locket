//! `locket parity --project-files`: compares every live env file of a project
//! with the values runtime would serve for its target profile. Discovers the
//! files exactly as `status --fleet` does and prints key names only.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use serde_json::{Value, json};
use zeroize::Zeroize;

use super::ParityArgs;
use super::against::{
    Buckets, PARITY_ACTION, compare_in_agent, compare_locally, parity_grant_payload, read_entries,
    resolve_target, unlock_required_error,
};
use crate::commands::agent::{AgentVaultState, probe_current_agent_vault};
use crate::commands::discovery::require_metadata_store;
use crate::commands::grant_batch::{batch_ttl_seconds, request_grant_batch};
use crate::commands::project::status::{FleetEnvFile, fleet_project_row};
use crate::runtime::error::typed_cli_error;
use crate::{CliError, RuntimeContext};

/// Exit code when the only finding is vault names no live file defines.
const VAULT_ONLY_EXIT: u8 = 2;

/// Runs the comparison and writes its report. Exits `1` when any compared
/// name differs, is missing, or has expired (or a file could not be
/// compared), `2` when the only finding is `vault_only` names, else `0`.
pub(super) fn project_files_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &ParityArgs,
) -> Result<u8, CliError> {
    let (result, keychain) = crate::runtime::keychain_report::with_keychain_counts(|| {
        project_files_report(context, args)
    });
    let mut report = match result {
        Ok(report) => report,
        Err(error) if args.json => {
            let mut value = crate::commands::discovery::error_json(&error);
            value["keychain"] = keychain.to_json();
            crate::commands::discovery::write_json_result(output, Ok(value))?;
            return Ok(error.exit_code());
        }
        Err(error) => return Err(error),
    };
    let code = if !report["in_sync"].as_bool().unwrap_or(false) {
        1
    } else if report["vault_only_count"].as_u64().unwrap_or(0) > 0 {
        VAULT_ONLY_EXIT
    } else {
        0
    };
    if args.json {
        report["keychain"] = keychain.to_json();
        serde_json::to_writer(&mut *output, &report)?;
        writeln!(output)?;
        return Ok(code);
    }
    let names = |value: &Value| {
        let list: Vec<&str> =
            value.as_array().into_iter().flatten().filter_map(Value::as_str).collect();
        if list.is_empty() { "-".to_owned() } else { list.join(", ") }
    };
    writeln!(
        output,
        "parity: project files of {} ({})",
        report["project_name"].as_str().unwrap_or_default(),
        report["route"].as_str().unwrap_or("nothing compared"),
    )?;
    let files = report["files"].as_array().map(Vec::as_slice).unwrap_or_default();
    if files.is_empty() {
        writeln!(output, "files: none (no live env files)")?;
    }
    for file in files {
        let label = format!(
            "{} [{}]",
            file["file"].as_str().unwrap_or_default(),
            file["profile"].as_str().unwrap_or_default()
        );
        match file["status"].as_str().unwrap_or_default() {
            "compared" => writeln!(
                output,
                "  {label}: matching {} | differs: {} | missing: {} | expired: {}",
                file["matching"].as_array().map_or(0, Vec::len),
                names(&file["differs"]),
                names(&file["missing"]),
                names(&file["expired"]),
            )?,
            status => writeln!(
                output,
                "  {label}: {status} ({})",
                file["reason"].as_str().unwrap_or_default()
            )?,
        }
    }
    for profile in report["profiles"].as_array().into_iter().flatten() {
        writeln!(
            output,
            "profile {}: vault_only: {}",
            profile["profile"].as_str().unwrap_or_default(),
            names(&profile["vault_only"]),
        )?;
    }
    writeln!(output, "in_sync: {}", crate::yes_no(code != 1))?;
    if code == VAULT_ONLY_EXIT {
        writeln!(
            output,
            "vault_only: names in the vault that no live file defines (exit 2); check they are still needed"
        )?;
    }
    writeln!(output, "metadata_only: yes")?;
    Ok(code)
}

/// What happened to one live file.
struct FileOutcome {
    file: String,
    profile: String,
    status: &'static str,
    reason: Option<String>,
    duplicate: bool,
    buckets: Buckets,
}

impl FileOutcome {
    fn new(file: &FleetEnvFile, status: &'static str, reason: Option<String>) -> Self {
        Self {
            file: file.rel_path.clone(),
            profile: file.target_profile.clone(),
            status,
            reason,
            duplicate: file.conflict_keys.is_empty() && !file.duplicate_keys.is_empty(),
            buckets: Buckets::default(),
        }
    }

    /// Whether this file fails the run on its own (exit `1`).
    fn out_of_sync(&self) -> bool {
        matches!(self.status, "profile_missing" | "unreadable")
            || !self.buckets.differs.is_empty()
            || !self.buckets.missing.is_empty()
            || !self.buckets.expired.is_empty()
    }

    fn to_json(&self) -> Value {
        json!({
            "file": self.file,
            "profile": self.profile,
            "status": self.status,
            "reason": self.reason,
            "duplicate": self.duplicate,
            "matching": self.buckets.matching,
            "differs": self.buckets.differs,
            "missing": self.buckets.missing,
            "expired": self.buckets.expired,
        })
    }
}

#[allow(clippy::too_many_lines)]
fn project_files_report(context: &RuntimeContext, args: &ParityArgs) -> Result<Value, CliError> {
    let store = require_metadata_store(context)?;
    let target = resolve_target(context, &store, args.project.as_deref())?;
    let row = fleet_project_row(&store, &target.project_id)?.filter(|row| row.root.is_some());
    let Some(row) = row else {
        return Err(typed_cli_error(
            locket_core::LocketError::ProjectRootUntrusted,
            "--project-files needs a trusted project root containing locket.toml",
        ));
    };
    let root = std::path::PathBuf::from(row.root.as_deref().unwrap_or_default());
    let profiles = store.list_profiles(&target.project_id)?;

    // Decide each file before any grant or key is requested.
    let mut outcomes = Vec::new();
    let mut pending = Vec::new();
    for file in &row.env_files_on_disk {
        let skip = |reason: &str| FileOutcome::new(file, "skipped", Some(reason.to_owned()));
        if file.empty {
            outcomes.push(skip("empty (0 keys): nothing to compare"));
        } else if !file.conflict_keys.is_empty() {
            outcomes.push(skip(&format!(
                "conflict: {} defined with a different value by another '{}' file; compare it on its own with `locket parity --against`",
                file.conflict_keys.join(", "),
                file.target_profile
            )));
        } else if file.is_non_dotenv {
            outcomes.push(skip("not dotenv format"));
        } else {
            match read_entries(&root.join(&file.rel_path), args.literal) {
                Err(error) => {
                    outcomes.push(FileOutcome::new(file, "unreadable", Some(error.to_string())));
                }
                Ok(mut entries) => {
                    // The fleet scan matches profile names case-insensitively.
                    let profile = profiles
                        .iter()
                        .find(|profile| profile.name.eq_ignore_ascii_case(&file.target_profile))
                        .filter(|_| !file.target_profile_missing);
                    match profile {
                        None => {
                            let mut outcome = FileOutcome::new(
                                file,
                                "profile_missing",
                                Some(format!(
                                    "profile '{}' does not exist; create it with `locket profile create`",
                                    file.target_profile
                                )),
                            );
                            outcome.buckets.missing =
                                entries.iter().map(|(name, _)| name.clone()).collect();
                            for (_, value) in &mut entries {
                                value.zeroize();
                            }
                            outcomes.push(outcome);
                        }
                        Some(profile) => {
                            pending.push((outcomes.len(), file, profile.clone(), entries));
                            outcomes.push(FileOutcome::new(file, "compared", None));
                        }
                    }
                }
            }
        }
    }

    let route = if pending.is_empty() {
        None
    } else {
        let agent_vault = probe_current_agent_vault(context, &target.project_id, PARITY_ACTION)?;
        // Like `--against`: a running agent that holds the vault locked is
        // unlocked first rather than bypassed through the Keychain.
        if agent_vault == AgentVaultState::Locked {
            return Err(unlock_required_error());
        }
        let via_agent = agent_vault == AgentVaultState::Unlocked;
        // One approval covers every file's comparison grant.
        let batch = if via_agent {
            let requests = pending
                .iter()
                .map(|(_, _, profile, _)| parity_grant_payload(&target.project_id, profile))
                .collect::<Result<Vec<_>, _>>()?;
            let ttl = batch_ttl_seconds(60, 10, requests.len());
            request_grant_batch(context, requests, ttl)?
        } else {
            None
        };
        let compared = locket_platform::with_cached_root_kek(|| {
            let mut results = Vec::new();
            for (index, file, profile, entries) in &pending {
                let buckets = if via_agent {
                    compare_in_agent(
                        context,
                        &target,
                        profile,
                        root.clone(),
                        &root.join(&file.rel_path),
                        args.literal,
                    )
                } else {
                    compare_locally(context, &store, profile, entries, false)
                };
                if let Some(batch) = &batch {
                    batch.revoke_used();
                }
                results.push((*index, buckets?));
            }
            Ok::<_, CliError>(results)
        });
        for (_, _, _, entries) in &mut pending {
            for (_, value) in entries.iter_mut() {
                value.zeroize();
            }
        }
        for (index, buckets) in compared? {
            outcomes[index].buckets = buckets;
        }
        Some(if via_agent { "agent" } else { "local" })
    };

    // A profile's vault names are compared with the union of every compared
    // file targeting it, so `.env` and `.env.local` splitting the keys is
    // not vault-only. Skipped files may belong elsewhere and do not count.
    let mut union: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for outcome in outcomes.iter().filter(|outcome| outcome.status == "compared") {
        let names = union.entry(outcome.profile.clone()).or_default();
        let buckets = &outcome.buckets;
        names.extend(
            buckets
                .matching
                .iter()
                .chain(&buckets.differs)
                .chain(&buckets.missing)
                .chain(&buckets.expired)
                .cloned(),
        );
    }
    let mut vault_only_count = 0_usize;
    let mut profile_reports = Vec::new();
    for (name, file_names) in &union {
        let Some(profile) = profiles.iter().find(|profile| profile.name.eq_ignore_ascii_case(name))
        else {
            continue;
        };
        let vault_only: Vec<String> =
            crate::active_profile_secret_names(&store, &target.project_id, &profile.id)?
                .difference(file_names)
                .cloned()
                .collect();
        vault_only_count += vault_only.len();
        let files: Vec<&str> = outcomes
            .iter()
            .filter(|outcome| outcome.status == "compared" && &outcome.profile == name)
            .map(|outcome| outcome.file.as_str())
            .collect();
        profile_reports.push(json!({ "profile": name, "files": files, "vault_only": vault_only }));
    }
    let in_sync = !outcomes.iter().any(FileOutcome::out_of_sync);
    let display_root = Path::new(&root).display().to_string();
    Ok(json!({
        "project_id": target.project_id,
        "project_name": row.name,
        "root": display_root,
        "mode": "project_files",
        "comparison": "values",
        "route": route,
        "files": outcomes.iter().map(FileOutcome::to_json).collect::<Vec<_>>(),
        "profiles": profile_reports,
        "vault_only_count": vault_only_count,
        "in_sync": in_sync,
        "metadata_only": true,
    }))
}
