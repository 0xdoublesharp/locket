//! `locket policy setup --fleet`: propose and approve first policies for every
//! `needs_policy` project in one review.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use clap::Args;
use serde::Serialize;

use super::{confirm_phrase, interactive, plural, row_root, select_rows};
use crate::commands::policy::{
    NewArgvPolicy, collect_vault_key_metadata, read_locket_toml, save_and_approve_policies,
    stage_new_policies, write_refresh_review,
};
use crate::commands::policy_approval::request_approval_grants;
use crate::commands::project::detect::{
    PolicyCommandTarget, PolicyDetection, detect_policy_commands, suggest_project_keys,
};
use crate::runtime::RuntimeContext;
use crate::runtime::error::{CliError, confirmation_failed_error, tty_required_error};
use crate::{LOCKET_TOML, ResolvedProject};

/// Arguments for `locket policy setup`.
#[derive(Debug, Args)]
pub struct PolicySetupArgs {
    /// Propose policies for every registered project that has live env files
    /// but no command policy, review them together, and approve them at once.
    #[arg(long, required = true)]
    pub fleet: bool,
    /// Limit the proposal to these projects (name, id, or trusted root; repeatable).
    #[arg(long = "project", value_name = "PROJECT")]
    pub projects: Vec<String>,
    /// Print the metadata-only proposal as JSON and write nothing.
    #[arg(long)]
    pub json: bool,
}

/// One proposed policy.
#[derive(Clone, Debug, Serialize)]
pub struct PolicyProposal {
    pub name: String,
    /// `service` (dev server) or `check` (finite test, build, or typecheck).
    pub kind: &'static str,
    pub argv: Vec<String>,
    pub source_file: &'static str,
    /// Suggested optional secret names (`policy allow`).
    pub keys: Vec<String>,
    pub scope: String,
    pub scope_is_fallback: bool,
    pub excluded_sensitive_keys: Vec<String>,
    pub keys_missing_from_default_profile: BTreeMap<String, Vec<String>>,
}

/// Proposed policies for one project.
#[derive(Clone, Debug, Serialize)]
pub struct ProjectProposal {
    pub project: String,
    pub project_id: String,
    pub root: String,
    pub env_files: Vec<String>,
    pub policies: Vec<PolicyProposal>,
}

/// A `needs_policy` project with nothing to propose.
#[derive(Clone, Debug, Serialize)]
pub struct SkippedProject {
    pub project: String,
    pub project_id: String,
    pub reason: String,
}

/// Metadata-only proposal for `policy setup --fleet`.
#[derive(Clone, Debug, Serialize)]
pub struct PolicySetupPlan {
    pub metadata_only: bool,
    pub projects: Vec<ProjectProposal>,
    pub skipped: Vec<SkippedProject>,
}

impl PolicySetupPlan {
    fn policy_count(&self) -> usize {
        self.projects.iter().map(|project| project.policies.len()).sum()
    }
}

/// How `policy setup --fleet` ended.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum SetupOutcome {
    /// Nothing needed a policy (or only the proposal was printed).
    NothingToDo,
    /// The confirmed projects were attempted one by one: `approved` policies
    /// were written and approved, and the named projects failed.
    Applied { approved: usize, failed: Vec<String> },
}

impl SetupOutcome {
    /// `1` when any confirmed project could not be approved.
    pub fn exit_code(&self) -> u8 {
        match self {
            Self::NothingToDo => 0,
            Self::Applied { failed, .. } => u8::from(!failed.is_empty()),
        }
    }
}

/// Builds the proposal without writing anything or reading secret values.
pub fn plan_policy_setup(
    context: &RuntimeContext,
    selectors: &[String],
) -> Result<PolicySetupPlan, CliError> {
    let mut plan =
        PolicySetupPlan { metadata_only: true, projects: Vec::new(), skipped: Vec::new() };
    for row in select_rows(context, selectors)? {
        if row.state != "needs_policy" {
            continue;
        }
        let Some(root) = row_root(&row) else { continue };
        let skip = |reason: String| SkippedProject {
            project: row.name.clone(),
            project_id: row.project_id.clone(),
            reason,
        };
        let policies = match propose_policies(context, &root) {
            Ok(policies) if policies.is_empty() => {
                plan.skipped.push(skip(
                    "no dev/start command or finite check (test, build, typecheck) detected; add one with `locket policy add`".to_owned(),
                ));
                continue;
            }
            Ok(policies) => policies,
            Err(error) => {
                plan.skipped.push(skip(format!("command detection failed: {error}")));
                continue;
            }
        };
        plan.projects.push(ProjectProposal {
            project: row.name.clone(),
            project_id: row.project_id.clone(),
            root: root.display().to_string(),
            env_files: row.env_files_on_disk.iter().map(|file| file.rel_path.clone()).collect(),
            policies,
        });
    }
    Ok(plan)
}

/// The main dev/start command and one finite check, with suggested keys.
fn propose_policies(
    context: &RuntimeContext,
    root: &Path,
) -> Result<Vec<PolicyProposal>, CliError> {
    let detected = detect_policy_commands(root, true)?;
    let service = ["dev", "start", "make-dev"]
        .iter()
        .find_map(|name| detected.iter().find(|row| row.name == *name));
    let check = detected
        .iter()
        .filter_map(|row| super::check_rank(&row.name).map(|rank| (rank, row)))
        .min_by_key(|(rank, _)| *rank)
        .map(|(_, row)| row);
    let chosen: Vec<(&PolicyDetection, &'static str)> = service
        .map(|row| (row, "service"))
        .into_iter()
        .chain(check.map(|row| (row, "check")))
        .collect();
    if chosen.is_empty() {
        return Ok(Vec::new());
    }
    let (vault_keys, key_profiles, default_profile) = collect_vault_key_metadata(context, root);
    let targets: Vec<PolicyCommandTarget> = chosen
        .iter()
        .map(|(row, _)| PolicyCommandTarget {
            name: row.name.clone(),
            argv: row.argv.iter().map(|&arg| arg.to_owned()).collect(),
            shell: None,
        })
        .collect();
    let suggestions = suggest_project_keys(
        root,
        &vault_keys,
        &key_profiles,
        default_profile.as_deref(),
        &targets,
    );
    Ok(chosen
        .into_iter()
        .map(|(row, kind)| {
            let suggestion = suggestions.policies.iter().find(|entry| entry.policy == row.name);
            PolicyProposal {
                name: row.name.clone(),
                kind,
                argv: row.argv.iter().map(|&arg| arg.to_owned()).collect(),
                source_file: row.source_file,
                keys: suggestion.map(|entry| entry.referenced_keys.clone()).unwrap_or_default(),
                scope: suggestion.map(|entry| entry.scope.clone()).unwrap_or_default(),
                scope_is_fallback: suggestion.is_some_and(|entry| entry.scope_is_fallback),
                excluded_sensitive_keys: suggestion
                    .map(|entry| entry.excluded_sensitive_keys.clone())
                    .unwrap_or_default(),
                keys_missing_from_default_profile: suggestion
                    .map(|entry| entry.keys_missing_from_default_profile.clone())
                    .unwrap_or_default(),
            }
        })
        .collect())
}

fn new_policies(project: &ProjectProposal) -> Vec<NewArgvPolicy> {
    project
        .policies
        .iter()
        .map(|policy| NewArgvPolicy {
            name: policy.name.clone(),
            argv: policy.argv.clone(),
            optional_secrets: policy.keys.clone(),
        })
        .collect()
}

struct StagedProject<'a> {
    proposal: &'a ProjectProposal,
    resolved: ResolvedProject,
    document: locket_platform::PolicyFileDocument,
}

/// `locket policy setup --fleet`.
pub fn policy_setup_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &PolicySetupArgs,
) -> Result<(), CliError> {
    match policy_setup_fleet(context, output, args)? {
        SetupOutcome::Applied { failed, .. } if !failed.is_empty() => {
            Err(crate::metadata_invalid_error(format!(
                "policy setup --fleet could not approve {}: {}",
                plural(failed.len(), "project", "projects"),
                failed.join(", ")
            )))
        }
        _ => Ok(()),
    }
}

/// Reviews the proposal, lets the user skip projects, and approves the rest
/// after one typed confirmation. Writes nothing without that confirmation.
#[allow(clippy::too_many_lines)]
pub fn policy_setup_fleet(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &PolicySetupArgs,
) -> Result<SetupOutcome, CliError> {
    let plan = plan_policy_setup(context, &args.projects)?;
    if args.json {
        serde_json::to_writer_pretty(&mut *output, &plan)?;
        writeln!(output)?;
        return Ok(SetupOutcome::NothingToDo);
    }
    for skipped in &plan.skipped {
        writeln!(output, "skipped: {} ({})", skipped.project, skipped.reason)?;
    }
    if plan.projects.is_empty() {
        writeln!(output, "policy_setup_fleet: nothing to propose")?;
        writeln!(output, "metadata_only: yes")?;
        return Ok(SetupOutcome::NothingToDo);
    }

    let mut staged = Vec::new();
    for proposal in &plan.projects {
        let row_context = super::project_context(context, Path::new(&proposal.root));
        let resolved = crate::require_project(&row_context)?;
        let document = read_locket_toml(&resolved.root.join(LOCKET_TOML))?;
        staged.push(StagedProject { proposal, resolved, document });
    }
    writeln!(
        output,
        "policy_setup_fleet: {} across {}",
        plural(plan.policy_count(), "proposed policy", "proposed policies"),
        plural(plan.projects.len(), "project", "projects")
    )?;
    for project in &staged {
        write_project_review(output, project)?;
    }

    if !interactive(context) {
        writeln!(output, "approval needs an interactive terminal; nothing was written")?;
        return Err(tty_required_error("policy setup --fleet requires interactive confirmation"));
    }

    let names: BTreeSet<&str> =
        staged.iter().map(|project| project.proposal.project.as_str()).collect();
    writeln!(
        output,
        "to skip projects, type their names separated by spaces; press Enter to keep all"
    )?;
    output.flush()?;
    let skip_line = context.confirmation_reader.read_confirmation("policy setup --fleet skip")?;
    let mut skipped = BTreeSet::new();
    for token in skip_line.split_whitespace() {
        if names.contains(token) {
            skipped.insert(token.to_owned());
        } else {
            writeln!(output, "not in this proposal, ignored: {token}")?;
        }
    }
    staged.retain(|project| !skipped.contains(&project.proposal.project));
    for name in &skipped {
        writeln!(output, "skipping: {name}")?;
    }
    let total: usize = staged.iter().map(|project| project.proposal.policies.len()).sum();
    if total == 0 {
        writeln!(output, "every project was skipped; nothing was written")?;
        return Err(confirmation_failed_error("policy setup --fleet declined"));
    }

    let expected = if total == 1 {
        "approve 1 policy".to_owned()
    } else {
        format!("approve {total} policies")
    };
    writeln!(output, "review every command and secret name above")?;
    writeln!(output, "type '{expected}' to write and approve them")?;
    output.flush()?;
    if !confirm_phrase(context, output, "policy setup --fleet", &expected)? {
        writeln!(output, "nothing was written")?;
        return Err(confirmation_failed_error(
            "confirmation did not match expected approval phrase",
        ));
    }

    // Refuse before approving anything if any locket.toml changed during the review.
    for project in &staged {
        let path = project.resolved.root.join(LOCKET_TOML);
        if *read_locket_toml(&path)? != *project.document {
            writeln!(output, "nothing was written")?;
            return Err(crate::metadata_invalid_error(format!(
                "command configuration changed during review in {}; retry policy setup --fleet",
                path.display()
            )));
        }
    }
    // One user verification covers every project the agent holds unlocked;
    // a declined one writes nothing.
    let _grants =
        match request_approval_grants(context, staged.iter().map(|project| &project.resolved)) {
            Ok(grants) => grants,
            Err(error) => {
                writeln!(output, "nothing was written")?;
                return Err(error);
            }
        };
    // Each confirmed project is saved on its own: a failure is reported and
    // the rest of the batch still runs, like verify and archive.
    let (approved, failed) =
        locket_platform::with_cached_root_kek(|| -> Result<(usize, Vec<String>), CliError> {
            let mut approved = 0;
            let mut failed = Vec::new();
            for project in &mut staged {
                let new = new_policies(project.proposal);
                let names: Vec<String> = new.iter().map(|policy| policy.name.clone()).collect();
                let saved = stage_new_policies(&mut project.document, &new).and_then(|_| {
                    save_and_approve_policies(context, &project.resolved, &project.document, &names)
                });
                let name = &project.proposal.project;
                match saved {
                    Ok(()) => {
                        approved += names.len();
                        writeln!(output, "approved: {name} ({})", names.join(", "))?;
                    }
                    Err(error) => {
                        writeln!(output, "failed: {name}: {error}")?;
                        failed.push(name.clone());
                    }
                }
            }
            Ok((approved, failed))
        })?;
    writeln!(output, "approved_policies: {approved}")?;
    writeln!(output, "approved_projects: {}", staged.len() - failed.len())?;
    writeln!(output, "failed_projects: {}", failed.len())?;
    writeln!(output, "metadata_only: yes")?;
    Ok(SetupOutcome::Applied { approved, failed })
}

fn write_project_review(
    output: &mut impl Write,
    project: &StagedProject<'_>,
) -> Result<(), CliError> {
    let proposal = project.proposal;
    let mut preview: toml::Value = (*project.document).clone();
    let parsed = stage_new_policies(&mut preview, &new_policies(proposal))?;
    writeln!(output, "project: {} ({})", proposal.project, proposal.project_id)?;
    writeln!(
        output,
        "review_source: {:?}",
        project.resolved.root.join(LOCKET_TOML).display().to_string()
    )?;
    writeln!(output, "env_files: {}", proposal.env_files.join(" "))?;
    for policy in &proposal.policies {
        let Some(command) = parsed.commands.get(&policy.name) else { continue };
        writeln!(
            output,
            "policy_setup: {} ({}, from {})",
            policy.name, policy.kind, policy.source_file
        )?;
        write_refresh_review(output, command, &parsed)?;
        let fallback = if policy.scope_is_fallback { " (fallback)" } else { "" };
        writeln!(output, "suggested_keys_scope: {}{fallback}", policy.scope)?;
        if !policy.excluded_sensitive_keys.is_empty() {
            writeln!(
                output,
                "excluded_sensitive_keys: {} (not suggested for a non-runtime policy)",
                policy.excluded_sensitive_keys.join(" ")
            )?;
        }
        if !policy.keys_missing_from_default_profile.is_empty() {
            let items: Vec<String> = policy
                .keys_missing_from_default_profile
                .iter()
                .map(|(key, profiles)| format!("{key} (in: {})", profiles.join(", ")))
                .collect();
            writeln!(output, "not_in_default_profile: {}", items.join(", "))?;
        }
    }
    Ok(())
}
