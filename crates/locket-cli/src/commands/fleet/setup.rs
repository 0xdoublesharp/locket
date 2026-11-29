//! `locket policy setup --fleet`: propose and approve first policies for every
//! `needs_policy` project, approve the never-approved policies of every
//! `pending_approval` project, and re-approve those whose only change is the
//! policy digest revision, in one review.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use clap::Args;
use serde::Serialize;

use super::{confirm_phrase, interactive, plural, row_root, select_rows};
use crate::commands::policy::{
    NewArgvPolicy, collect_vault_key_metadata, policy_index_matches_source, policy_json,
    read_locket_toml, reapprove_policies, save_and_approve_policies, stage_new_policies,
    write_refresh_review,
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
    /// but no command policy, approve policies in `locket.toml` that were never
    /// approved (such as every policy after a store rebuild), and re-approve
    /// projects whose approvals only predate the current policy digest; review
    /// them together and approve them at once.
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

/// A `pending_approval` project whose `locket.toml` is unchanged since
/// approval: its approvals predate the digest that covers `default_profile`.
#[derive(Clone, Debug, Serialize)]
pub struct ReapprovalProposal {
    pub project: String,
    pub project_id: String,
    pub root: String,
    /// The profile these policies run under outside a bound path scope.
    pub default_profile: Option<String>,
    pub policies: Vec<String>,
}

/// A `pending_approval` project whose `locket.toml` holds policies that were
/// never approved in this store, such as every policy after a store rebuild.
/// The review shows each one in full, as `policy refresh` does.
#[derive(Clone, Debug, Serialize)]
pub struct FirstApprovalProposal {
    pub project: String,
    pub project_id: String,
    pub root: String,
    /// The profile these policies run under outside a bound path scope.
    pub default_profile: Option<String>,
    pub policies: Vec<String>,
}

/// Metadata-only proposal for `policy setup --fleet`.
#[derive(Clone, Debug, Serialize)]
pub struct PolicySetupPlan {
    pub metadata_only: bool,
    pub projects: Vec<ProjectProposal>,
    /// Policies whose approval only predates the current digest.
    pub reapprovals: Vec<ReapprovalProposal>,
    /// Policies with no approval at all.
    pub never_approved: Vec<FirstApprovalProposal>,
    pub skipped: Vec<SkippedProject>,
}

impl PolicySetupPlan {
    fn policy_count(&self) -> usize {
        self.projects.iter().map(|project| project.policies.len()).sum()
    }

    fn reapproval_count(&self) -> usize {
        self.reapprovals.iter().map(|project| project.policies.len()).sum()
    }

    fn never_approved_count(&self) -> usize {
        self.never_approved.iter().map(|project| project.policies.len()).sum()
    }
}

/// Re-approval line of the review.
const REAPPROVE_REASON: &str =
    "re-approve (policy digest now covers default_profile; no command changes)";
/// First-approval line of the review, followed by the policy in full.
const NEVER_APPROVED_REASON: &str = "approve (never approved)";
/// Readiness consequence of re-approval, shown in the review.
const REAPPROVE_READINESS: &str =
    "runs before re-approval don't count toward readiness; `locket fleet verify` runs them again";

/// The approved digest before it hashed `default_profile` and a version tag.
/// It only labels a stale approval whose command, path scopes, and secret
/// rules are unchanged; nothing authorizes against it.
pub fn untagged_policy_source_digest(
    document: &toml::Value,
    name: &str,
) -> Result<String, serde_json::Error> {
    use sha2::{Digest, Sha256};
    let relevant = serde_json::json!({
        "schema_version": document.get("schema_version"),
        "project_id": document.get("project_id"),
        "command": document.get("commands").and_then(|commands| commands.get(name)),
        "paths": document.get("paths"),
        "secrets": document.get("secrets"),
        "variables": document.get("variables"),
    });
    Ok(data_encoding::HEXLOWER.encode(&Sha256::digest(serde_json::to_vec(&relevant)?)))
}

/// The pending policies of one project, by kind.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
struct PendingPolicies {
    /// Approved before the current digest; otherwise unchanged.
    stale: Vec<String>,
    /// No approval row at all.
    never_approved: Vec<String>,
}

/// The pending policies of `source`: those never approved, and those whose
/// approval is stale only because it predates the current digest. Or why the
/// project needs a full `policy refresh` review instead.
fn pending_policies(
    store: &locket_store::Store,
    resolved: &ResolvedProject,
    source: &toml::Value,
) -> Result<Result<PendingPolicies, String>, CliError> {
    let path = resolved.root.join(LOCKET_TOML);
    let Ok(parsed) = locket_core::PolicyDocument::from_toml_value(source) else {
        return Ok(Err(format!("invalid policy configuration in {}", path.display())));
    };
    let mut pending = PendingPolicies::default();
    for name in parsed.commands.keys() {
        let index = store.get_command_policy_index(resolved.config.project_id.as_str(), name)?;
        let Some(index) = index else {
            pending.never_approved.push(name.clone());
            continue;
        };
        let digest = locket_core::policy::policy_source_digest(source, name)?;
        if policy_index_matches_source(&index, resolved, source, name, &digest)? {
            continue;
        }
        let unchanged = index.normalized_json.get("source_path") == Some(&serde_json::json!(path))
            && index.policy_json == policy_json(source, name)?
            && index.normalized_json.get("source_digest").and_then(serde_json::Value::as_str)
                == Some(untagged_policy_source_digest(source, name)?.as_str());
        if !unchanged {
            return Ok(Err(format!("policy {name} changed since approval")));
        }
        pending.stale.push(name.clone());
    }
    Ok(Ok(pending))
}

fn default_profile(source: &toml::Value) -> Option<String> {
    source.get("default_profile").and_then(toml::Value::as_str).map(str::to_owned)
}

/// The pending policies of a `pending_approval` project, with its
/// `default_profile` and trusted root.
struct ClassifiedPending {
    pending: PendingPolicies,
    default_profile: Option<String>,
    root: String,
}

/// The pending policies of a `pending_approval` project, or why they cannot
/// be approved here.
fn classify_pending(
    context: &RuntimeContext,
    root: &Path,
) -> Result<Result<ClassifiedPending, String>, CliError> {
    let resolved = crate::require_project(&super::project_context(context, root))?;
    let store = crate::open_store(context)?;
    crate::ensure_trusted_project_root(&store, &resolved)?;
    let source = read_locket_toml(&resolved.root.join(LOCKET_TOML))?;
    Ok(pending_policies(&store, &resolved, &source)?.map(|pending| ClassifiedPending {
        pending,
        default_profile: default_profile(&source),
        root: resolved.root.display().to_string(),
    }))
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
    let mut plan = PolicySetupPlan {
        metadata_only: true,
        projects: Vec::new(),
        reapprovals: Vec::new(),
        never_approved: Vec::new(),
        skipped: Vec::new(),
    };
    for row in select_rows(context, selectors)? {
        if row.state != "needs_policy" && row.state != "pending_approval" {
            continue;
        }
        let Some(root) = row_root(&row) else { continue };
        let skip = |reason: String| SkippedProject {
            project: row.name.clone(),
            project_id: row.project_id.clone(),
            reason,
        };
        if row.state == "pending_approval" {
            match classify_pending(context, &root) {
                Ok(Ok(ClassifiedPending { pending, default_profile, root })) => {
                    if !pending.stale.is_empty() {
                        plan.reapprovals.push(ReapprovalProposal {
                            project: row.name.clone(),
                            project_id: row.project_id.clone(),
                            root: root.clone(),
                            default_profile: default_profile.clone(),
                            policies: pending.stale,
                        });
                    }
                    if !pending.never_approved.is_empty() {
                        plan.never_approved.push(FirstApprovalProposal {
                            project: row.name.clone(),
                            project_id: row.project_id.clone(),
                            root,
                            default_profile,
                            policies: pending.never_approved,
                        });
                    }
                }
                Ok(Err(reason)) => plan.skipped.push(skip(format!(
                    "{reason}; review it with `locket policy refresh --all --project {}`",
                    row.name
                ))),
                Err(error) => plan.skipped.push(skip(format!("approval check failed: {error}"))),
            }
            continue;
        }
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

/// The pending policies of one `pending_approval` project, approved with one
/// index writer and one grant against the unchanged, reviewed `locket.toml`.
struct StagedPending {
    project: String,
    project_id: String,
    resolved: ResolvedProject,
    document: locket_platform::PolicyFileDocument,
    pending: PendingPolicies,
}

impl StagedPending {
    const fn policy_count(&self) -> usize {
        self.pending.stale.len() + self.pending.never_approved.len()
    }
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
    if plan.projects.is_empty() && plan.reapprovals.is_empty() && plan.never_approved.is_empty() {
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
    let mut pending = stage_pending(context, &plan)?;
    if !staged.is_empty() {
        writeln!(
            output,
            "policy_setup_fleet: {} across {}",
            plural(plan.policy_count(), "proposed policy", "proposed policies"),
            plural(plan.projects.len(), "project", "projects")
        )?;
    }
    if !plan.never_approved.is_empty() {
        writeln!(
            output,
            "policy_setup_fleet: {} never approved, to approve across {}",
            plural(plan.never_approved_count(), "policy", "policies"),
            plural(plan.never_approved.len(), "project", "projects")
        )?;
    }
    if !plan.reapprovals.is_empty() {
        writeln!(
            output,
            "policy_setup_fleet: {} to re-approve across {}",
            plural(plan.reapproval_count(), "policy", "policies"),
            plural(plan.reapprovals.len(), "project", "projects")
        )?;
    }
    for project in &staged {
        write_project_review(output, project)?;
    }
    for project in &pending {
        write_pending_review(output, project)?;
    }
    if !plan.reapprovals.is_empty() {
        writeln!(output, "note: {REAPPROVE_READINESS}")?;
    }

    if !interactive(context) {
        writeln!(output, "approval needs an interactive terminal; nothing was written")?;
        return Err(tty_required_error("policy setup --fleet requires interactive confirmation"));
    }

    let names: BTreeSet<&str> = staged
        .iter()
        .map(|project| project.proposal.project.as_str())
        .chain(pending.iter().map(|project| project.project.as_str()))
        .collect();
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
    pending.retain(|project| !skipped.contains(&project.project));
    for name in &skipped {
        writeln!(output, "skipping: {name}")?;
    }
    let total: usize = staged
        .iter()
        .map(|project| project.proposal.policies.len())
        .chain(pending.iter().map(StagedPending::policy_count))
        .sum();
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
    let reviewed = staged
        .iter()
        .map(|project| (&project.resolved, &project.document))
        .chain(pending.iter().map(|project| (&project.resolved, &project.document)));
    for (resolved, document) in reviewed {
        let path = resolved.root.join(LOCKET_TOML);
        if *read_locket_toml(&path)? != **document {
            writeln!(output, "nothing was written")?;
            return Err(crate::metadata_invalid_error(format!(
                "command configuration changed during review in {}; retry policy setup --fleet",
                path.display()
            )));
        }
    }
    // One user verification covers every confirmed project the agent holds
    // unlocked, new, never-approved and re-approved alike; a declined one
    // writes nothing.
    let confirmed = staged
        .iter()
        .map(|project| &project.resolved)
        .chain(pending.iter().map(|project| &project.resolved));
    let _grants = match request_approval_grants(context, confirmed) {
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
            for project in &pending {
                let PendingPolicies { stale, never_approved } = &project.pending;
                let names: Vec<String> = never_approved.iter().chain(stale).cloned().collect();
                let saved = locket_core::PolicyDocument::from_toml_value(&project.document)
                    .map_err(|_| {
                        crate::metadata_invalid_error(
                            "Invalid policy configuration. Check locket.toml.",
                        )
                    })
                    .and_then(|parsed| {
                        reapprove_policies(
                            context,
                            &project.resolved,
                            &project.document,
                            &parsed,
                            &names,
                        )
                    });
                let name = &project.project;
                match saved {
                    Ok(()) => {
                        approved += names.len();
                        if !never_approved.is_empty() {
                            writeln!(
                                output,
                                "approved: {name} ({}) (never approved)",
                                never_approved.join(", ")
                            )?;
                        }
                        if !stale.is_empty() {
                            writeln!(output, "re-approved: {name} ({})", stale.join(", "))?;
                        }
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
    writeln!(output, "approved_projects: {}", staged.len() + pending.len() - failed.len())?;
    writeln!(output, "failed_projects: {}", failed.len())?;
    writeln!(output, "metadata_only: yes")?;
    Ok(SetupOutcome::Applied { approved, failed })
}

/// One entry per `pending_approval` project in the plan, holding the exact
/// `locket.toml` the review shows and approves. Refuses a project whose
/// pending policies changed since the plan was built.
fn stage_pending(
    context: &RuntimeContext,
    plan: &PolicySetupPlan,
) -> Result<Vec<StagedPending>, CliError> {
    let mut by_project: BTreeMap<&str, (&str, &str, Option<&String>, PendingPolicies)> =
        BTreeMap::new();
    for proposal in &plan.reapprovals {
        let entry = by_project.entry(proposal.project_id.as_str()).or_insert_with(|| {
            (
                proposal.project.as_str(),
                proposal.root.as_str(),
                proposal.default_profile.as_ref(),
                PendingPolicies::default(),
            )
        });
        entry.3.stale.clone_from(&proposal.policies);
    }
    for proposal in &plan.never_approved {
        let entry = by_project.entry(proposal.project_id.as_str()).or_insert_with(|| {
            (
                proposal.project.as_str(),
                proposal.root.as_str(),
                proposal.default_profile.as_ref(),
                PendingPolicies::default(),
            )
        });
        entry.3.never_approved.clone_from(&proposal.policies);
    }
    if by_project.is_empty() {
        return Ok(Vec::new());
    }
    let store = crate::open_store(context)?;
    let mut staged = Vec::new();
    for (project_id, (project, root, profile, expected)) in by_project {
        let row_context = super::project_context(context, Path::new(root));
        let resolved = crate::require_project(&row_context)?;
        let path = resolved.root.join(LOCKET_TOML);
        let document = read_locket_toml(&path)?;
        // The review shows and approves exactly this document.
        if pending_policies(&store, &resolved, &document)?.as_ref() != Ok(&expected)
            || default_profile(&document).as_ref() != profile
        {
            return Err(crate::metadata_invalid_error(format!(
                "command configuration changed during review in {}; retry policy setup --fleet",
                path.display()
            )));
        }
        staged.push(StagedPending {
            project: project.to_owned(),
            project_id: project_id.to_owned(),
            resolved,
            document,
            pending: expected,
        });
    }
    Ok(staged)
}

/// Prints a `pending_approval` project: each never-approved policy in full,
/// as `policy refresh` shows it, and each digest-only re-approval.
fn write_pending_review(output: &mut impl Write, project: &StagedPending) -> Result<(), CliError> {
    writeln!(output, "project: {} ({})", project.project, project.project_id)?;
    writeln!(
        output,
        "review_source: {:?}",
        project.resolved.root.join(LOCKET_TOML).display().to_string()
    )?;
    writeln!(
        output,
        "default_profile: {}",
        default_profile(&project.document).as_deref().unwrap_or("(none)")
    )?;
    if !project.pending.never_approved.is_empty() {
        let parsed =
            locket_core::PolicyDocument::from_toml_value(&project.document).map_err(|_| {
                crate::metadata_invalid_error("Invalid policy configuration. Check locket.toml.")
            })?;
        for name in &project.pending.never_approved {
            let Some(command) = parsed.commands.get(name) else { continue };
            writeln!(output, "policy_setup: {name} ({NEVER_APPROVED_REASON})")?;
            write_refresh_review(output, command, &parsed, &project.document)?;
        }
    }
    for name in &project.pending.stale {
        writeln!(output, "policy_setup: {name} ({REAPPROVE_REASON})")?;
    }
    Ok(())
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
        write_refresh_review(output, command, &parsed, &preview)?;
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

#[cfg(test)]
mod tests {
    /// The earlier digest must stay byte-for-byte what earlier releases
    /// stored, or no stale approval would classify as unchanged.
    #[test]
    fn untagged_digest_matches_what_earlier_releases_stored()
    -> Result<(), Box<dyn std::error::Error>> {
        let document: toml::Value = toml::from_str(concat!(
            "schema_version=1\nproject_id='p1'\ndefault_profile='dev'\n",
            "[commands.dev]\nargv=['npm','run','dev']\noptional_secrets=['API_KEY']\n",
            "[paths.api]\nrequired_secrets=['TOKEN']\n",
        ))?;
        assert_eq!(
            super::untagged_policy_source_digest(&document, "dev")?,
            "3b3d9918a7a83cd6fbda81488e5a47bc29b4e7f790a70e22675e26a53148ef57"
        );
        assert_ne!(
            locket_core::policy::policy_source_digest(&document, "dev")?,
            super::untagged_policy_source_digest(&document, "dev")?
        );
        Ok(())
    }
}
