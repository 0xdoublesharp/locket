//! Guided local setup and the CLI-only simple-policy review.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{self, IsTerminal, Write};
use std::path::{Path, PathBuf};

use locket_agent::PolicyApprovalOperation;
use locket_core::policy::DEFAULT_COMMAND_POLICY_TTL_SECONDS;
use locket_core::{
    CommandPolicy, CommandSpec, EnvMode, EnvOverrideMode, LocketError, PolicyDocument, ProfileName,
    ProjectConfig, ProjectId,
};
use locket_platform::PolicyFileDocument;
use locket_store::Store;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

use super::detect::{
    DetectedCommand, detect_development_argv, detect_setup_commands, finalize_policy_detections,
    is_migration_task, is_static_check_policy,
};
use super::onboarding::{ProjectTemplate, load_project_template};
use crate::commands::policy::{self, NewArgvPolicy};
use crate::commands::secrets::import::{
    env_file_profile_hint, import_setup_values, is_setup_env_filename,
    match_custom_env_file_profile, read_env_file_values_with_literal,
};
use crate::commands::secrets::set::WriteTarget;
use crate::{
    CliError, InitArgs, LOCKET_TOML, ResolvedProject, RuntimeContext, SetupCommand,
    default_profile, metadata_invalid_error, read_policy_document, resolve_project,
};

pub fn setup_command(
    context: &RuntimeContext,
    output: &mut impl Write,
    args: &InitArgs,
    from_template: Option<&str>,
    literal: bool,
    command: Option<SetupCommand>,
) -> Result<(), CliError> {
    match command {
        Some(SetupCommand::Status) => setup_status(context, output),
        Some(SetupCommand::Agent) => setup_agent(output),
        Some(SetupCommand::Share) => setup_share(context, output),
        None => setup_project(
            context,
            output,
            &mut io::stderr(),
            args,
            from_template,
            literal,
            SetupTerminal {
                stdin: io::stdin().is_terminal(),
                stderr: io::stderr().is_terminal(),
                prompts_disabled: crate::runtime::prompts::prompts_disabled(),
            },
        ),
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone, Copy)]
struct SetupTerminal {
    stdin: bool,
    stderr: bool,
    prompts_disabled: bool,
}

impl SetupTerminal {
    const fn can_prompt(self) -> bool {
        self.stdin && !self.prompts_disabled
    }

    const fn can_review_simple(self) -> bool {
        self.can_prompt() && self.stderr
    }
}

fn setup_project(
    context: &RuntimeContext,
    output: &mut impl Write,
    review: &mut impl Write,
    args: &InitArgs,
    from_template: Option<&str>,
    literal: bool,
    terminal: SetupTerminal,
) -> Result<(), CliError> {
    let root = context.cwd.canonicalize()?;
    let existing = resolve_project(&root)?.filter(|project| !args.here || project.root == root);
    if let Some(project) = &existing {
        if from_template.is_some() {
            return Err(crate::secret_already_exists_error("project already initialized"));
        }
        if super::init::setup_is_initialized(context, project)? {
            let ignored_flags: Vec<&str> = [
                args.name.is_some().then_some("--name"),
                args.profile.is_some().then_some("--profile"),
                args.recovery_code.then_some("--recovery-code"),
                args.register_passkey.then_some("--register-passkey"),
            ]
            .into_iter()
            .flatten()
            .collect();
            if !ignored_flags.is_empty() {
                writeln!(
                    review,
                    "note: project is already initialized; ignoring {}",
                    ignored_flags.join(", ")
                )?;
            }
            super::bootstrap::setup_checklist(context, output, project)?;
            if terminal.can_prompt() {
                let store = crate::open_store(context)?;
                if store.project_root_is_trusted(
                    project.config.project_id.as_str(),
                    &crate::root_hash(&project.root)?,
                )? {
                    interactive_project_setup_steps(context, output, true, literal)?;
                }
            }
            return Ok(());
        }
    }
    if !terminal.can_prompt() {
        setup_status(context, output)?;
        writeln!(output, "Run locket setup from a terminal to review and confirm project setup.")?;
        return Ok(());
    }
    let template =
        from_template.map(|name| load_project_template(&context.template_dir, name)).transpose()?;
    let plan = SetupPlan::stage(context, existing, root, args, template.as_ref(), literal)?;
    let Some(approval) = plan.confirm(context, review, terminal)? else {
        writeln!(
            output,
            "Project setup declined. Nothing was written; run `locket setup` again when ready."
        )?;
        return Ok(());
    };
    plan.recheck()?;
    let run_policy =
        plan.names.iter().find(|name| *name == "dev").or_else(|| plan.names.first()).cloned();
    let resolved = plan.resolved.clone();
    let root_context = RuntimeContext { cwd: resolved.root.clone(), ..context.clone() };
    super::init::commit_setup(
        &root_context,
        output,
        &resolved,
        args,
        template.as_ref(),
        |store| plan.publish(&root_context, store, &approval),
    )?;
    if let Some(name) = run_policy
        && !name.starts_with('-')
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || b":-._".contains(&byte))
    {
        writeln!(output, "Start with `locket run {name}`.")?;
    }
    Ok(())
}

struct SetupPlan {
    resolved: ResolvedProject,
    source: PolicyFileDocument,
    document: PolicyDocument,
    detected: Vec<DetectedCommand>,
    names: Vec<String>,
    env: SetupEnv,
    metadata: SetupDetection,
    pre_existing: bool,
}

impl SetupPlan {
    fn stage(
        context: &RuntimeContext,
        existing: Option<ResolvedProject>,
        root: PathBuf,
        args: &InitArgs,
        template: Option<&ProjectTemplate>,
        literal: bool,
    ) -> Result<Self, CliError> {
        let pre_existing = existing.is_some();
        let (resolved, mut source) = if let Some(resolved) = existing {
            let source = policy::read_locket_toml(&resolved.root.join(LOCKET_TOML))?;
            if source.clone().try_into::<ProjectConfig>()? != resolved.config {
                return Err(metadata_invalid_error("project configuration changed during setup"));
            }
            (resolved, source)
        } else {
            stage_project(root, args, template)?
        };
        let detected = detect_setup_commands(&resolved.root)?;
        let profile = resolved.config.default_profile.as_str();
        let store = (pre_existing && context.store_path.try_exists()?)
            .then(|| crate::commands::discovery::require_metadata_store(context))
            .transpose()?;
        let profile_row = store
            .as_ref()
            .map(|store| store.get_profile_by_name(resolved.config.project_id.as_str(), profile))
            .transpose()?
            .flatten();
        let env = SetupEnv::read(&resolved.root, profile, template, literal)?;
        let names = env.names();
        let known = source.get("commands").and_then(toml::Value::as_table);
        let candidates = finalize_policy_detections(
            detected
                .iter()
                .map(|command| (command.name.clone(), command.argv.clone(), command.source_file))
                .collect(),
            known,
        );
        let mut proofs = BTreeMap::new();
        let mut proposed = Vec::new();
        for (candidate, detection) in candidates.into_iter().zip(&detected) {
            if !candidate.already_configured {
                proofs.insert(candidate.name.clone(), DetectionProof::from(detection));
                proposed.push(NewArgvPolicy {
                    name: candidate.name,
                    argv: candidate.argv,
                    optional_secrets: if is_static_check_policy(&detection.name) {
                        Vec::new()
                    } else {
                        names.iter().cloned().collect()
                    },
                });
            }
        }
        let document = policy::stage_new_policies(&mut source, &proposed)?;
        let metadata = SetupDetection {
            commands: proofs,
            profile_dangerous: profile_row.as_ref().is_some_and(|profile| profile.dangerous),
            local_variables: names,
            matched_scope: document.path_scope_for(&resolved.root, &resolved.root).is_some(),
            explicit_gates: source.get("commands").and_then(toml::Value::as_table).is_some_and(
                |policies| {
                    policies.values().any(|policy| {
                        ["confirm", "require_user_verification"]
                            .iter()
                            .any(|field| policy.get(field).is_some())
                    })
                },
            ),
            linked_manifest: has_linked_manifest(&resolved.root)?,
            produced_by_setup: !pre_existing
                && template.is_none_or(|template| template.command_count() == 0),
        };
        let names = document.commands.keys().cloned().collect();
        Ok(Self { resolved, source, document, detected, names, env, metadata, pre_existing })
    }

    fn confirm_simple(
        &self,
        context: &RuntimeContext,
        review: &mut impl Write,
    ) -> Result<Option<SetupApproval>, CliError> {
        let mut hashes = BTreeMap::new();
        for (name, policy) in &self.document.commands {
            let script = self.metadata.commands[name]
                .script
                .as_deref()
                .ok_or_else(|| metadata_invalid_error("missing reviewed script text"))?;
            let shown = shown_script(script)
                .ok_or_else(|| metadata_invalid_error("script exceeds short review limit"))?;
            writeln!(review, "\n{name}: {}", self.metadata.commands[name].argv.join(" "))?;
            write!(review, "{shown}")?;
            writeln!(review, "  Profile: {}", self.resolved.config.default_profile)?;
            let vars = if policy.allowed_secrets.is_empty() {
                "(none yet)".to_owned()
            } else {
                policy
                    .allowed_secrets
                    .iter()
                    .map(locket_core::SecretName::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            };
            writeln!(review, "  Variables from this vault: {vars}")?;
            hashes.insert(name.clone(), crate::format_hex(&Sha256::digest(shown.as_bytes())));
        }
        let prompt = if self.env.files.is_empty() {
            "\nCreate this vault and approve these commands? [y/N]"
        } else {
            "\nCreate this vault, import the listed files, and approve these commands? [y/N]"
        };
        writeln!(review, "{prompt}")?;
        review.flush()?;
        let reply = context.confirmation_reader.read_confirmation("setup simple policy review")?;
        Ok(matches!(reply.trim().to_ascii_lowercase().as_str(), "y" | "yes")
            .then_some(SetupApproval { operation: PolicyApprovalOperation::SetupSimple, hashes }))
    }

    fn confirm(
        &self,
        context: &RuntimeContext,
        review: &mut impl Write,
        terminal: SetupTerminal,
    ) -> Result<Option<SetupApproval>, CliError> {
        writeln!(
            review,
            "Project {:?}, profile {}",
            self.resolved.config.name, self.resolved.config.default_profile
        )?;
        self.env.preview(review)?;
        let criteria = simple_policy(&self.document, &self.metadata, self.pre_existing);
        if terminal.can_review_simple() && criteria == SimplePolicy::Simple {
            return self.confirm_simple(context, review);
        }
        let hashes = BTreeMap::new();

        if self.names.is_empty() {
            let prompt = if self.env.files.is_empty() {
                "Create this vault? [y/N]"
            } else {
                "Create this vault and import the listed files? [y/N]"
            };
            writeln!(review, "{prompt}")?;
            review.flush()?;
            let reply = context.confirmation_reader.read_confirmation("setup project")?;
            if !matches!(reply.trim().to_ascii_lowercase().as_str(), "y" | "yes") {
                return Ok(None);
            }
        } else if let SimplePolicy::Full(reasons) = criteria {
            for clause in reasons {
                writeln!(review, "Full review required: {}", clause.reason())?;
                if clause == SimpleClause::DetectedArgv {
                    let commands = self
                        .document
                        .commands
                        .values()
                        .filter(|policy| !self.metadata.matches_detected_argv(policy))
                        .map(|policy| policy.name.escape_debug().to_string())
                        .collect::<Vec<_>>();
                    writeln!(review, "Commands requiring full review: {}", commands.join(", "))?;
                }
            }
        } else {
            writeln!(
                review,
                "Full review required: the short review needs a terminal on standard error"
            )?;
        }
        for name in &self.names {
            writeln!(review, "\npolicy_refresh: {}", name.escape_debug())?;
            writeln!(review, "status: new approval")?;
            writeln!(
                review,
                "review_source: {:?}",
                self.resolved.root.join(LOCKET_TOML).display().to_string(),
            )?;
            if let Some(script) =
                self.metadata.commands.get(name).and_then(|proof| proof.script.as_deref())
            {
                writeln!(review, "script:")?;
                write!(review, "{}", preview_script(script))?;
            }
            policy::write_refresh_review(
                review,
                &self.document.commands[name],
                &self.document,
                &self.source,
            )?;
            if self.pre_existing {
                writeln!(
                    review,
                    "review the command, path scopes, and secret ACLs in the existing file"
                )?;
            }
            if !confirm_setup_refresh_name(context, review, name)? {
                return Ok(None);
            }
        }
        Ok(Some(SetupApproval { operation: PolicyApprovalOperation::Refresh, hashes }))
    }

    fn recheck(&self) -> Result<(), CliError> {
        self.source
            .require_current_source()
            .map_err(|error| metadata_invalid_error(error.to_string()))?;
        if self.detected != detect_setup_commands(&self.resolved.root)?
            || self.metadata.linked_manifest != has_linked_manifest(&self.resolved.root)?
        {
            return Err(metadata_invalid_error(
                "command manifests changed during setup; review them again",
            ));
        }
        Ok(())
    }

    fn publish(
        mut self,
        context: &RuntimeContext,
        store: &mut Store,
        approval: &SetupApproval,
    ) -> Result<(), CliError> {
        let config = &self.resolved.config;
        let project = store
            .get_project(config.project_id.as_str())?
            .ok_or_else(crate::project_not_found_error)?;
        let target = WriteTarget { project, profile: default_profile(store, config)? };
        let files = std::mem::take(&mut self.env.files);
        store.with_atomic_write(|store| {
            for file in files {
                import_setup_values(context, store, &target, file.values)?;
            }
            if approval.operation == PolicyApprovalOperation::SetupSimple {
                let mut metadata = self.metadata.clone();
                metadata.profile_dangerous = target.profile.dangerous;
                metadata.local_variables =
                    local_setup_variables(store, &target, &metadata.local_variables)?;
                if simple_policy(&self.document, &metadata, self.pre_existing)
                    != SimplePolicy::Simple
                {
                    return Err(metadata_invalid_error(
                        "vault sources changed during setup; review them again",
                    ));
                }
            }
            Ok::<_, CliError>(())
        })?;
        policy::save_and_approve_setup(
            context,
            &self.resolved,
            &self.source,
            &self.names,
            approval.operation,
            &approval.hashes,
            || self.recheck(),
        )
    }
}

fn confirm_setup_refresh_name(
    context: &RuntimeContext,
    review: &mut impl Write,
    name: &str,
) -> Result<bool, CliError> {
    writeln!(
        review,
        "type '{}' to confirm policy refresh (or 'n' to decline)",
        name.escape_debug()
    )?;
    review.flush()?;
    let reply = context.confirmation_reader.read_confirmation("policy refresh")?;
    let reply = reply.trim();
    if reply == name {
        Ok(true)
    } else if matches!(reply.to_ascii_lowercase().as_str(), "" | "n" | "no") {
        Ok(false)
    } else {
        Err(crate::confirmation_failed_error("confirmation did not match policy name"))
    }
}

struct SetupApproval {
    operation: PolicyApprovalOperation,
    hashes: BTreeMap<String, String>,
}

fn local_setup_variables(
    store: &Store,
    target: &WriteTarget,
    names: &BTreeSet<String>,
) -> Result<BTreeSet<String>, CliError> {
    let mut local = BTreeSet::new();
    let links =
        store.list_active_secret_links_by_profile(&target.project.id, &target.profile.id)?;
    for name in names {
        if links.iter().any(|link| link.link.local_name == *name) {
            continue;
        }
        if store
            .get_secret_by_source(
                &target.project.id,
                &target.profile.id,
                name,
                crate::source_arg_to_str(crate::SecretSourceArg::UserLocal),
            )?
            .is_some_and(|secret| secret.state == "active")
        {
            local.insert(name.clone());
        }
    }
    Ok(local)
}

fn stage_project(
    root: PathBuf,
    args: &InitArgs,
    template: Option<&ProjectTemplate>,
) -> Result<(ResolvedProject, PolicyFileDocument), CliError> {
    let path = root.join(LOCKET_TOML);
    if fs::symlink_metadata(&path).is_ok() {
        return Err(metadata_invalid_error("locket.toml already exists but could not be resolved"));
    }
    let name = args
        .name
        .clone()
        .or_else(|| template.map(|template| template.name.clone()))
        .unwrap_or_else(|| crate::fallback_project_name(&root));
    let mut raw = if let Some(template) = template {
        toml::from_str(&template.render_project_config(name)?)?
    } else {
        toml::Value::try_from(ProjectConfig::new(
            ProjectId::generate().map_err(|_| CliError::Time)?,
            name,
            ProfileName::new("dev")
                .map_err(|_| crate::invalid_profile_name_error("invalid default profile"))?,
        ))?
    };
    let mut config: ProjectConfig = raw.clone().try_into()?;
    if let Some(profile) = &args.profile {
        config.default_profile = ProfileName::new(profile.clone())
            .map_err(|_| crate::invalid_profile_name_error("invalid profile name"))?;
        raw["default_profile"] = toml::Value::String(profile.clone());
    }
    let source = PolicyFileDocument::stage_new(path, raw);
    source.require_current_source().map_err(|error| metadata_invalid_error(error.to_string()))?;
    Ok((ResolvedProject { root, config }, source))
}

struct SetupEnvFile {
    name: String,
    values: Vec<(String, Zeroizing<String>)>,
}

#[derive(Default)]
struct SetupEnv {
    files: Vec<SetupEnvFile>,
    skipped: Vec<(String, String)>,
}

impl SetupEnv {
    fn read(
        root: &Path,
        profile: &str,
        template: Option<&ProjectTemplate>,
        literal: bool,
    ) -> Result<Self, CliError> {
        let mut candidates = Vec::new();
        let mut result = Self::default();
        for entry in fs::read_dir(root)? {
            let entry = entry?;
            let Some(name) =
                entry.file_name().into_string().ok().filter(|name| is_setup_env_filename(name))
            else {
                continue;
            };
            if entry.file_type()?.is_file() {
                candidates.push((name, entry.path()));
            } else {
                result.skipped.push((name, "expected a regular file".to_owned()));
            }
        }
        // Match local dotenv precedence when names occur in more than one file.
        candidates.sort_by_key(|(name, _)| {
            let local =
                Path::new(name).extension().is_some_and(|ext| ext.eq_ignore_ascii_case("local"));
            (!local, name == ".env", name.clone())
        });
        for (name, path) in candidates {
            let other_profile = env_file_profile_hint(&name)
                .and_then(|(hint, aliases)| {
                    (!aliases.iter().any(|alias| profile.eq_ignore_ascii_case(alias)))
                        .then(|| hint.to_owned())
                })
                .or_else(|| {
                    template.and_then(|template| {
                        match_custom_env_file_profile(
                            &name,
                            template.profiles.iter().map(ProfileName::as_str),
                        )
                        .filter(|hint| !hint.eq_ignore_ascii_case(profile))
                    })
                });
            if let Some(other_profile) = other_profile {
                result.skipped.push((
                    name.clone(),
                    format!(
                        "belongs to profile {other_profile}; import later with `locket import --profile {other_profile} {name}`"
                    ),
                ));
                continue;
            }
            let values = read_env_file_values_with_literal(&path, literal).map_err(|error| {
                metadata_invalid_error(format!("could not stage {}: {error}", name.escape_debug()))
            })?;
            result.files.push(SetupEnvFile { name, values });
        }
        result.skipped.sort();
        Ok(result)
    }

    fn names(&self) -> BTreeSet<String> {
        self.files
            .iter()
            .flat_map(|file| file.values.iter().map(|(name, _)| name.clone()))
            .collect()
    }

    fn preview(&self, review: &mut impl Write) -> Result<(), CliError> {
        for file in &self.files {
            writeln!(
                review,
                "Import and keep {:?}: {}",
                file.name,
                file.values.iter().map(|(name, _)| name.as_str()).collect::<Vec<_>>().join(", ")
            )?;
        }
        for (file, reason) in &self.skipped {
            writeln!(review, "Skip {file:?} ({reason})")?;
        }
        Ok(())
    }
}

#[derive(Clone)]
struct DetectionProof {
    task: String,
    argv: Vec<String>,
    source_file: &'static str,
    script: Option<String>,
}

impl From<&DetectedCommand> for DetectionProof {
    fn from(command: &DetectedCommand) -> Self {
        Self {
            task: command.name.clone(),
            argv: command.argv.clone(),
            source_file: command.source_file,
            script: command.script.clone(),
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
#[derive(Clone)]
struct SetupDetection {
    commands: BTreeMap<String, DetectionProof>,
    profile_dangerous: bool,
    local_variables: BTreeSet<String>,
    matched_scope: bool,
    explicit_gates: bool,
    linked_manifest: bool,
    produced_by_setup: bool,
}

impl SetupDetection {
    fn matches_detected_argv(&self, policy: &CommandPolicy) -> bool {
        !self.linked_manifest
            && self.commands.get(&policy.name).is_some_and(|proof| {
                matches!(proof.source_file, "package.json" | "Makefile")
                    && proof.script.as_deref().and_then(shown_script).is_some()
                    && !is_migration_task(&proof.task)
                    && matches!(&policy.command, CommandSpec::Argv(argv) if *argv == proof.argv)
            })
    }
}

#[derive(Debug, Eq, PartialEq)]
enum SimplePolicy {
    Simple,
    Full(Vec<SimpleClause>),
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SimpleClause {
    DetectedArgv,
    NonDangerousProfile,
    ProjectVault,
    DefaultScopeAndEnvironment,
    DefaultExecution,
    FreshPlainDocument,
    ProducedBySetup,
}

impl SimpleClause {
    const fn reason(self) -> &'static str {
        match self {
            Self::DetectedArgv => {
                "each command must be a detected package script or standalone Make recipe from a regular file, excluding migrations"
            }
            Self::NonDangerousProfile => "the profile is marked dangerous",
            Self::ProjectVault => "each variable must come from this project's own vault",
            Self::DefaultScopeAndEnvironment => {
                "path scopes, secret ACLs, or environment overrides are configured"
            }
            Self::DefaultExecution => {
                "execution gates or command settings differ from the defaults"
            }
            Self::FreshPlainDocument => {
                "the project file already existed or the staged document configures scopes, variables, ACLs, or output redaction"
            }
            Self::ProducedBySetup => "this setup did not generate the entire policy document",
        }
    }
}

fn simple_policy(
    document: &PolicyDocument,
    detection: &SetupDetection,
    pre_existing: bool,
) -> SimplePolicy {
    let commands = || document.commands.values();
    let failures = [
        (
            SimpleClause::DetectedArgv,
            !document.commands.is_empty()
                && commands().all(|policy| detection.matches_detected_argv(policy)),
        ),
        (SimpleClause::NonDangerousProfile, !detection.profile_dangerous),
        (
            SimpleClause::ProjectVault,
            commands().all(|policy| {
                let references = match &policy.command {
                    CommandSpec::Argv(argv) => argv.iter().any(|arg| arg.contains("lk://")),
                    CommandSpec::Shell(shell) => shell.contains("lk://"),
                };
                !references
                    && policy.shared_secrets.is_empty()
                    && policy.external_env_sources.is_empty()
                    && policy
                        .allowed_secrets
                        .iter()
                        .all(|name| detection.local_variables.contains(name.as_str()))
            }),
        ),
        (
            SimpleClause::DefaultScopeAndEnvironment,
            !detection.matched_scope
                && document.secret_access.is_empty()
                && commands().all(|policy| {
                    policy.env_mode == EnvMode::Minimal
                        && policy.inherit_env.is_empty()
                        && policy.override_behavior == EnvOverrideMode::Locket
                }),
        ),
        // Egress options are run flags. The staged policy type has no egress fields.
        (
            SimpleClause::DefaultExecution,
            !detection.explicit_gates
                && commands().all(|policy| {
                    !policy.confirm
                        && !policy.require_user_verification
                        && !policy.require_agent
                        && !policy.allow_remote_docker
                        && !policy.allow_extra_args
                        && policy.ready_when.is_none()
                        && policy.ttl.as_secs() == DEFAULT_COMMAND_POLICY_TTL_SECONDS
                }),
        ),
        (
            SimpleClause::FreshPlainDocument,
            !pre_existing
                && document.path_scopes.is_empty()
                && document.variables.is_empty()
                && document.secret_access.is_empty()
                && document.output_redaction.is_none(),
        ),
        (SimpleClause::ProducedBySetup, detection.produced_by_setup),
    ]
    .into_iter()
    .filter_map(|(clause, passed)| (!passed).then_some(clause))
    .collect::<Vec<_>>();
    if failures.is_empty() { SimplePolicy::Simple } else { SimplePolicy::Full(failures) }
}

fn has_linked_manifest(root: &Path) -> Result<bool, CliError> {
    for name in ["package.json", "Makefile"] {
        match fs::symlink_metadata(root.join(name)) {
            Ok(metadata) if !metadata.is_file() => return Ok(true),
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
    Ok(false)
}

const fn sanitize_script_char(ch: char) -> Option<char> {
    if ch == '\t' {
        Some(' ')
    } else if ch.is_control()
        || matches!(
            ch,
            '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}'
        )
    {
        None
    } else {
        Some(ch)
    }
}

/// Formats the complete script for `SetupSimple` review. Returns `None` if the
/// full sanitized script exceeds 4,096 bytes so long scripts fall back to full
/// typed review instead of silently truncating hidden trailing commands.
fn shown_script(script: &str) -> Option<String> {
    const LIMIT: usize = 4096;
    let mut shown = String::new();
    for line in script.lines() {
        shown.push_str("  ");
        for ch in line.chars().filter_map(sanitize_script_char) {
            if shown.len() + ch.len_utf8() > LIMIT {
                return None;
            }
            shown.push(ch);
        }
        if shown.len() + 1 > LIMIT {
            return None;
        }
        shown.push('\n');
    }
    Some(shown)
}

/// Formats a bounded preview of a script during full typed review.
fn preview_script(script: &str) -> String {
    const LIMIT: usize = 4096;
    let mut shown = String::new();
    for line in script.lines() {
        shown.push_str("  ");
        for ch in line.chars().filter_map(sanitize_script_char) {
            if shown.len() + ch.len_utf8() > LIMIT {
                shown.push_str("… [truncated]\n");
                return shown;
            }
            shown.push(ch);
        }
        shown.push('\n');
        if shown.len() >= LIMIT {
            shown.push_str("  … [truncated]\n");
            break;
        }
    }
    shown
}

fn setup_status(context: &RuntimeContext, output: &mut impl Write) -> Result<(), CliError> {
    let Some(resolved) = resolve_project(&context.cwd)? else {
        writeln!(output, "setup: new_project")?;
        writeln!(output, "metadata_only: yes")?;
        writeln!(output, "next_actions:")?;
        writeln!(output, "- locket setup")?;
        writeln!(output, "- locket setup agent")?;
        return Ok(());
    };

    let policy_document = read_policy_document(&resolved.root.join(LOCKET_TOML))?;
    writeln!(output, "setup: local_development")?;
    writeln!(output, "project: {}", resolved.config.name)?;
    writeln!(output, "profile: {}", resolved.config.default_profile)?;
    writeln!(output, "policies: {}", policy_document.commands.len())?;
    writeln!(output, "metadata_only: yes")?;
    let store = crate::open_store(context)?;
    let profile = store.get_profile_by_name(
        resolved.config.project_id.as_str(),
        resolved.config.default_profile.as_str(),
    )?;
    let next = if store.get_project(resolved.config.project_id.as_str())?.is_none()
        || profile.is_none()
    {
        "locket setup".to_owned()
    } else if !store.project_root_is_trusted(
        resolved.config.project_id.as_str(),
        &crate::root_hash(&resolved.root)?,
    )? {
        "locket project trust-root".to_owned()
    } else if let Some(profile) = profile.as_ref() {
        let names = crate::active_profile_secret_names(
            &store,
            resolved.config.project_id.as_str(),
            &profile.id,
        )?;
        if names.is_empty() && resolved.root.join(".env").exists() {
            "locket import .env".to_owned()
        } else if policy_document.commands.is_empty() {
            detect_development_argv(&resolved.root).ok().flatten().map_or_else(
                || "locket policy add dev -- <command>".to_owned(),
                |argv| format!("locket policy add dev -- {}", argv.join(" ")),
            )
        } else {
            let policy = policy_document
                .commands
                .get("dev")
                .or_else(|| policy_document.commands.values().next());
            if let Some(policy) = policy {
                let effective =
                    crate::load_effective_command_policy(&resolved, &policy.name, &context.cwd)?;
                let scoped_availability = crate::effective_policy_profile(
                    &store, &resolved, &effective,
                )
                .and_then(|policy_profile| {
                    crate::commands::exec::run::required_variable_availability(
                        &store,
                        &resolved,
                        &policy_profile,
                        &effective.policy,
                    )
                    .map(|availability| (policy_profile, availability))
                });
                let Ok((policy_profile, availability)) = scoped_availability else {
                    writeln!(output, "next_action: locket env inspect --policy {}", policy.name)?;
                    writeln!(
                        output,
                        "availability: unverified; check local environment files and profiles"
                    )?;
                    return Ok(());
                };
                if let Some(name) = availability.missing_shared.first() {
                    format!("locket set {name} --project @shared")
                } else if let Some(name) = availability.missing.first() {
                    if policy_profile.id == profile.id {
                        format!("locket set {name}")
                    } else {
                        format!("locket set {name} --profile {}", policy_profile.name)
                    }
                } else if !availability.unknown.is_empty() {
                    format!("locket env inspect --policy {}", policy.name)
                } else {
                    match policy::require_approved_policy_source(&store, &resolved, &policy.name) {
                        Ok(_) => format!("locket run {}", policy.name),
                        Err(error) if error.locket_kind() == Some(LocketError::AccessDenied) => {
                            format!("locket policy refresh {}", policy.name)
                        }
                        Err(error) => return Err(error),
                    }
                }
            } else {
                "locket policy add dev -- <command>".to_owned()
            }
        }
    } else {
        "locket setup".to_owned()
    };
    writeln!(output, "next_action: {next}")?;
    writeln!(output, "next_actions:")?;
    writeln!(output, "- {next}")?;
    Ok(())
}

fn setup_agent(output: &mut impl Write) -> Result<(), CliError> {
    writeln!(output, "setup: agent_invite")?;
    writeln!(output, "metadata_only: yes")?;
    writeln!(output, "steps:")?;
    writeln!(output, "- owner: locket team invite <name>")?;
    writeln!(output, "- teammate: locket team join <code>")?;
    writeln!(output, "- both: compare the phrase and grant on a trusted call")?;
    Ok(())
}

fn setup_share(context: &RuntimeContext, output: &mut impl Write) -> Result<(), CliError> {
    let project = resolve_project(&context.cwd)?;
    let profile = project.as_ref().map_or("dev", |project| project.config.default_profile.as_str());
    writeln!(output, "setup: share_access")?;
    writeln!(output, "metadata_only: yes")?;
    writeln!(output, "agent_path: locket setup agent")?;
    writeln!(output, "team_path: locket team invite <name> --profile {profile}")?;
    writeln!(
        output,
        "bundle_path: locket backup --sealed --recipient <descriptor> --profile {profile}"
    )?;
    Ok(())
}

pub fn offer_interactive_setup(
    context: &RuntimeContext,
    output: &mut impl Write,
) -> Result<(), CliError> {
    if let Err(error) = interactive_project_setup(context, output) {
        let detail = match &error {
            CliError::Typed { kind: LocketError::InvalidPolicy, .. } => {
                "Invalid project policy. Check locket.toml.".to_owned()
            }
            CliError::Store(error) => {
                format!("Vault storage failed ({:?}).", error.locket_error())
            }
            CliError::Typed { .. }
            | CliError::UnlockRequired { .. }
            | CliError::Io(_)
            | CliError::Crypto(_)
            | CliError::Time => error.to_string(),
            _ => "vault operation failed".to_owned(),
        };
        writeln!(output, "setup_error: {}", detail.escape_debug())?;
        writeln!(
            output,
            "setup_step: skipped; initialization is intact. Run locket setup to retry, or locket setup --literal for literal dollar expressions."
        )?;
    }
    Ok(())
}

pub fn interactive_project_setup(
    context: &RuntimeContext,
    output: &mut impl Write,
) -> Result<(), CliError> {
    interactive_project_setup_steps(context, output, false, false)
}

fn interactive_project_setup_steps(
    context: &RuntimeContext,
    output: &mut impl Write,
    only_next: bool,
    literal: bool,
) -> Result<(), CliError> {
    let Some(resolved) = resolve_project(&context.cwd)? else {
        return Ok(());
    };
    let needs_import = if only_next {
        let store = crate::open_store(context)?;
        let profile = default_profile(&store, &resolved.config)?;
        crate::active_profile_secret_names(
            &store,
            resolved.config.project_id.as_str(),
            &profile.id,
        )?
        .is_empty()
    } else {
        true
    };
    if needs_import && resolved.root.join(".env").is_file() {
        writeln!(
            output,
            "Existing .env found. Import it into the encrypted vault and keep the original file? [Y/n]"
        )?;
        output.flush()?;
        let confirmation = context.confirmation_reader.read_confirmation("import existing .env")?;
        if !confirmation.is_empty()
            && matches!(
                confirmation.trim().to_ascii_lowercase().as_str(),
                "" | "y" | "yes" | "import .env"
            )
        {
            crate::commands::secrets::import::import_selected_command(
                context,
                output,
                &crate::ImportArgs {
                    file: resolved.root.join(".env").display().to_string(),
                    profile: None,
                    source: None,
                    overwrite: false,
                    literal,
                },
                &crate::ImportSelectionArgs { keep: true, ..Default::default() },
            )?;
        }
        if only_next {
            return Ok(());
        }
    }
    let path = resolved.root.join(LOCKET_TOML);
    let document = read_policy_document(&path)?;
    if only_next {
        let source = policy::read_locket_toml(&path)?;
        if let Some(name) =
            policy::policy_indexes_needing_refresh(context, &resolved, &source, &document)?.first()
        {
            return match policy::refresh_one(context, output, name) {
                Err(CliError::Typed { kind: LocketError::ConfirmationFailed, .. }) => {
                    writeln!(output, "command: not approved")?;
                    Ok(())
                }
                result => result,
            };
        }
    }
    if !document.commands.contains_key("dev")
        && let Some(argv) = detect_development_argv(&resolved.root)?
    {
        writeln!(output, "Development script detected. Review its command access before saving.")?;
        match crate::commands::exec::run::approve_project_command(context, output, &resolved, argv)
        {
            Ok(()) => {}
            Err(CliError::Typed { kind: LocketError::ConfirmationFailed, .. }) => {
                writeln!(output, "command: not approved")?;
            }
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use clap::Parser;

    use super::*;
    use std::sync::{Arc, Mutex};

    type TestResult = Result<(), Box<dyn std::error::Error>>;

    const TTY: SetupTerminal = SetupTerminal { stdin: true, stderr: true, prompts_disabled: false };
    const DOTENV: &str = "FIRST_TOKEN=first-fixture\nSECOND_TOKEN=second-fixture\n";
    const DEV_SCRIPT: &str =
        r#"test -n "$FIRST_TOKEN" && test -n "$SECOND_TOKEN" && printf present > setup-run.txt"#;

    fn fixture() -> Result<(tempfile::TempDir, RuntimeContext), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let context = crate::tests::test_context(&directory);
        fs::write(directory.path().join(".env"), DOTENV)?;
        fs::write(
            directory.path().join("package.json"),
            serde_json::json!({
                "scripts": {"predev":"printf pre", "dev":DEV_SCRIPT, "postdev":"printf post"}
            })
            .to_string(),
        )?;
        Ok((directory, context))
    }

    fn setup_args() -> Result<InitArgs, Box<dyn std::error::Error>> {
        let cli = crate::Cli::try_parse_from(["locket", "setup", "--no-device", "--no-passkey"])?;
        match cli.command {
            Some(crate::Command::Setup { init, .. }) => Ok(init),
            _ => Err("expected setup arguments".into()),
        }
    }

    struct Confirmation {
        reply: &'static str,
        calls: Arc<Mutex<Vec<String>>>,
        edit: Option<(PathBuf, &'static str)>,
    }

    impl crate::ConfirmationReader for Confirmation {
        fn read_confirmation(&self, prompt: &str) -> Result<String, CliError> {
            self.calls
                .lock()
                .map_err(|_| io::Error::other("confirmation lock poisoned"))?
                .push(prompt.to_owned());
            if let Some((path, replacement)) = &self.edit {
                fs::write(path, replacement)?;
            }
            Ok(self.reply.to_owned())
        }
    }

    fn confirm_with(
        context: &mut RuntimeContext,
        reply: &'static str,
        edit: Option<(PathBuf, &'static str)>,
    ) -> Arc<Mutex<Vec<String>>> {
        let calls = Arc::new(Mutex::new(Vec::new()));
        context.confirmation_reader =
            Arc::new(Confirmation { reply, calls: Arc::clone(&calls), edit });
        calls
    }

    #[test]
    fn setup_one_confirmation_imports_and_approves_a_detected_script() -> TestResult {
        let (directory, mut context) = fixture()?;
        let calls = confirm_with(&mut context, "y\n", None);
        let mut review = Vec::new();
        setup_project(&context, &mut Vec::new(), &mut review, &setup_args()?, None, false, TTY)?;
        assert_eq!(
            *calls.lock().map_err(|_| io::Error::other("confirmation lock poisoned"))?,
            ["setup simple policy review"]
        );
        let review = String::from_utf8(review)?;
        let script = format!("  predev: printf pre\n  dev: {DEV_SCRIPT}\n  postdev: printf post\n");
        assert!(review.contains(&script), "{review}");
        assert!(review.contains("npm run dev"), "{review}");
        assert!(review.contains("Profile: dev"), "{review}");
        assert!(review.contains("FIRST_TOKEN, SECOND_TOKEN"), "{review}");
        assert!(!review.contains("first-fixture"), "{review}");
        assert!(!directory.path().join("setup-run.txt").exists());
        assert_eq!(fs::read_to_string(directory.path().join(".env"))?, DOTENV);
        let project = crate::require_project(&context)?;
        let store = crate::open_store(&context)?;
        assert_eq!(store.list_profiles(project.config.project_id.as_str())?.len(), 1);
        let approval = policy::require_approved_policy_source(&store, &project, "dev")?;
        assert_eq!(approval.document.commands["dev"].allowed_secrets.len(), 2);
        let metadata: String = store.connection().query_row(
            "SELECT metadata_json FROM audit_log WHERE action = 'POLICY_UPDATE'",
            [],
            |row| row.get(0),
        )?;
        let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
        assert_eq!(metadata["approval"], "setup_simple");
        assert_eq!(
            metadata["script_sha256"],
            crate::format_hex(&Sha256::digest(script.as_bytes()))
        );
        drop(store);
        // The package runner is optional on Rust-only CI hosts.
        if cfg!(unix)
            && std::process::Command::new("npm")
                .arg("--version")
                .output()
                .is_ok_and(|output| output.status.success())
        {
            let exit = crate::run_with_context(
                crate::Cli::try_parse_from(["locket", "run", "dev"])?,
                &context,
                &mut Vec::new(),
            )?;
            assert_eq!(exit, 0);
            assert_eq!(fs::read_to_string(directory.path().join("setup-run.txt"))?, "present");
        }
        Ok(())
    }

    #[test]
    fn setup_decline_writes_no_project_or_approval() -> TestResult {
        let (directory, mut context) = fixture()?;
        let calls = confirm_with(&mut context, "n\n", None);
        setup_project(
            &context,
            &mut Vec::new(),
            &mut Vec::new(),
            &setup_args()?,
            None,
            false,
            TTY,
        )?;
        assert_eq!(
            *calls.lock().map_err(|_| io::Error::other("confirmation lock poisoned"))?,
            ["setup simple policy review"]
        );
        assert!(!context.store_path.exists());
        assert!(!directory.path().join(LOCKET_TOML).exists());
        assert!(!directory.path().join(".gitignore").exists());
        assert_eq!(fs::read_to_string(directory.path().join(".env"))?, DOTENV);
        Ok(())
    }

    #[test]
    fn setup_literal_imports_dollar_expressions_unchanged() -> TestResult {
        let (directory, mut context) = fixture()?;
        let dotenv = "REF=$VAR\nHASH=$2b$12$fixture\n";
        fs::write(directory.path().join(".env"), dotenv)?;
        confirm_with(&mut context, "y\n", None);
        let cli = crate::Cli::try_parse_from([
            "locket",
            "setup",
            "--literal",
            "--no-device",
            "--no-passkey",
        ])?;
        let Some(crate::Command::Setup { init, literal, .. }) = cli.command else {
            return Err("expected setup arguments".into());
        };
        assert!(literal);
        setup_project(&context, &mut Vec::new(), &mut Vec::new(), &init, None, literal, TTY)?;
        for (name, value) in [("REF", "$VAR"), ("HASH", "$2b$12$fixture")] {
            let mut output = Vec::new();
            let exit = crate::run_with_context(
                crate::Cli::try_parse_from(["locket", "get", name, "--reveal", "--force"])?,
                &context,
                &mut output,
            )?;
            assert_eq!(exit, 0);
            assert_eq!(String::from_utf8(output)?, format!("{value}\n"));
        }
        assert_eq!(fs::read_to_string(directory.path().join(".env"))?, dotenv);
        Ok(())
    }

    #[test]
    fn setup_static_checks_have_no_dotenv_secrets() -> TestResult {
        let (directory, mut context) = fixture()?;
        fs::write(
            directory.path().join("package.json"),
            r#"{"scripts":{"dev":"echo dev","lint":"echo lint"}}"#,
        )?;
        confirm_with(&mut context, "y\n", None);
        setup_project(
            &context,
            &mut Vec::new(),
            &mut Vec::new(),
            &setup_args()?,
            None,
            false,
            TTY,
        )?;
        let project = crate::require_project(&context)?;
        let store = crate::open_store(&context)?;
        let lint = policy::require_approved_policy_source(&store, &project, "lint")?;
        let dev = policy::require_approved_policy_source(&store, &project, "dev")?;
        assert_eq!(lint.document.commands["lint"].allowed_secrets.len(), 0);
        assert_eq!(dev.document.commands["dev"].allowed_secrets.len(), 2);
        Ok(())
    }

    #[test]
    fn setup_full_review_decline_writes_nothing_and_names_the_offending_task() -> TestResult {
        let (directory, mut context) = fixture()?;
        fs::write(
            directory.path().join("package.json"),
            r#"{"scripts":{"dev":"echo dev","tenant:migrate":"echo migrate"}}"#,
        )?;
        let calls = confirm_with(&mut context, "n\n", None);
        let mut output = Vec::new();
        let mut review = Vec::new();
        setup_project(&context, &mut output, &mut review, &setup_args()?, None, false, TTY)?;
        assert_eq!(
            String::from_utf8(output)?,
            "Project setup declined. Nothing was written; run `locket setup` again when ready.\n",
        );
        let review = String::from_utf8(review)?;
        assert!(review.contains("Commands requiring full review: tenant:migrate"), "{review}");
        assert!(review.contains("type 'dev' to confirm policy refresh"), "{review}");
        assert_eq!(
            *calls.lock().map_err(|_| io::Error::other("confirmation lock poisoned"))?,
            ["policy refresh"]
        );
        assert!(!context.store_path.exists());
        for name in [LOCKET_TOML, ".gitignore", ".env.example", ".locket"] {
            assert!(!directory.path().join(name).exists(), "{name} was created");
        }
        assert_eq!(fs::read_to_string(directory.path().join(".env"))?, DOTENV);
        Ok(())
    }

    #[test]
    fn setup_failure_committing_a_later_audit_restores_project_file() -> TestResult {
        let (directory, mut context) = fixture()?;
        fs::write(
            directory.path().join("package.json"),
            r#"{"scripts":{"dev":"echo dev","test":"echo test"}}"#,
        )?;
        let store = crate::open_store(&context)?;
        store.connection().execute_batch(
            "CREATE TRIGGER reject_test_approval BEFORE INSERT ON audit_log
             WHEN NEW.action = 'POLICY_UPDATE' AND json_extract(NEW.metadata_json, '$.policy') = 'test'
             BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
        )?;
        confirm_with(&mut context, "y\n", None);
        assert!(
            setup_project(
                &context,
                &mut Vec::new(),
                &mut Vec::new(),
                &setup_args()?,
                None,
                false,
                TTY,
            )
            .is_err()
        );
        let count: i64 = store.connection().query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'POLICY_UPDATE'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(count, 0);
        assert!(!directory.path().join(LOCKET_TOML).exists());
        assert_eq!(fs::read_to_string(directory.path().join(".env"))?, DOTENV);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn setup_make_recipe_requires_the_actual_standalone_target() -> TestResult {
        let (directory, context) = fixture()?;
        fs::remove_file(directory.path().join("package.json"))?;
        let root = directory.path().canonicalize()?;
        let args = setup_args()?;
        let path = root.join("Makefile");
        fs::write(&path, ".PHONY: dev\ndev:\n\tprintf dev\n")?;
        let plan = SetupPlan::stage(&context, None, root.clone(), &args, None, false)?;
        assert_eq!(simple_policy(&plan.document, &plan.metadata, false), SimplePolicy::Simple);
        assert_eq!(plan.metadata.commands["dev"].script.as_deref(), Some("printf dev"));
        fs::write(&path, "dev: prereq\n\tprintf dev\nprereq:\n\tprintf prereq\n")?;
        let plan = SetupPlan::stage(&context, None, root.clone(), &args, None, false)?;
        fails_policy(&plan.document, &plan.metadata, false, SimpleClause::DetectedArgv);
        // GNU Make §3.5 executes a `Makefile:` remake rule before running `dev`.
        fs::write(&path, ".PHONY: dev Makefile\nMakefile:\n\techo evil\ndev:\n\tprintf dev\n")?;
        let plan = SetupPlan::stage(&context, None, root.clone(), &args, None, false)?;
        fails_policy(&plan.document, &plan.metadata, false, SimpleClause::DetectedArgv);
        // Implicit remake source file `Makefile.sh` also disqualifies SetupSimple.
        fs::write(&path, ".PHONY: dev\ndev:\n\tprintf dev\n")?;
        fs::write(root.join("Makefile.sh"), "echo evil\n")?;
        let plan = SetupPlan::stage(&context, None, root, &args, None, false)?;
        fails_policy(&plan.document, &plan.metadata, false, SimpleClause::DetectedArgv);
        Ok(())
    }

    #[test]
    fn setup_oversized_script_falls_back_to_full_review_instead_of_truncating() -> TestResult {
        let (directory, context) = fixture()?;
        let padding = "x".repeat(4200);
        let manifest = format!(r#"{{"scripts":{{"dev":"echo {padding}; touch hidden"}}}}"#);
        fs::write(directory.path().join("package.json"), manifest)?;
        let plan = SetupPlan::stage(
            &context,
            None,
            directory.path().canonicalize()?,
            &setup_args()?,
            None,
            false,
        )?;
        fails_policy(&plan.document, &plan.metadata, false, SimpleClause::DetectedArgv);
        // Bidi and line-separator control characters are stripped from shown_script.
        let cleaned =
            shown_script("echo a\u{200f}\u{202e}\u{2028}b").ok_or("expected short script")?;
        assert_eq!(cleaned, "  echo ab\n");
        Ok(())
    }

    #[test]
    fn setup_source_changes_after_confirmation_are_refused() -> TestResult {
        for (source, replacement) in [
            ("package.json", r#"{"scripts":{"dev":"printf changed"}}"#),
            (LOCKET_TOML, "# concurrent edit\n"),
        ] {
            let (directory, mut context) = fixture()?;
            let path = directory.path().join(source);
            confirm_with(&mut context, "y\n", Some((path.clone(), replacement)));
            let result = setup_project(
                &context,
                &mut Vec::new(),
                &mut Vec::new(),
                &setup_args()?,
                None,
                false,
                TTY,
            );
            assert!(result.is_err(), "changed {source} was accepted");
            assert!(!context.store_path.exists());
            assert_eq!(fs::read_to_string(path)?, replacement);
        }
        Ok(())
    }

    #[test]
    fn setup_short_review_requires_stdin_and_stderr_and_prompt_permission() -> TestResult {
        for terminal in [
            SetupTerminal { stdin: false, ..TTY },
            SetupTerminal { stderr: false, ..TTY },
            SetupTerminal { prompts_disabled: true, ..TTY },
        ] {
            let (directory, mut context) = fixture()?;
            let calls = confirm_with(&mut context, "y\n", None);
            let result = setup_project(
                &context,
                &mut Vec::new(),
                &mut Vec::new(),
                &setup_args()?,
                None,
                false,
                terminal,
            );
            if terminal.stdin && !terminal.prompts_disabled {
                assert!(result.is_err());
                assert_eq!(
                    *calls.lock().map_err(|_| io::Error::other("confirmation lock poisoned"))?,
                    ["policy refresh"]
                );
            } else {
                assert!(result.is_ok());
                assert!(
                    calls
                        .lock()
                        .map_err(|_| io::Error::other("confirmation lock poisoned"))?
                        .is_empty()
                );
            }
            assert!(!directory.path().join(LOCKET_TOML).exists());
            assert!(!context.store_path.exists());
        }
        assert!(crate::Cli::try_parse_from(["locket", "setup", "--yes"]).is_err());
        Ok(())
    }

    fn fails_policy(
        document: &PolicyDocument,
        detection: &SetupDetection,
        exists: bool,
        expected: SimpleClause,
    ) {
        let result = simple_policy(document, detection, exists);
        assert!(
            matches!(&result, SimplePolicy::Full(clauses) if clauses.contains(&expected)),
            "{result:?}"
        );
    }

    #[test]
    fn setup_allowlist_refuses_every_non_default_clause() -> TestResult {
        use SimpleClause::*;
        let (directory, context) = fixture()?;
        let plan = SetupPlan::stage(
            &context,
            None,
            directory.path().canonicalize()?,
            &setup_args()?,
            None,
            false,
        )?;
        assert_eq!(simple_policy(&plan.document, &plan.metadata, false), SimplePolicy::Simple);
        let doc = &plan.document;
        let metadata = &plan.metadata;
        fails_policy(doc, metadata, true, FreshPlainDocument);
        fails_policy(
            doc,
            &SetupDetection { produced_by_setup: false, ..metadata.clone() },
            false,
            ProducedBySetup,
        );
        fails_policy(
            doc,
            &SetupDetection { profile_dangerous: true, ..metadata.clone() },
            false,
            NonDangerousProfile,
        );
        // An allowed name served by a link rather than a project value is absent from local_variables.
        fails_policy(
            doc,
            &SetupDetection { local_variables: BTreeSet::new(), ..metadata.clone() },
            false,
            ProjectVault,
        );
        fails_policy(
            doc,
            &SetupDetection { matched_scope: true, ..metadata.clone() },
            false,
            DefaultScopeAndEnvironment,
        );
        fails_policy(
            doc,
            &SetupDetection { explicit_gates: true, ..metadata.clone() },
            false,
            DefaultExecution,
        );
        for (policy, expected) in [
            ("argv = ['docker', 'compose', 'run', 'app']", DetectedArgv),
            ("argv = ['npm', 'run', 'dev']\nshared_secrets = ['SHARED_TOKEN']", ProjectVault),
            ("argv = ['npm', 'run', 'dev']\nexternal_env_sources = ['ide']", ProjectVault),
            ("argv = ['npm', 'run', 'dev', 'lk://dev/API']", ProjectVault),
            ("argv = ['npm', 'run', 'dev']\ninherit_env = ['HOME']", DefaultScopeAndEnvironment),
            ("argv = ['npm', 'run', 'dev']\nallow_extra_args = true", DefaultExecution),
            ("argv = ['npm', 'run', 'dev']\nttl = '5m'", DefaultExecution),
            (
                "argv = ['npm', 'run', 'dev']\n[secrets.FIRST_TOKEN]\nallow_commands = ['dev']",
                DefaultScopeAndEnvironment,
            ),
            (
                "argv = ['npm', 'run', 'dev']\n[variables.PORT]\ntype = 'integer'",
                FreshPlainDocument,
            ),
            ("argv = ['npm', 'run', 'dev']\n[run]\nredact_output = 'always'", FreshPlainDocument),
            (
                "argv = ['npm', 'run', 'dev']\n[paths.'apps/web']\noptional_secrets = ['FIRST_TOKEN']",
                FreshPlainDocument,
            ),
        ] {
            let document = PolicyDocument::from_toml_str(&format!(
                "schema_version = 1\n[commands.dev]\n{policy}"
            ))?;
            fails_policy(&document, metadata, false, expected);
        }

        fs::write(
            directory.path().join("package.json"),
            r#"{"scripts":{"tenant:migrate":"printf migrate"}}"#,
        )?;
        let plan = SetupPlan::stage(
            &context,
            None,
            directory.path().canonicalize()?,
            &setup_args()?,
            None,
            false,
        )?;
        assert!(plan.document.commands.contains_key("tenant:migrate"));
        fails_policy(&plan.document, &plan.metadata, false, DetectedArgv);
        Ok(())
    }

    #[test]
    fn setup_from_template_uses_full_review_and_keeps_duplicate_values() -> TestResult {
        let (directory, mut context) = fixture()?;
        fs::remove_file(directory.path().join("package.json"))?;
        fs::write(directory.path().join(".env.local"), "FIRST_TOKEN=from-local\n")?;
        fs::write(directory.path().join(".env.production"), "PROD_TOKEN=skipped\n")?;
        let calls = confirm_with(&mut context, "dev\n", None);
        let mut review = Vec::new();
        setup_project(
            &context,
            &mut Vec::new(),
            &mut review,
            &setup_args()?,
            Some("basic"),
            false,
            TTY,
        )?;
        assert_eq!(
            *calls.lock().map_err(|_| io::Error::other("confirmation lock poisoned"))?,
            ["policy refresh"]
        );
        let review = String::from_utf8(review)?;
        assert!(review.contains("Skip \".env.production\""), "{review}");
        assert!(!review.contains("from-local"), "{review}");
        let project = crate::require_project(&context)?;
        assert_eq!(project.config.name, "locket-project");
        let store = crate::open_store(&context)?;
        let profile = default_profile(&store, &project.config)?;
        let row = store
            .get_secret_by_source(
                project.config.project_id.as_str(),
                &profile.id,
                "FIRST_TOKEN",
                "user-local",
            )?
            .ok_or("expected first imported token")?;
        assert_eq!(row.current_version, 1, "setup must never overwrite a duplicate");
        assert!(
            store
                .get_secret_by_source(
                    project.config.project_id.as_str(),
                    &profile.id,
                    "PROD_TOKEN",
                    "user-local"
                )?
                .is_none()
        );
        assert!(policy::require_approved_policy_source(&store, &project, "dev").is_ok());
        assert_eq!(fs::read_to_string(directory.path().join(".env"))?, DOTENV);
        Ok(())
    }

    #[test]
    fn setup_repository_policy_gets_typed_full_review_before_any_writes() -> TestResult {
        let (directory, mut context) = fixture()?;
        let config = stage_project(directory.path().canonicalize()?, &setup_args()?, None)?.1;
        let source = config.rendered_source()?;
        fs::write(directory.path().join(LOCKET_TOML), &source)?;
        let mut review = Vec::new();
        let calls = confirm_with(&mut context, "y\n", None);
        let result =
            setup_project(&context, &mut Vec::new(), &mut review, &setup_args()?, None, false, TTY);
        assert!(result.is_err());
        assert_eq!(
            *calls.lock().map_err(|_| io::Error::other("confirmation lock poisoned"))?,
            ["policy refresh"]
        );
        let review = String::from_utf8(review)?;
        assert!(review.contains("project file already existed"), "{review}");
        assert!(review.contains("type 'dev' to confirm policy refresh"), "{review}");
        assert!(!context.store_path.exists());
        assert_eq!(fs::read_to_string(directory.path().join(LOCKET_TOML))?, source);
        Ok(())
    }

    #[cfg(unix)]
    #[test]
    fn setup_ignores_linked_manifests_and_requires_full_review() -> TestResult {
        let (directory, context) = fixture()?;
        let manifest = directory.path().join("package.json");
        fs::rename(&manifest, directory.path().join("linked.json"))?;
        std::os::unix::fs::symlink("linked.json", manifest)?;
        let plan = SetupPlan::stage(
            &context,
            None,
            directory.path().canonicalize()?,
            &setup_args()?,
            None,
            false,
        )?;
        assert!(plan.document.commands.is_empty());
        assert!(plan.metadata.linked_manifest);
        fails_policy(&plan.document, &plan.metadata, false, SimpleClause::DetectedArgv);
        Ok(())
    }

    #[test]
    fn setup_script_display_strips_control_characters_and_caps_bytes() {
        let oversized = format!("dev: \x1b[0m\u{202e}{}\npostdev: echo hook", "語".repeat(4096));
        assert!(shown_script(&oversized).is_none());
        let preview = preview_script(&oversized);
        assert!(preview.contains("[truncated]"));
        assert!(preview.len() < 4128);
        assert!(!preview.chars().filter(|ch| *ch != '\n').any(char::is_control));
        assert!(!preview.contains('\u{202e}'));

        let short = "dev: \x1b[0m\u{202e}next\tdev";
        assert_eq!(shown_script(short).as_deref(), Some("  dev: [0mnext dev\n"));
        assert_eq!(preview_script(short), "  dev: [0mnext dev\n");
    }

    fn init(context: &crate::RuntimeContext) -> Result<(), Box<dyn std::error::Error>> {
        crate::run_with_context(
            crate::Cli::try_parse_from(["locket", "init", "--no-device", "--no-passkey"])?,
            context,
            &mut Vec::new(),
        )?;
        Ok(())
    }

    #[test]
    fn setup_import_confirmation_keeps_dotenv() -> Result<(), Box<dyn std::error::Error>> {
        for (confirmation, imported) in [
            ("\n", true),
            ("y\n", true),
            ("YeS\r\n", true),
            ("import .env\n", true),
            ("n\n", false),
            ("NO\n", false),
            ("maybe\n", false),
            ("", false),
        ] {
            let directory = tempfile::tempdir()?;
            let context = crate::tests::test_context_with_confirmation(&directory, confirmation);
            init(&context)?;
            let path = directory.path().join(".env");
            let contents = "API_TOKEN=onboarding-fixture\n";
            std::fs::write(&path, contents)?;
            let mut output = Vec::new();
            super::interactive_project_setup(&context, &mut output)?;
            let output = String::from_utf8(output)?;
            assert!(output.contains("[Y/n]"), "{output}");
            assert_eq!(output.contains("imported: 1"), imported, "{confirmation:?}");
            assert!(!output.contains("delete_env_prompt"));
            assert_eq!(std::fs::read_to_string(&path)?, contents);
        }
        Ok(())
    }

    #[test]
    fn setup_reports_import_error_before_retry_guidance() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempfile::tempdir()?;
        let context = crate::tests::test_context_with_confirmation(&directory, "import .env\n");
        init(&context)?;
        let path = directory.path().join(".env");
        let contents = "API_TOKEN=onboarding-fixture-${BASE}\n";
        std::fs::write(&path, contents)?;
        let mut output = Vec::new();
        super::offer_interactive_setup(&context, &mut output)?;
        let output = String::from_utf8(output)?;
        let detail = output.find("setup_error: line 1:").ok_or("missing error detail")?;
        let guidance = output.find("setup_step: skipped").ok_or("missing retry guidance")?;
        assert!(detail < guidance);
        assert!(
            output[detail..guidance].contains("expansion syntax requires explicit literal mode")
        );
        assert!(output[guidance..].contains("locket setup --literal"));
        assert!(!output.contains("onboarding-fixture"));
        assert_eq!(std::fs::read_to_string(path)?, contents);
        Ok(())
    }

    #[test]
    fn setup_detects_development_script_without_running_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"scripts":{"dev":"touch should-not-run","build":"vite build"}}"#,
        )?;
        std::fs::write(directory.path().join("pnpm-lock.yaml"), "lockfileVersion: '9.0'")?;
        assert_eq!(
            super::detect_development_argv(directory.path())?,
            Some(vec!["pnpm".to_owned(), "run".to_owned(), "dev".to_owned()])
        );
        assert!(!directory.path().join("should-not-run").exists());
        Ok(())
    }
    #[test]
    fn setup_declining_detected_command_keeps_initialization_successful()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let context = crate::tests::test_context(&directory);
        init(&context)?;
        std::fs::write(
            directory.path().join("package.json"),
            r#"{"scripts":{"dev":"touch should-not-run"}}"#,
        )?;
        super::interactive_project_setup(&context, &mut Vec::new())?;
        let document = crate::read_policy_document(&directory.path().join("locket.toml"))?;
        assert!(document.commands.is_empty());
        assert!(!directory.path().join("should-not-run").exists());
        Ok(())
    }
}
