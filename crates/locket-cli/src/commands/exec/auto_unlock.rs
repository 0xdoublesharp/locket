//! One verified unlock for a CLI invocation that has already loaded its approval.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use locket_core::{CommandPolicy, CommandSpec, LocketError};
use locket_docker::DockerContextClass;
use locket_store::{ProfileRecord, Store};

use crate::commands::agent::{AgentVaultState, probe_matching_agent_vault};
use crate::commands::discovery::SHARED_PROJECT_PREFIX;
use crate::commands::vault::lock::unlock_for_execution;
use crate::runtime::RuntimeContext;
use crate::runtime::error::{CliError, metadata_invalid_error, profile_not_found_error};
use crate::runtime::prompts::{automatic_unlock_allowed, display_text};
use crate::support::secret_helpers::PolicySecretSelection;

/// Retry the same pre-spawn check using the same effective profile, selections,
/// and command. No approval, child launch, or external source runs in the check.
pub(super) struct ExecutionUnlock<'a> {
    pub context: &'a RuntimeContext,
    pub store: &'a Store,
    pub profile: &'a ProfileRecord,
    pub policy: &'a CommandPolicy,
    pub selections: &'a [PolicySecretSelection],
}

impl ExecutionUnlock<'_> {
    pub(super) fn retry_if_locked<T>(
        &self,
        diagnostics: &mut dyn Write,
        docker_destination: Option<DockerContextClass>,
        mut check: impl FnMut(bool) -> Result<T, CliError>,
    ) -> Result<T, CliError> {
        let original = match check(false) {
            Err(error)
                if error.locket_kind() == Some(LocketError::UnlockRequired)
                    && !self.profile.dangerous
                    && automatic_unlock_allowed() =>
            {
                error
            }
            result => return result,
        };
        let targets = self.unlock_targets()?;
        // The original failure may have raced with a separate unlock. Do not
        // request fresh verification unless a needed vault is still locked.
        let Some((subject, profiles)) = targets else {
            self.require_unchanged_profile(self.profile)?;
            return check(true);
        };
        if profiles.iter().any(|profile| profile.dangerous) {
            return Err(original);
        }
        let recipient = verification_recipient(self.policy, &self.context.cwd, docker_destination);
        let verification_method = local_verification_label();
        let pronoun = if profiles.len() == 1 { "it" } else { "them" };
        writeln!(
            diagnostics,
            "{subject}; confirm with {verification_method} to unlock {pronoun} for {recipient}."
        )?;
        diagnostics.flush()?;
        unlock_for_execution(self.context, self.store, &profiles, &recipient).map_err(|error| {
            if error.locket_kind() == Some(LocketError::AgentUnavailable) {
                error
            } else {
                crate::runtime::error::unlock_required_error(format!("{error}; {original}"))
            }
        })?;
        // A profile may have been marked dangerous while verification was open.
        self.require_unchanged_profile(self.profile)?;
        for profile in profiles.iter().filter(|profile| profile.id != self.profile.id) {
            self.require_unchanged_profile(profile)?;
        }
        check(true)
    }

    fn require_unchanged_profile(&self, profile: &ProfileRecord) -> Result<(), CliError> {
        let current = self.store.get_profile_by_name(&profile.project_id, &profile.name)?;
        if current.as_ref() != Some(profile) {
            return Err(metadata_invalid_error(
                "execution profile changed during unlock; retry the command",
            ));
        }
        Ok(())
    }

    pub(super) fn unlock_targets(&self) -> Result<Option<(String, Vec<ProfileRecord>)>, CliError> {
        let mut profiles = Vec::new();
        let mut seen = BTreeSet::new();
        let project_is_global = self.profile.project_id.starts_with(SHARED_PROJECT_PREFIX);
        let project_locked = self.vault_state(&self.profile.project_id)? == AgentVaultState::Locked;
        let mut project_name = None;
        if project_locked {
            seen.insert(self.profile.project_id.as_str());
            profiles.push(self.profile.clone());
            if !project_is_global {
                let project = self
                    .store
                    .get_project(&self.profile.project_id)?
                    .ok_or_else(crate::runtime::error::project_not_found_error)?;
                project_name = Some(display_text(&project.name, 48));
            }
        }

        let mut shared_locked = project_locked && project_is_global;
        let shared_secrets = self
            .selections
            .iter()
            .filter(|selection| selection.shared)
            .filter_map(|selection| selection.selected.as_ref());
        for secret in shared_secrets {
            if !seen.insert(secret.project_id.as_str())
                || self.vault_state(&secret.project_id)? != AgentVaultState::Locked
            {
                continue;
            }
            let profile = self
                .store
                .list_profiles(&secret.project_id)?
                .into_iter()
                .find(|profile| profile.id == secret.profile_id)
                .ok_or_else(|| profile_not_found_error("Global Vault profile not found"))?;
            profiles.push(profile);
            shared_locked = true;
        }

        if profiles.is_empty() {
            return Ok(None);
        }

        let subject = match (project_name, shared_locked) {
            (Some(name), true) => format!("Vault {name} and Global Vault are locked"),
            (Some(name), false) => format!("Vault {name} is locked"),
            (None, _) => "Global Vault is locked".to_owned(),
        };
        Ok(Some((subject, profiles)))
    }

    fn vault_state(&self, project_id: &str) -> Result<AgentVaultState, CliError> {
        probe_matching_agent_vault(self.context, project_id, "unlock for execution")
    }
}

const fn local_verification_label() -> &'static str {
    #[cfg(target_os = "macos")]
    {
        "Touch ID or your Mac password"
    }
    #[cfg(target_os = "windows")]
    {
        "Windows Hello"
    }
    #[cfg(not(any(target_os = "macos", target_os = "windows")))]
    {
        "local verification"
    }
}

fn is_safe_subcommand(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 48
        && !token.starts_with('-')
        && token.bytes().all(|byte| byte.is_ascii_alphanumeric() || b"_:-/.".contains(&byte))
}

fn display_cwd(cwd: &Path) -> String {
    let raw = cwd.to_string_lossy();
    let shortened = std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(std::path::PathBuf::from)
        .and_then(|home| {
            cwd.strip_prefix(&home).ok().map(|rel| {
                if rel.as_os_str().is_empty() {
                    "~".to_owned()
                } else {
                    format!("~/{}", rel.to_string_lossy())
                }
            })
        });
    display_text(shortened.as_deref().unwrap_or_else(|| raw.as_ref()), 96)
}

/// Only display configured recipient metadata. Arbitrary arguments, shell
/// bodies, interpolated references, and inherited environment can carry values.
fn verification_recipient(
    policy: &CommandPolicy,
    cwd: &Path,
    docker_destination: Option<DockerContextClass>,
) -> String {
    let command = match &policy.command {
        CommandSpec::Argv(argv) => match argv.as_slice() {
            [runner, verb, target, ..]
                if matches!(runner.as_str(), "npm" | "pnpm" | "yarn" | "bun" | "uv" | "poetry")
                    && verb == "run"
                    && is_safe_subcommand(target) =>
            {
                format!("{runner} run {target}")
            }
            [runner, target, ..]
                if matches!(
                    runner.as_str(),
                    "cargo" | "make" | "just" | "task" | "uv" | "poetry"
                ) && is_safe_subcommand(target) =>
            {
                format!("{runner} {target}")
            }
            [docker, compose, options @ ..] if docker == "docker" && compose == "compose" => {
                compose_subcommand(options).map_or_else(
                    || "docker compose".to_owned(),
                    |subcommand| format!("docker compose {subcommand}"),
                )
            }
            [program, ..] => display_text(program, 56),
            [] => "the command".to_owned(),
        },
        CommandSpec::Shell(_) => "the shell command".to_owned(),
    };
    let directory = display_cwd(cwd);
    let policy = display_text(&policy.name, 48);
    let destination = match docker_destination {
        Some(DockerContextClass::Local) => " on the local Docker daemon",
        Some(DockerContextClass::Remote) => " on a remote Docker daemon",
        Some(DockerContextClass::Unknown) | None => "",
    };
    format!("\"{command}\"{destination} (policy {policy}) in {directory}")
}

fn compose_subcommand(mut args: &[String]) -> Option<&str> {
    while let [arg, rest @ ..] = args {
        let flag = arg.split_once('=').map_or(arg.as_str(), |(flag, _)| flag);
        match flag {
            "--ansi"
            | "--env-file"
            | "--file"
            | "-f"
            | "--parallel"
            | "--profile"
            | "--progress"
            | "--project-directory"
            | "--project-name"
            | "-p" => {
                args = if flag == arg { rest.get(1..)? } else { rest };
            }
            "--dry-run" | "--compatibility" => args = rest,
            "build" | "config" | "create" | "down" | "exec" | "logs" | "ps" | "pull"
            | "restart" | "run" | "start" | "stop" | "up"
                if flag == arg =>
            {
                return Some(arg);
            }
            _ => return None,
        }
    }
    None
}
