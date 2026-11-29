//! One verified unlock for a CLI invocation that has already loaded its approval.

use std::collections::BTreeSet;
use std::io::Write;
use std::path::Path;

use locket_core::{CommandPolicy, CommandSpec, LocketError};
use locket_store::{ProfileRecord, Store};

use crate::commands::agent::{AgentVaultState, probe_matching_agent_vault};
use crate::commands::discovery::SHARED_PROJECT_PREFIX;
use crate::commands::vault::lock::unlock_for_execution;
use crate::runtime::RuntimeContext;
use crate::runtime::error::{CliError, metadata_invalid_error, profile_not_found_error};
use crate::runtime::prompts::automatic_unlock_allowed;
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
        let Some((locked, profiles)) = targets else { return check(true) };
        if profiles.iter().any(|profile| profile.dangerous) {
            return Err(original);
        }
        let recipient = verification_recipient(self.policy, &self.context.cwd);
        writeln!(
            diagnostics,
            "Vault {locked} is locked; confirm with Touch ID to unlock it for {recipient}."
        )?;
        diagnostics.flush()?;
        unlock_for_execution(self.context, &profiles, &recipient).map_err(|error| {
            crate::runtime::error::unlock_required_error(format!("{error}; {original}"))
        })?;
        // A profile may have been marked dangerous while verification was open.
        for profile in profiles {
            let current = self.store.get_profile_by_name(&profile.project_id, &profile.name)?;
            if current.as_ref() != Some(&profile) {
                return Err(metadata_invalid_error(
                    "execution profile changed during unlock; retry the command",
                ));
            }
        }
        check(true)
    }

    fn unlock_targets(&self) -> Result<Option<(String, Vec<ProfileRecord>)>, CliError> {
        let mut profiles = vec![self.profile.clone()];
        let mut seen = BTreeSet::from([self.profile.project_id.as_str()]);
        let shared_secrets = self
            .selections
            .iter()
            .filter(|selection| selection.shared)
            .filter_map(|selection| selection.selected.as_ref());
        for secret in shared_secrets {
            if !seen.insert(&secret.project_id)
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
        }

        let global = self.profile.project_id.starts_with(SHARED_PROJECT_PREFIX);
        let label = if profiles.len() > 1 {
            "Global Vault".to_owned()
        } else if self.vault_state(&self.profile.project_id)? != AgentVaultState::Locked {
            return Ok(None);
        } else if global {
            "Global Vault".to_owned()
        } else {
            let project = self
                .store
                .get_project(&self.profile.project_id)?
                .ok_or_else(crate::runtime::error::project_not_found_error)?;
            display_text(&project.name, 48)
        };
        Ok(Some((label, profiles)))
    }

    fn vault_state(&self, project_id: &str) -> Result<AgentVaultState, CliError> {
        probe_matching_agent_vault(self.context, project_id, "unlock for execution")
    }
}

/// Only display configured recipient metadata. Arbitrary arguments, shell
/// bodies, interpolated references, and inherited environment can carry values.
fn verification_recipient(policy: &CommandPolicy, cwd: &Path) -> String {
    let command = match &policy.command {
        CommandSpec::Argv(argv) => match argv.as_slice() {
            [runner, verb, target, ..]
                if matches!(runner.as_str(), "npm" | "pnpm" | "yarn" | "bun")
                    && verb == "run"
                    && target.len() <= 48
                    && target
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"_:-".contains(&byte)) =>
            {
                format!("{runner} run {target}")
            }
            [docker, compose, ..] if docker == "docker" && compose == "compose" => {
                "docker compose".to_owned()
            }
            [program, ..] => display_text(program, 56),
            [] => "the command".to_owned(),
        },
        CommandSpec::Shell(_) => "the shell command".to_owned(),
    };
    let directory = display_text(&cwd.to_string_lossy(), 96);
    let policy = display_text(&policy.name, 48);
    format!("\"{command}\" (policy {policy}) in {directory}")
}

fn display_text(value: &str, limit: usize) -> String {
    value.chars().filter(|character| {
        !character.is_control()
            && !matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
    }).take(limit).collect()
}
