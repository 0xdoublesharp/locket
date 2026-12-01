//! Interactive prompt readers and helpers used by the CLI runtime.

use std::io::{self, IsTerminal, Read, Write};

use crate::runtime::error::{
    CliError, confirmation_failed_error, invalid_reference_error, metadata_invalid_error,
    tty_required_error,
};

/// Whether the caller requested a non-interactive invocation via `LOCKET_NO_PROMPT`.
pub fn prompts_disabled() -> bool {
    #[cfg(test)]
    if let Some(disabled) = TEST_PROMPTS_DISABLED.with(std::cell::Cell::get) {
        return disabled;
    }
    std::env::var("LOCKET_NO_PROMPT").is_ok_and(|value| {
        ["1", "true", "yes"].iter().any(|enabled| value.eq_ignore_ascii_case(enabled))
    })
}

pub fn display_text(value: &str, limit: usize) -> String {
    value
        .chars()
        .filter(|character| {
            !character.is_control()
                && !matches!(character, '\u{061c}' | '\u{200e}' | '\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
        })
        .take(limit)
        .collect()
}

pub fn vault_display_label(project_id: &str, name: &str) -> String {
    if project_id.starts_with(crate::commands::discovery::SHARED_PROJECT_PREFIX) {
        return "Global Vault (@shared)".to_owned();
    }
    let name = display_text(name.trim(), 120);
    if name.trim().is_empty() { display_text(project_id, 120) } else { name }
}

pub fn preview_user_verification(reason: &str) {
    if !prompts_disabled() {
        let _ = writeln!(io::stderr(), "locket: verifying to {reason}...");
    }
}

#[cfg(test)]
thread_local! {
    static TEST_PROMPTS_DISABLED: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(test)]
pub fn with_prompts_disabled<T>(disabled: bool, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<bool>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_PROMPTS_DISABLED.set(self.0);
        }
    }
    let _restore = Restore(TEST_PROMPTS_DISABLED.replace(Some(disabled)));
    run()
}

/// Automatic unlock requires a human-facing terminal and explicit verification.
pub fn automatic_unlock_allowed() -> bool {
    #[cfg(test)]
    if let Some(allowed) = TEST_AUTO_UNLOCK.with(std::cell::Cell::get) {
        return allowed;
    }
    automatic_unlock_gate(io::stdin().is_terminal(), io::stderr().is_terminal(), |name| {
        std::env::var_os(name).is_some()
    })
}

fn automatic_unlock_gate(stdin: bool, stderr: bool, is_set: impl Fn(&str) -> bool) -> bool {
    stdin
        && stderr
        && !["LOCKET_NO_PROMPT", "LOCKET_NO_AUTO_UNLOCK", "CI"].iter().any(|name| is_set(name))
}

#[cfg(test)]
thread_local! {
    static TEST_AUTO_UNLOCK: std::cell::Cell<Option<bool>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, unix))]
pub fn with_auto_unlock_gate<T>(allowed: bool, run: impl FnOnce() -> T) -> T {
    struct Restore(Option<bool>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_AUTO_UNLOCK.set(self.0);
        }
    }
    let _restore = Restore(TEST_AUTO_UNLOCK.replace(Some(allowed)));
    run()
}

#[cfg(test)]
#[test]
fn automatic_unlock_requires_both_terminals_and_every_opt_out_unset() {
    assert!(automatic_unlock_gate(true, true, |_| false));
    assert!(!automatic_unlock_gate(false, true, |_| false));
    assert!(!automatic_unlock_gate(true, false, |_| false));
    for flag in ["LOCKET_NO_PROMPT", "LOCKET_NO_AUTO_UNLOCK", "CI"] {
        assert!(!automatic_unlock_gate(true, true, |name| name == flag));
    }
}

fn require_prompts_enabled(reason: &str) -> Result<(), CliError> {
    if prompts_disabled() {
        return Err(tty_required_error(format!(
            "{reason} requires interactive input (LOCKET_NO_PROMPT is set)"
        )));
    }
    Ok(())
}

pub trait ConfirmationReader {
    fn read_confirmation(&self, prompt: &str) -> Result<String, CliError>;

    /// Whether this reader represents an interactive human terminal capable of immediate approval.
    fn is_interactive(&self) -> bool {
        true
    }
}

#[derive(Debug, Clone, Copy)]
pub struct StdinConfirmationReader;

impl ConfirmationReader for StdinConfirmationReader {
    fn read_confirmation(&self, prompt: &str) -> Result<String, CliError> {
        read_stdin_confirmation(prompt, io::stdin().is_terminal())
    }

    fn is_interactive(&self) -> bool {
        !prompts_disabled() && io::stdin().is_terminal()
    }
}

/// Inner implementation of [`StdinConfirmationReader::read_confirmation`]
/// with the TTY check injected so tests can exercise the non-TTY guard
/// regardless of how `cargo test` is launched.
pub fn read_stdin_confirmation(prompt: &str, stdin_is_terminal: bool) -> Result<String, CliError> {
    require_prompts_enabled(prompt)?;
    if !stdin_is_terminal {
        return Err(tty_required_error(format!("{prompt} requires interactive confirmation")));
    }
    let mut confirmation = String::new();
    io::stdin().read_line(&mut confirmation)?;
    Ok(confirmation)
}

pub trait PassphraseReader {
    fn existing_passphrase(&self) -> Result<zeroize::Zeroizing<String>, CliError>;

    fn new_passphrase(&self) -> Result<zeroize::Zeroizing<String>, CliError>;

    fn existing_passphrase_for(
        &self,
        _vault_label: &str,
    ) -> Result<zeroize::Zeroizing<String>, CliError> {
        self.existing_passphrase()
    }

    fn new_passphrase_for(
        &self,
        _vault_label: &str,
    ) -> Result<zeroize::Zeroizing<String>, CliError> {
        self.new_passphrase()
    }
}

pub trait RecoveryCodeReader {
    fn read_recovery_code(&self, prompt: &str) -> Result<zeroize::Zeroizing<String>, CliError>;
}

#[derive(Debug, Clone, Copy)]
pub struct TtyRecoveryCodeReader;

impl RecoveryCodeReader for TtyRecoveryCodeReader {
    fn read_recovery_code(&self, prompt: &str) -> Result<zeroize::Zeroizing<String>, CliError> {
        read_recovery_code(prompt)
    }
}

#[derive(Debug, Clone, Copy)]
pub struct EnvOrPromptPassphraseReader;

impl PassphraseReader for EnvOrPromptPassphraseReader {
    fn existing_passphrase(&self) -> Result<zeroize::Zeroizing<String>, CliError> {
        require_interactive_passphrase("passphrase fallback unlock")?;
        read_hidden_passphrase("locket passphrase: ")
    }

    fn new_passphrase(&self) -> Result<zeroize::Zeroizing<String>, CliError> {
        read_new_passphrase("new locket passphrase: ", "confirm locket passphrase: ")
    }

    fn existing_passphrase_for(
        &self,
        vault_label: &str,
    ) -> Result<zeroize::Zeroizing<String>, CliError> {
        require_interactive_passphrase("passphrase fallback unlock")?;
        read_hidden_passphrase(&format!("{vault_label} — locket passphrase: "))
    }

    fn new_passphrase_for(
        &self,
        vault_label: &str,
    ) -> Result<zeroize::Zeroizing<String>, CliError> {
        read_new_passphrase(
            &format!("{vault_label} — new locket passphrase: "),
            &format!("{vault_label} — confirm locket passphrase: "),
        )
    }
}

fn read_new_passphrase(
    first_prompt: &str,
    confirm_prompt: &str,
) -> Result<zeroize::Zeroizing<String>, CliError> {
    require_interactive_passphrase("passphrase fallback setup")?;
    let first = read_hidden_passphrase(first_prompt)?;
    let second = read_hidden_passphrase(confirm_prompt)?;
    if *first != *second {
        return Err(confirmation_failed_error("passphrases did not match"));
    }
    Ok(first)
}

pub fn require_interactive_passphrase(reason: &str) -> Result<(), CliError> {
    require_interactive_passphrase_with(
        reason,
        io::stdin().is_terminal(),
        io::stderr().is_terminal(),
    )
}

/// Inner implementation of [`require_interactive_passphrase`] with the
/// TTY checks injected so tests can drive the guard deterministically.
pub fn require_interactive_passphrase_with(
    reason: &str,
    stdin_is_terminal: bool,
    stderr_is_terminal: bool,
) -> Result<(), CliError> {
    require_prompts_enabled(reason)?;
    if stdin_is_terminal && stderr_is_terminal {
        Ok(())
    } else {
        Err(tty_required_error(format!("{reason} requires an interactive TTY")))
    }
}

pub fn read_hidden_passphrase(prompt: &str) -> Result<zeroize::Zeroizing<String>, CliError> {
    require_prompts_enabled("passphrase entry")?;
    let passphrase = zeroize::Zeroizing::new(rpassword::prompt_password(prompt)?);
    if passphrase.is_empty() {
        return Err(invalid_reference_error("passphrase must not be empty"));
    }
    Ok(passphrase)
}

pub trait SecretValueReader {
    fn read_secret_value(&self, prompt: &str) -> Result<zeroize::Zeroizing<String>, CliError>;
}

#[derive(Debug, Clone, Copy)]
pub struct StdinOrPromptSecretValueReader;

impl SecretValueReader for StdinOrPromptSecretValueReader {
    fn read_secret_value(&self, prompt: &str) -> Result<zeroize::Zeroizing<String>, CliError> {
        if io::stdin().is_terminal() {
            read_secret_value_from_prompt(prompt)
        } else {
            read_secret_value_from_stdin()
        }
    }
}

pub fn read_secret_value_from_prompt(prompt: &str) -> Result<zeroize::Zeroizing<String>, CliError> {
    require_prompts_enabled(prompt)?;
    let value = rpassword::prompt_password(format!("Enter {prompt}: "))?;
    validate_secret_value(zeroize::Zeroizing::new(value))
}

pub fn read_secret_value_from_stdin() -> Result<zeroize::Zeroizing<String>, CliError> {
    read_secret_value_from_reader(io::stdin())
}

pub fn read_secret_value_from_reader(
    mut reader: impl Read,
) -> Result<zeroize::Zeroizing<String>, CliError> {
    let mut bytes = Vec::new();
    reader.read_to_end(&mut bytes)?;
    let mut value = String::from_utf8(bytes)
        .map_err(|_| metadata_invalid_error("secret value must be valid UTF-8"))?;
    if value.ends_with('\n') {
        value.pop();
        if value.ends_with('\r') {
            value.pop();
        }
    }
    validate_secret_value(zeroize::Zeroizing::new(value))
}

pub fn validate_secret_value(
    value: zeroize::Zeroizing<String>,
) -> Result<zeroize::Zeroizing<String>, CliError> {
    validate_secret_value_str(&value)?;
    Ok(value)
}

pub fn validate_secret_value_str(value: &str) -> Result<(), CliError> {
    if value.is_empty() {
        return Err(invalid_reference_error("secret value cannot be empty"));
    }
    if value.contains('\0') {
        return Err(metadata_invalid_error("secret value cannot contain NUL bytes"));
    }
    if value.contains('\n') || value.contains('\r') {
        return Err(metadata_invalid_error(
            "secret value cannot contain newlines; v1 has no multiline mode",
        ));
    }
    Ok(())
}

pub fn read_recovery_code(prompt: &str) -> Result<zeroize::Zeroizing<String>, CliError> {
    if io::stdin().is_terminal() {
        require_prompts_enabled(prompt)?;
        let value = rpassword::prompt_password(format!("Enter {prompt}: "))?;
        return Ok(zeroize::Zeroizing::new(value));
    }
    let mut value = String::new();
    io::stdin().read_to_string(&mut value)?;
    Ok(zeroize::Zeroizing::new(value))
}

#[cfg(test)]
mod secret_value_validation_tests {
    use super::validate_secret_value_str;
    use crate::runtime::error::CliError;
    use locket_core::error::LocketError;

    #[allow(clippy::panic)]
    fn assert_kind(result: &Result<(), CliError>, expected: LocketError) {
        let Err(CliError::Typed { kind, .. }) = result else {
            panic!("expected typed {expected:?}");
        };
        assert_eq!(*kind, expected);
    }

    #[test]
    fn accepts_single_line_utf8() {
        assert!(validate_secret_value_str("hunter2").is_ok());
    }

    #[test]
    fn rejects_empty_value() {
        assert_kind(&validate_secret_value_str(""), LocketError::InvalidReference);
    }

    #[test]
    fn rejects_nul_byte() {
        assert_kind(&validate_secret_value_str("foo\0bar"), LocketError::MetadataInvalid);
    }

    #[test]
    fn rejects_embedded_lf() {
        assert_kind(&validate_secret_value_str("foo\nbar"), LocketError::MetadataInvalid);
    }

    #[test]
    fn rejects_embedded_cr() {
        assert_kind(&validate_secret_value_str("foo\rbar"), LocketError::MetadataInvalid);
    }

    #[test]
    fn rejects_trailing_newline() {
        assert_kind(&validate_secret_value_str("foo\n"), LocketError::MetadataInvalid);
    }
}
