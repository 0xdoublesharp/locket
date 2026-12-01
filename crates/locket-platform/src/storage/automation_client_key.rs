//! Deletion of retired automation client credentials.

use keyring_core::Entry;

use crate::{LocketInstance, PlatformError};

/// Deletes a legacy automation client Keychain credential if present.
///
/// # Errors
///
/// Returns an error if the reference does not match the current Locket namespace
/// and the expected account, or if Keychain rejects the deletion.
pub fn delete_legacy_automation_client_key(
    client_id: &str,
    service: Option<&str>,
    account: Option<&str>,
) -> Result<bool, PlatformError> {
    let expected_service = LocketInstance::current().keyring_service();
    let expected_account = format!("automation-client:{client_id}");
    if service != Some(expected_service) || account != Some(expected_account.as_str()) {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "invalid legacy automation client Keychain reference",
        )
        .into());
    }

    if crate::keyring_prompts_disabled() {
        return Err(PlatformError::KeyringInteractionRequired);
    }

    let entry = Entry::new(expected_service, &expected_account)?;
    match entry.delete_credential() {
        Ok(()) => Ok(true),
        Err(keyring_core::Error::NoEntry) => Ok(false),
        Err(error) => Err(error.into()),
    }
}
