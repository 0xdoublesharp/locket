pub mod automation_client_key;
#[cfg(target_os = "macos")]
pub mod clipboard;
pub mod device_private_key;
pub mod file_lock;
pub mod fs_helpers;
pub mod keychain_access;
pub mod legacy_keychain_items;
pub mod locked_vault_audit;
pub mod master_key;
pub mod passphrase;
pub mod recovery;

pub mod policy_file;

#[cfg(windows)]
pub mod windows_directory;

#[cfg(windows)]
mod windows_file_identity;

#[cfg(test)]
mod keyring_tests;
