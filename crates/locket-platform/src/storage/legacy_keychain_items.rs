//! Lists the legacy per-project `master:<project_id>` OS Keychain items and
//! the presence of `root:local-v1`, by account name only.
//!
//! The query asks for item attributes, never their data, so it reads no
//! secret and raises no Keychain dialog. It runs behind
//! [`KeychainAccountLister`] so tests inject account names instead of
//! querying the real Keychain.

use std::collections::BTreeSet;

use crate::error::PlatformError;

const MASTER_KEY_ACCOUNT_PREFIX: &str = "master:";
const ROOT_KEK_ACCOUNT: &str = "root:local-v1";

/// Lists the account names of every generic-password item under one
/// Keychain service.
pub trait KeychainAccountLister: Send + Sync {
    /// Account names of the generic-password items under `service`. Must
    /// read no item data and raise no dialog.
    ///
    /// # Errors
    ///
    /// Returns [`PlatformError::KeychainEnumerationUnsupported`] where the
    /// platform cannot list items, and [`PlatformError::Io`] when the query
    /// fails.
    fn list_accounts(&self, service: &str) -> Result<Vec<String>, PlatformError>;
}

/// Legacy Keychain items found under the instance's keyring service.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct LegacyKeychainInventory {
    /// Project ids of the legacy `master:<project_id>` items, sorted.
    pub legacy_project_ids: BTreeSet<String>,
    /// Whether the `root:local-v1` item exists.
    pub root_present: bool,
}

impl LegacyKeychainInventory {
    /// Builds an inventory from raw account names: keeps `master:<id>`
    /// accounts with a non-empty id and notes `root:local-v1`. Every other
    /// account (automation-client keys, unrelated items) is ignored.
    #[must_use]
    pub fn from_accounts<I, S>(accounts: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut inventory = Self::default();
        for account in accounts {
            let account = account.as_ref();
            if account == ROOT_KEK_ACCOUNT {
                inventory.root_present = true;
            } else if let Some(project_id) = account
                .strip_prefix(MASTER_KEY_ACCOUNT_PREFIX)
                .filter(|id| !id.is_empty() && id.trim() == *id)
            {
                inventory.legacy_project_ids.insert(project_id.to_owned());
            }
        }
        inventory
    }
}

/// Lists the legacy items under `service` with `lister`.
///
/// # Errors
///
/// Returns whatever `lister` returns.
pub fn legacy_keychain_inventory(
    lister: &dyn KeychainAccountLister,
    service: &str,
) -> Result<LegacyKeychainInventory, PlatformError> {
    Ok(LegacyKeychainInventory::from_accounts(lister.list_accounts(service)?))
}

/// The OS lister: the native Keychain search on macOS, and
/// [`PlatformError::KeychainEnumerationUnsupported`] elsewhere.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeKeychainAccountLister;

impl KeychainAccountLister for NativeKeychainAccountLister {
    fn list_accounts(&self, service: &str) -> Result<Vec<String>, PlatformError> {
        native::list_accounts(service)
    }
}

/// Whether the process-global keyring store is the native macOS Keychain.
///
/// Only the `locket` and desktop binaries install it; test processes use
/// in-memory stores or a keyring-core mock, so the native search never runs
/// in them.
#[must_use]
#[cfg_attr(not(target_os = "macos"), allow(clippy::missing_const_for_fn))]
pub fn native_keychain_installed() -> bool {
    native::installed()
}

#[cfg(target_os = "macos")]
mod native {
    use security_framework::item::{ItemClass, ItemSearchOptions, Limit};

    use crate::error::PlatformError;

    /// `errSecItemNotFound`: the search matched nothing.
    const ERR_SEC_ITEM_NOT_FOUND: i32 = -25300;

    pub(super) fn installed() -> bool {
        keyring_core::get_default_store()
            .is_some_and(|store| store.as_any().is::<apple_native_keyring_store::keychain::Store>())
    }

    pub(super) fn list_accounts(service: &str) -> Result<Vec<String>, PlatformError> {
        // Refuse unless the native store is installed, so a test process
        // (which never installs it) can never reach the real Keychain.
        if !installed() {
            return Err(PlatformError::KeychainEnumerationUnsupported);
        }
        // Attributes only: no item data is requested, so no ACL check runs.
        // User interaction is disabled anyway, so a locked keychain fails
        // instead of asking to be unlocked.
        let results = crate::without_keyring_user_interaction(|| {
            ItemSearchOptions::new()
                .class(ItemClass::generic_password())
                .service(service)
                .load_attributes(true)
                .load_data(false)
                .limit(Limit::All)
                .search()
        });
        let results = match results {
            Ok(results) => results,
            Err(error) if error.code() == ERR_SEC_ITEM_NOT_FOUND => return Ok(Vec::new()),
            Err(error) => {
                return Err(PlatformError::Io(std::io::Error::other(format!(
                    "Keychain item search failed (OSStatus {})",
                    error.code()
                ))));
            }
        };
        Ok(results
            .iter()
            .filter_map(security_framework::item::SearchResult::simplify_dict)
            .filter_map(|attributes| attributes.get("acct").cloned())
            .collect())
    }
}

#[cfg(not(target_os = "macos"))]
mod native {
    use crate::error::PlatformError;

    pub(super) const fn installed() -> bool {
        false
    }

    pub(super) const fn list_accounts(_service: &str) -> Result<Vec<String>, PlatformError> {
        Err(PlatformError::KeychainEnumerationUnsupported)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        KeychainAccountLister, LegacyKeychainInventory, NativeKeychainAccountLister,
        legacy_keychain_inventory, native_keychain_installed,
    };
    use crate::PlatformError;

    struct Fixed(Vec<&'static str>);

    impl KeychainAccountLister for Fixed {
        fn list_accounts(&self, service: &str) -> Result<Vec<String>, PlatformError> {
            assert_eq!(service, "dev.0xdoublesharp.locket-dev");
            Ok(self.0.iter().map(|account| (*account).to_owned()).collect())
        }
    }

    #[test]
    fn keeps_master_accounts_and_notes_the_root() -> Result<(), PlatformError> {
        let lister = Fixed(vec![
            "master:lk_proj_b",
            "root:local-v1",
            "master:lk_proj_a",
            "master:",
            "master: lk_proj_spaced",
            "automation-client:abc",
            "masterlk_proj_c",
            "master:lk_proj_a",
        ]);
        let inventory = legacy_keychain_inventory(&lister, "dev.0xdoublesharp.locket-dev")?;
        assert!(inventory.root_present);
        assert_eq!(
            inventory.legacy_project_ids.into_iter().collect::<Vec<_>>(),
            ["lk_proj_a", "lk_proj_b"]
        );
        Ok(())
    }

    #[test]
    fn an_empty_service_has_no_root_and_no_legacy_items() {
        let inventory = LegacyKeychainInventory::from_accounts(Vec::<String>::new());
        assert_eq!(inventory, LegacyKeychainInventory::default());
        assert!(!inventory.root_present);
    }

    /// Test processes never install the native store, so the native lister
    /// refuses before it can query the real Keychain.
    #[test]
    fn the_native_lister_refuses_without_the_native_store() {
        // The opt-in host keychain test installs the native store in this process.
        if std::env::var_os("LOCKET_KEYRING_HOST_TEST").is_some() {
            return;
        }
        assert!(!native_keychain_installed());
        assert!(matches!(
            NativeKeychainAccountLister.list_accounts("dev.0xdoublesharp.locket-dev"),
            Err(PlatformError::KeychainEnumerationUnsupported)
        ));
    }
}
