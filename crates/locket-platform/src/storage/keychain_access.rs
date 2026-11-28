//! Keychain access counters for the root and legacy master-key items.
//!
//! [`with_keychain_access_report`] opens a thread-local scope that collects
//! every root (`root:local-v1`) and legacy (`master:<project_id>`) Keychain
//! call made by a [`crate::WrappedMasterKeyStore`] on the current thread. A
//! process reports its own scope, so the CLI and the agent can each say which
//! Keychain items they touched even when tests run both in one process.

use std::cell::RefCell;

use locket_crypto::KeyBytes;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::error::PlatformError;
use crate::storage::master_key::MasterKeyStore;

/// Keychain calls observed while a [`with_keychain_access_report`] scope ran.
///
/// A read counts every load that reached an existing item, including loads the
/// user or OS refused, because each of them can raise a dialog. Lookups that
/// find no item raise no dialog and are not counted. Root wrapping keys served
/// from a [`crate::with_cached_root_kek`] cache are not reads.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KeychainAccessReport {
    /// Reads of the single `root:local-v1` wrapping-key item.
    pub root_reads: u64,
    /// Writes that created the `root:local-v1` wrapping-key item.
    pub root_creates: u64,
    /// Reads of legacy per-project `master:<project_id>` items.
    pub legacy_reads: u64,
    /// Project master keys newly wrapped into `master-keys.v1.json`.
    pub migrated: u64,
}

impl KeychainAccessReport {
    /// Total Keychain reads: root plus legacy.
    #[must_use]
    pub const fn reads(&self) -> u64 {
        self.root_reads.saturating_add(self.legacy_reads)
    }

    /// Adds `other` into this report.
    pub const fn merge(&mut self, other: &Self) {
        self.root_reads = self.root_reads.saturating_add(other.root_reads);
        self.root_creates = self.root_creates.saturating_add(other.root_creates);
        self.legacy_reads = self.legacy_reads.saturating_add(other.legacy_reads);
        self.migrated = self.migrated.saturating_add(other.migrated);
    }

    /// Returns the sum of two reports.
    #[must_use]
    pub const fn combined(mut self, other: &Self) -> Self {
        self.merge(other);
        self
    }
}

thread_local! {
    static ACTIVE_REPORT: RefCell<Option<KeychainAccessReport>> = const { RefCell::new(None) };
}

/// Runs `operation` and returns the Keychain calls it made on this thread.
///
/// Scopes nest: an inner scope's counts are also added to the enclosing scope.
/// Calls outside any scope are not counted. Keep `.await` points out of the
/// closure, because async tasks can move between threads.
pub fn with_keychain_access_report<T>(operation: impl FnOnce() -> T) -> (T, KeychainAccessReport) {
    struct ScopeReset(Option<KeychainAccessReport>);
    impl Drop for ScopeReset {
        fn drop(&mut self) {
            let previous = self.0.take();
            ACTIVE_REPORT.with(|slot| {
                let mut slot = slot.borrow_mut();
                let inner = slot.take().unwrap_or_default();
                *slot = previous.map(|outer| outer.combined(&inner));
            });
        }
    }

    let previous =
        ACTIVE_REPORT.with(|slot| slot.borrow_mut().replace(KeychainAccessReport::default()));
    let _reset = ScopeReset(previous);
    let value = operation();
    let report = ACTIVE_REPORT.with(|slot| slot.borrow().unwrap_or_default());
    (value, report)
}

/// Applies `update` to the active scope's report, if any.
pub fn record_keychain_access(update: impl FnOnce(&mut KeychainAccessReport)) {
    ACTIVE_REPORT.with(|slot| {
        if let Some(report) = slot.borrow_mut().as_mut() {
            update(report);
        }
    });
}

/// Which Keychain item family a [`CountingKeychainStore`] wraps.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeychainItem {
    /// The single `root:local-v1` wrapping-key item.
    Root,
    /// Legacy per-project `master:<project_id>` items.
    Legacy,
}

/// Counting decorator around a root or legacy Keychain store.
///
/// [`crate::WrappedMasterKeyStore`] wraps both of its Keychain stores in this
/// decorator, so every load and root create is recorded in the active
/// [`with_keychain_access_report`] scope.
#[derive(Debug)]
pub struct CountingKeychainStore<S> {
    inner: S,
    item: KeychainItem,
}

impl<S> CountingKeychainStore<S> {
    /// Wraps `inner`, recording its calls as `item` accesses.
    #[must_use]
    pub const fn new(inner: S, item: KeychainItem) -> Self {
        Self { inner, item }
    }

    /// Returns the wrapped store.
    #[must_use]
    pub const fn inner(&self) -> &S {
        &self.inner
    }
}

impl<S: MasterKeyStore> MasterKeyStore for CountingKeychainStore<S> {
    fn store_master_key(&self, account: &str, key: &KeyBytes) -> Result<(), PlatformError> {
        let result = self.inner.store_master_key(account, key);
        if result.is_ok() && self.item == KeychainItem::Root {
            record_keychain_access(|report| report.root_creates += 1);
        }
        result
    }

    fn load_master_key(&self, account: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        let result = self.inner.load_master_key(account);
        if !matches!(result, Err(PlatformError::MasterKeyNotFound)) {
            record_keychain_access(|report| match self.item {
                KeychainItem::Root => report.root_reads += 1,
                KeychainItem::Legacy => report.legacy_reads += 1,
            });
        }
        result
    }

    fn delete_master_key(&self, account: &str) -> Result<(), PlatformError> {
        self.inner.delete_master_key(account)
    }
}
