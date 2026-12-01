//! Per-project in-memory unlock keys with monotonic idle and hard deadlines.
//!
//! The cache holds unwrapped key material after an `Unlock` RPC.
//! Lookups reject expired entries and the expiry worker drains them.
//! The agent writes the corresponding `LOCK` audit rows.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use locket_platform::LockedBytes;
use serde::{Deserialize, Serialize};
use tokio::time::Instant;
use zeroize::Zeroizing;

/// Unlock method recorded for the `UNLOCK` audit row.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "PascalCase")]
pub enum UnlockMethod {
    /// OS keychain unwrap path.
    OsKeychain,
    /// Interactive passphrase fallback.
    Passphrase,
    /// Recovery envelope path.
    RecoveryEnvelope,
}

/// One per-project unlock entry.
pub struct UnlockEntry {
    /// Unwrapped key material. Its pages are locked when supported and
    /// permitted, and it is wiped on drop.
    key: LockedBytes,
    /// Insertion timestamp in nanoseconds since the Unix epoch.
    inserted_at_unix_nanos: i128,
    unlocked_at: Instant,
    hard_deadline: Instant,
    last_delivery_at: Instant,
    idle_timeout: Option<Duration>,
    // Assigned by the cache on insertion, including replacement.
    unlock_generation: u64,
    /// Unlock method recorded on the corresponding audit row.
    method: UnlockMethod,
    /// Optional metadata needed to append `LOCK` rows when project
    /// context is available.
    audit_context: Option<UnlockAuditContext>,
    pub(crate) store_identity: Option<crate::keys::StoreFileIdentity>,
}

impl std::fmt::Debug for UnlockEntry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UnlockEntry")
            .field("key", &self.key)
            .field("key_len", &self.key.as_slice().len())
            .field("inserted_at_unix_nanos", &self.inserted_at_unix_nanos)
            .field("hard_deadline", &self.hard_deadline)
            .field("idle_timeout", &self.idle_timeout)
            .field("method", &self.method)
            .field("has_audit_context", &self.audit_context.is_some())
            .finish_non_exhaustive()
    }
}

/// Metadata needed to append lock rows for a cached project key.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct UnlockAuditContext {
    /// `SQLite` store path for the project.
    pub store_path: PathBuf,
    /// Optional active profile id.
    pub profile_id: Option<String>,
}

impl UnlockEntry {
    /// Creates an unlock entry with the given key/TTL/method.
    #[must_use]
    pub fn new(
        key: Vec<u8>,
        inserted_at_unix_nanos: i128,
        ttl: Duration,
        method: UnlockMethod,
    ) -> Self {
        Self::new_zeroizing(Zeroizing::new(key), inserted_at_unix_nanos, ttl, None, method)
    }

    pub(crate) fn new_zeroizing(
        key: Zeroizing<Vec<u8>>,
        inserted_at_unix_nanos: i128,
        ttl: Duration,
        idle_timeout: Option<Duration>,
        method: UnlockMethod,
    ) -> Self {
        let unlocked_at = Instant::now();
        let ttl = ttl.min(Duration::from_secs(crate::handlers::config::MAX_UNLOCK_TTL_SECONDS));
        let locked_key = LockedBytes::new(&key);
        drop(key);
        Self {
            key: locked_key,
            inserted_at_unix_nanos,
            unlocked_at,
            hard_deadline: unlocked_at + ttl,
            last_delivery_at: unlocked_at,
            idle_timeout,
            unlock_generation: 0,
            method,
            audit_context: None,
            store_identity: None,
        }
    }

    /// Adds metadata-only audit context to an unlock entry.
    #[must_use]
    pub fn with_audit_context(mut self, audit_context: UnlockAuditContext) -> Self {
        self.audit_context = Some(audit_context);
        self
    }

    /// Returns the unlock method without exposing the key.
    #[must_use]
    pub const fn method(&self) -> UnlockMethod {
        self.method
    }

    /// Projects the monotonic expiry onto the wall-clock timestamp captured at unlock.
    #[must_use]
    pub fn expires_at_unix_nanos(&self) -> i128 {
        let elapsed = self.deadline().duration_since(self.unlocked_at);
        self.inserted_at_unix_nanos.saturating_add(
            i128::from(elapsed.as_secs()) * 1_000_000_000 + i128::from(elapsed.subsec_nanos()),
        )
    }

    fn idle_deadline(&self) -> Option<Instant> {
        self.idle_timeout.map(|timeout| self.last_delivery_at + timeout)
    }

    pub(crate) fn deadline(&self) -> Instant {
        self.idle_deadline().map_or(self.hard_deadline, |idle| idle.min(self.hard_deadline))
    }

    pub(crate) fn expiry_source(&self) -> crate::SessionLockSource {
        if self.idle_deadline().is_some_and(|idle| idle < self.hard_deadline) {
            crate::SessionLockSource::IdleExpired
        } else {
            crate::SessionLockSource::TtlExpired
        }
    }

    /// When the entry was unlocked, in Unix nanoseconds.
    #[must_use]
    pub const fn unlocked_at_unix_nanos(&self) -> i128 {
        self.inserted_at_unix_nanos
    }

    pub(crate) const fn unlock_generation(&self) -> u64 {
        self.unlock_generation
    }

    /// The hard lifetime the entry was created with.
    #[must_use]
    pub fn ttl(&self) -> Duration {
        self.hard_deadline.duration_since(self.unlocked_at)
    }

    pub(crate) const fn idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout
    }

    /// Returns true if the earlier deadline has been reached.
    #[must_use]
    pub fn is_expired(&self, now: Instant) -> bool {
        now >= self.deadline()
    }

    /// Borrows the unwrapped key bytes. Callers must not log them.
    #[must_use]
    #[allow(dead_code)]
    pub(crate) fn key_bytes(&self) -> &[u8] {
        self.key.as_slice()
    }

    /// Returns metadata-only audit context for this cached key.
    pub(crate) const fn audit_context(&self) -> Option<&UnlockAuditContext> {
        self.audit_context.as_ref()
    }
}

/// In-memory unlock-key cache keyed by project id.
#[derive(Debug, Default)]
pub struct UnlockCache {
    entries: BTreeMap<String, UnlockEntry>,
    changed: Arc<tokio::sync::Notify>,
    generation: u64,
}

impl UnlockCache {
    /// Inserts or replaces an unlock entry for a project.
    pub fn insert(&mut self, project_id: String, mut entry: UnlockEntry) {
        self.generation = self.generation.wrapping_add(1);
        entry.unlock_generation = self.generation;
        self.entries.insert(project_id, entry);
        self.changed.notify_one();
    }

    /// Returns the live entry for `project_id`, or `None` if absent or expired.
    #[must_use]
    pub fn lookup(&self, project_id: &str) -> Option<&UnlockEntry> {
        self.lookup_at(project_id, Instant::now())
    }

    fn lookup_at(&self, project_id: &str, now: Instant) -> Option<&UnlockEntry> {
        self.entries.get(project_id).filter(|entry| !entry.is_expired(now))
    }

    /// Records a completed delivery for the authorizing vaults.
    pub(crate) fn renew_after_delivery<'a>(
        &mut self,
        projects: impl Iterator<Item = &'a str> + Clone,
        delivered_at: Instant,
    ) -> bool {
        if projects.clone().any(|project| self.lookup_at(project, delivered_at).is_none()) {
            return false;
        }
        let mut changed = false;
        for project in projects {
            if let Some(entry) = self.entries.get_mut(project) {
                let previous = entry.deadline();
                entry.last_delivery_at = delivered_at;
                changed |= entry.deadline() > previous;
            }
        }
        if changed {
            self.changed.notify_one();
        }
        changed
    }

    /// Removes one project's entry and returns it, if present.
    pub fn evict(&mut self, project_id: &str) -> Option<UnlockEntry> {
        let entry = self.entries.remove(project_id);
        if entry.is_some() {
            self.changed.notify_one();
        }
        entry
    }

    /// Removes every entry whose earlier deadline has elapsed.
    /// Returns the project ids that were evicted so the caller can
    /// emit `LOCK` audit rows for them.
    pub fn evict_expired(&mut self, now: Instant) -> Vec<String> {
        self.drain_expired(now).into_iter().map(|(id, _)| id).collect()
    }

    /// Removes expired keys, retaining their audit context until the caller records the lock.
    pub(crate) fn drain_expired(&mut self, now: Instant) -> Vec<(String, UnlockEntry)> {
        let entries: Vec<_> =
            self.entries.extract_if(.., |_, entry| entry.is_expired(now)).collect();
        if !entries.is_empty() {
            self.changed.notify_one();
        }
        entries
    }

    /// Clears every entry (`Lock` for all projects).
    pub fn clear(&mut self) -> Vec<String> {
        let ids: Vec<String> = self.entries.keys().cloned().collect();
        self.entries.clear();
        if !ids.is_empty() {
            self.changed.notify_one();
        }
        ids
    }

    /// Drains every entry (`Lock` for all projects) and returns the
    /// removed entries for audit emission.
    pub fn drain(&mut self) -> Vec<(String, UnlockEntry)> {
        let entries = std::mem::take(&mut self.entries);
        if !entries.is_empty() {
            self.changed.notify_one();
        }
        entries.into_iter().collect()
    }

    /// Wakes the single expiry worker when cache contents change. Notifications
    /// retain a permit so inserts between calculating and waiting cannot be lost.
    pub(crate) fn change_notification(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.changed)
    }

    /// Earliest deadline; only recalculated on a mutation or expiry.
    pub(crate) fn next_expiry(&self) -> Option<Instant> {
        self.entries.values().map(UnlockEntry::deadline).min()
    }

    /// Returns true when no live entries are held.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Iterates project identities for the unlocked team worker.
    pub(crate) fn entries_for_sync(&self) -> impl Iterator<Item = (&str, &UnlockEntry)> + '_ {
        self.entries.iter().map(|(id, entry)| (id.as_str(), entry))
    }

    /// Iterates current entries without copying. Sealed to crate use
    /// because callers must not leak the `UnlockEntry` reference.
    pub(crate) fn entries_for_status(&self) -> impl Iterator<Item = &UnlockEntry> + '_ {
        self.entries.values()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[test]
    fn cache_returns_none_after_ttl_elapses() -> Result<(), &'static str> {
        let mut cache = UnlockCache::default();
        cache.insert(
            "proj-1".to_owned(),
            UnlockEntry::new(b"k".to_vec(), 1, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        let start = cache.lookup("proj-1").ok_or("live unlock")?.unlocked_at;
        assert!(cache.lookup_at("proj-1", start + Duration::from_secs(30)).is_some());
        let evicted = cache.evict_expired(start + Duration::from_secs(60));
        assert_eq!(evicted, vec!["proj-1".to_owned()]);
        assert!(cache.lookup("proj-1").is_none());
        Ok(())
    }

    #[test]
    fn continuous_delivery_cannot_move_hard_deadline_or_unlock_generation()
    -> Result<(), &'static str> {
        let mut cache = UnlockCache::default();
        let entry = UnlockEntry::new_zeroizing(
            Zeroizing::new(b"key".to_vec()),
            0,
            Duration::from_secs(10),
            Some(Duration::from_secs(3)),
            UnlockMethod::Passphrase,
        );
        let start = entry.unlocked_at;
        let hard = entry.hard_deadline;
        cache.insert("p".into(), entry);
        let generation = cache.lookup("p").ok_or("live unlock")?.unlock_generation();
        for second in 1..10 {
            let now = start + Duration::from_secs(second);
            assert!(cache.lookup_at("p", now).is_some());
            cache.renew_after_delivery(std::iter::once("p"), now);
            let renewed = cache.lookup_at("p", now).ok_or("live unlock")?;
            assert_eq!(renewed.hard_deadline, hard);
            assert_eq!(renewed.unlock_generation(), generation);
            assert_eq!(renewed.deadline(), (now + Duration::from_secs(3)).min(hard));
        }
        assert!(!cache.renew_after_delivery(std::iter::once("p"), hard));
        assert!(cache.lookup_at("p", hard).is_none());
        assert_eq!(cache.evict_expired(hard), ["p"]);
        Ok(())
    }

    #[test]
    fn lookup_does_not_mutate_cache() {
        let mut cache = UnlockCache::default();
        cache.insert(
            "p".to_owned(),
            UnlockEntry::new(b"k".to_vec(), 0, Duration::from_secs(1), UnlockMethod::OsKeychain),
        );
        let _ = cache.lookup_at("p", Instant::now() + Duration::from_secs(5));
        assert!(!cache.is_empty(), "lookup must not evict expired entries");
    }

    #[test]
    fn clear_returns_every_project_id() {
        let mut cache = UnlockCache::default();
        cache.insert(
            "a".to_owned(),
            UnlockEntry::new(b"x".to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        cache.insert(
            "b".to_owned(),
            UnlockEntry::new(b"y".to_vec(), 0, Duration::from_secs(60), UnlockMethod::OsKeychain),
        );
        let mut cleared = cache.clear();
        cleared.sort();
        assert_eq!(cleared, vec!["a".to_owned(), "b".to_owned()]);
        assert!(cache.is_empty());
    }

    #[test]
    fn evict_returns_entry_when_present() {
        let mut cache = UnlockCache::default();
        cache.insert(
            "p".to_owned(),
            UnlockEntry::new(b"k".to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        let evicted = cache.evict("p");
        assert!(evicted.is_some());
        assert!(cache.is_empty());
    }

    #[test]
    fn evict_returns_none_when_absent() {
        let mut cache = UnlockCache::default();
        assert!(cache.evict("missing").is_none());
    }

    #[test]
    fn drain_returns_all_entries_and_empties_cache() {
        let mut cache = UnlockCache::default();
        cache.insert(
            "a".to_owned(),
            UnlockEntry::new(b"x".to_vec(), 0, Duration::from_secs(60), UnlockMethod::OsKeychain),
        );
        cache.insert(
            "b".to_owned(),
            UnlockEntry::new(b"y".to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        let drained = cache.drain();
        assert_eq!(drained.len(), 2);
        assert!(cache.is_empty());
    }

    #[test]
    fn entry_with_audit_context_round_trips() {
        let ctx = UnlockAuditContext {
            store_path: PathBuf::from("/tmp/x.sqlite3"),
            profile_id: Some("lk_prof_x".to_owned()),
        };
        let entry = UnlockEntry::new(
            b"k".to_vec(),
            0,
            Duration::from_secs(60),
            UnlockMethod::RecoveryEnvelope,
        )
        .with_audit_context(ctx.clone());
        assert_eq!(entry.audit_context(), Some(&ctx));
        assert_eq!(entry.method(), UnlockMethod::RecoveryEnvelope);
    }

    #[test]
    fn entry_without_audit_context_returns_none() {
        let entry =
            UnlockEntry::new(b"k".to_vec(), 0, Duration::from_secs(1), UnlockMethod::Passphrase);
        assert!(entry.audit_context().is_none());
    }

    #[test]
    fn entry_expiry_clamps_overflow_ttl() {
        let entry = UnlockEntry::new(
            b"k".to_vec(),
            i128::MAX - 1,
            Duration::from_secs(u64::MAX),
            UnlockMethod::OsKeychain,
        );
        // Should not panic; expires_at_unix_nanos clamps via saturating_add.
        let expiry = entry.expires_at_unix_nanos();
        assert!(expiry > 0);
    }

    #[test]
    fn entry_is_expired_at_exact_expiry_boundary() {
        let entry = UnlockEntry::new(
            b"k".to_vec(),
            100,
            Duration::from_nanos(50),
            UnlockMethod::Passphrase,
        );
        let deadline = entry.hard_deadline;
        assert!(!entry.is_expired(deadline - Duration::from_nanos(1)));
        assert!(entry.is_expired(deadline));
        assert!(entry.is_expired(deadline + Duration::from_nanos(1)));
    }

    #[test]
    fn evict_expired_returns_empty_when_no_expirations() {
        let mut cache = UnlockCache::default();
        cache.insert(
            "p".to_owned(),
            UnlockEntry::new(b"k".to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        let evicted = cache.evict_expired(Instant::now() + Duration::from_secs(1));
        assert_eq!(evicted.len(), 0);
        assert!(!cache.is_empty());
    }

    #[test]
    fn evict_expired_only_removes_expired_entries() {
        let mut cache = UnlockCache::default();
        // entry "old" expires after 60 s; entry "new" expires after 600 s.
        cache.insert(
            "old".to_owned(),
            UnlockEntry::new(b"a".to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        cache.insert(
            "new".to_owned(),
            UnlockEntry::new(b"b".to_vec(), 0, Duration::from_secs(600), UnlockMethod::OsKeychain),
        );
        let evicted = cache.evict_expired(Instant::now() + Duration::from_secs(100));
        assert_eq!(evicted, vec!["old".to_owned()]);
        assert!(cache.lookup("new").is_some());
    }

    #[test]
    fn clear_on_empty_returns_empty_vec() {
        let mut cache = UnlockCache::default();
        let cleared = cache.clear();
        assert_eq!(cleared.len(), 0);
    }

    #[test]
    fn drain_on_empty_returns_empty_vec() {
        let mut cache = UnlockCache::default();
        let drained = cache.drain();
        assert!(drained.is_empty());
    }

    #[test]
    fn unlock_method_serializes_pascal_case() -> Result<(), serde_json::Error> {
        let s = serde_json::to_string(&UnlockMethod::OsKeychain)?;
        assert_eq!(s, "\"OsKeychain\"");
        let parsed: UnlockMethod = serde_json::from_str("\"RecoveryEnvelope\"")?;
        assert_eq!(parsed, UnlockMethod::RecoveryEnvelope);
        Ok(())
    }

    #[test]
    fn unlock_entry_debug_does_not_leak_key_bytes() {
        let entry = UnlockEntry::new(
            b"super-secret-key-material".to_vec(),
            0,
            Duration::from_secs(1),
            UnlockMethod::Passphrase,
        );
        let debug = format!("{entry:?}");
        assert!(debug.contains("[REDACTED]"));
        assert!(!debug.contains("super-secret"));
        assert!(debug.contains("key_len"));
    }

    #[test]
    fn entries_for_status_iterates_all() {
        let mut cache = UnlockCache::default();
        cache.insert(
            "a".to_owned(),
            UnlockEntry::new(b"x".to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        cache.insert(
            "b".to_owned(),
            UnlockEntry::new(b"y".to_vec(), 0, Duration::from_secs(60), UnlockMethod::OsKeychain),
        );
        let count = cache.entries_for_status().count();
        assert_eq!(count, 2);
    }

    #[test]
    fn insert_replaces_existing_entry() {
        let mut cache = UnlockCache::default();
        cache.insert(
            "p".to_owned(),
            UnlockEntry::new(b"old".to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase),
        );
        cache.insert(
            "p".to_owned(),
            UnlockEntry::new(
                b"new".to_vec(),
                100,
                Duration::from_secs(60),
                UnlockMethod::OsKeychain,
            ),
        );
        assert_eq!(cache.lookup("p").map(UnlockEntry::method), Some(UnlockMethod::OsKeychain));
    }
}
