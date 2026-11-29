//! Legacy `master:<project_id>` Keychain items that provenance-based prune
//! keeps: listing them against the current store, an old store and (from a
//! side-by-side home) the default home, the counts plain `doctor` reports,
//! and the confirmed delete of
//! `doctor --prune-legacy-keychain --include-unrelated`.

use std::collections::{BTreeMap, BTreeSet};
use std::io::Write;
use std::path::Path;

use locket_core::LocketError;
use locket_platform::{LegacyKeychainInventory, LegacyKeychainMigration, PlatformError};
use serde_json::Value;

use crate::runtime::error::typed_cli_error;
use crate::{CliError, RuntimeContext};

/// What the current store knows about its projects and wrapped keys.
#[derive(Clone, Debug, Default)]
pub struct CurrentStoreView {
    /// Project names by id, from `store.db`.
    pub projects: BTreeMap<String, String>,
    /// `migrated_from_legacy` of each wrapped key, by project id, from
    /// `master-keys.v1.json` (the mark only; not verified).
    pub wrapped_marks: BTreeMap<String, bool>,
}

/// What `--old-store <DIR>` (or the default home, from a side-by-side
/// home) knows, read without changing it.
#[derive(Clone, Debug, Default)]
pub struct OldStoreView {
    /// Project names by id, from its `store.db` opened read-only.
    pub projects: BTreeMap<String, String>,
    /// Project ids with a wrapped key in its `master-keys.v1.json`.
    pub wrapped: BTreeSet<String>,
}

/// One legacy item and what each store knows about it.
#[derive(Clone, Debug, Eq, PartialEq)]
#[allow(clippy::struct_excessive_bools)]
pub struct LegacyItemRow {
    pub project_id: String,
    /// Name from the current store, else from the old store.
    pub name: Option<String>,
    /// The current store has a vault with this id.
    pub current_vault: bool,
    /// The current `master-keys.v1.json` holds a wrapped key for it.
    pub current_wrapped: bool,
    /// That wrapped key is marked as migrated from this legacy item.
    pub current_marked_legacy: bool,
    /// `None` without `--old-store`; otherwise whether its `store.db` has
    /// this project.
    pub old_store_vault: Option<bool>,
    /// The old store has a wrapped key for it (so it does not need the item).
    pub old_store_wrapped: bool,
    /// `None` outside a side-by-side home; otherwise whether the default
    /// home's `store.db` has this project.
    pub default_home_vault: Option<bool>,
    /// The default home has a wrapped key for it.
    pub default_home_wrapped: bool,
}

impl LegacyItemRow {
    /// In no store: no current vault or wrapped key, and no vault in the old
    /// store or the default home.
    pub fn is_orphan(&self) -> bool {
        !self.current_vault
            && !self.current_wrapped
            && self.old_store_vault != Some(true)
            && !self.is_used_by_default_home()
    }

    /// The default home's store has this vault (from a side-by-side home).
    pub fn is_used_by_default_home(&self) -> bool {
        self.default_home_vault == Some(true)
    }

    /// Kept by provenance prune: the current wrapped key was not migrated
    /// from this item (by the file mark).
    pub const fn is_kept_unrelated(&self) -> bool {
        self.current_wrapped && !self.current_marked_legacy
    }

    /// The current store has the vault but no wrapped key, so this item is
    /// its only key here.
    pub const fn is_only_current_key(&self) -> bool {
        self.current_vault && !self.current_wrapped
    }

    /// The old store has the vault and no wrapped key, so it still needs
    /// this item to open it.
    pub fn old_store_needs_it(&self) -> bool {
        self.old_store_vault == Some(true) && !self.old_store_wrapped
    }
}

/// Classifies every legacy item in `inventory`, sorted by project id.
/// `default_home` is the default home's view, from a side-by-side home.
pub fn classify(
    inventory: &LegacyKeychainInventory,
    current: &CurrentStoreView,
    old: Option<&OldStoreView>,
    default_home: Option<&OldStoreView>,
) -> Vec<LegacyItemRow> {
    inventory
        .legacy_project_ids
        .iter()
        .map(|project_id| {
            let wrapped_mark = current.wrapped_marks.get(project_id);
            LegacyItemRow {
                project_id: project_id.clone(),
                name: current
                    .projects
                    .get(project_id)
                    .or_else(|| old.and_then(|old| old.projects.get(project_id)))
                    .or_else(|| default_home.and_then(|home| home.projects.get(project_id)))
                    .cloned(),
                current_vault: current.projects.contains_key(project_id),
                current_wrapped: wrapped_mark.is_some(),
                current_marked_legacy: wrapped_mark.copied().unwrap_or(false),
                old_store_vault: old.map(|old| old.projects.contains_key(project_id)),
                old_store_wrapped: old.is_some_and(|old| old.wrapped.contains(project_id)),
                default_home_vault: default_home.map(|home| home.projects.contains_key(project_id)),
                default_home_wrapped: default_home
                    .is_some_and(|home| home.wrapped.contains(project_id)),
            }
        })
        .collect()
}

/// The counts plain `doctor` reports.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct LegacyItemCounts {
    pub legacy: usize,
    pub matching_current_vault: usize,
    pub kept_unrelated: usize,
    pub orphans: usize,
    /// Items whose vault the default home still has (side-by-side only).
    pub used_by_default_home: usize,
}

pub fn counts(rows: &[LegacyItemRow]) -> LegacyItemCounts {
    LegacyItemCounts {
        legacy: rows.len(),
        matching_current_vault: rows.iter().filter(|row| row.current_vault).count(),
        used_by_default_home: rows.iter().filter(|row| row.is_used_by_default_home()).count(),
        kept_unrelated: rows.iter().filter(|row| row.is_kept_unrelated()).count(),
        orphans: rows.iter().filter(|row| row.is_orphan()).count(),
    }
}

/// Reads the current store's project names and wrapped-key marks.
///
/// # Errors
///
/// Returns an error when `store.db` or `master-keys.v1.json` exists but
/// cannot be read.
pub fn current_store_view(
    context: &RuntimeContext,
    migration: &dyn LegacyKeychainMigration,
) -> Result<CurrentStoreView, CliError> {
    let projects = match crate::commands::discovery::read_metadata_store(context)? {
        Some(store) => {
            store.list_projects()?.into_iter().map(|project| (project.id, project.name)).collect()
        }
        None => BTreeMap::new(),
    };
    Ok(CurrentStoreView { projects, wrapped_marks: migration.wrapped_legacy_marks()? })
}

/// Reads `<dir>/store.db` read-only and the project ids of
/// `<dir>/master-keys.v1.json`. Changes nothing in `dir`.
///
/// # Errors
///
/// Returns an error when `<dir>/store.db` is missing or unreadable, or the
/// wrapped key file exists but does not parse.
pub fn old_store_view(dir: &Path) -> Result<OldStoreView, CliError> {
    read_store_view(dir, true)
}

/// Reads `<dir>/store.db` read-only and the project ids of
/// `<dir>/master-keys.v1.json`. A missing `store.db` is an error when
/// `require_store` is set, and no projects otherwise. Changes nothing in
/// `dir`.
///
/// # Errors
///
/// Returns an error when `store.db` is required but missing, or a file
/// exists but cannot be read.
pub fn read_store_view(dir: &Path, require_store: bool) -> Result<OldStoreView, CliError> {
    let store_path = dir.join("store.db");
    let projects = if store_path.is_file() {
        let store = locket_store::Store::open_read_only(&store_path)?;
        let projects =
            store.list_projects()?.into_iter().map(|project| (project.id, project.name)).collect();
        drop(store);
        projects
    } else if require_store {
        return Err(typed_cli_error(
            LocketError::ProjectNotFound,
            format!("--old-store: no store.db in {}", dir.display()),
        ));
    } else {
        BTreeMap::new()
    };
    let wrapped = match std::fs::read(dir.join(locket_platform::WRAPPED_MASTER_KEYS_FILE)) {
        Ok(bytes) => serde_json::from_slice::<Value>(&bytes)?
            .get("entries")
            .and_then(Value::as_object)
            .map(|entries| entries.keys().cloned().collect())
            .unwrap_or_default(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => BTreeSet::new(),
        Err(error) => return Err(error.into()),
    };
    Ok(OldStoreView { projects, wrapped })
}

const fn yes_no(value: bool) -> &'static str {
    if value { "yes" } else { "no" }
}

/// One listing line per legacy item.
pub fn row_line(row: &LegacyItemRow) -> String {
    let old = match row.old_store_vault {
        None => "n/a",
        Some(true) if row.old_store_wrapped => "references (wrapped there)",
        Some(true) => "references (needs this item)",
        Some(false) => "no",
    };
    let mut line = format!(
        "master:{} name={} current_vault={} current_wrapped_key={} old_store={}",
        row.project_id,
        row.name.as_deref().unwrap_or("-"),
        yes_no(row.current_vault),
        yes_no(row.current_wrapped),
        old,
    );
    match row.default_home_vault {
        None => {}
        Some(true) if row.default_home_wrapped => {
            line.push_str(" default_home=used by the default home (wrapped there)");
        }
        Some(true) => line.push_str(" default_home=used by the default home (needs this item)"),
        Some(false) => line.push_str(" default_home=no"),
    }
    if row.is_orphan() {
        line.push_str(" orphan");
    }
    line
}

/// Writes the `--include-unrelated` listing: every row, the counts, and
/// the warnings and notes that apply.
fn write_listing(
    context: &RuntimeContext,
    output: &mut impl Write,
    rows: &[LegacyItemRow],
    default_home: Option<&crate::commands::default_home::DefaultHomeView>,
) -> Result<(), CliError> {
    let summary = counts(rows);

    writeln!(output, "legacy_keychain_items: {}", summary.legacy)?;
    if let Some(home) = default_home {
        writeln!(
            output,
            "default_home: {} ({})",
            home.dir.display(),
            if home.store_present { "store.db read-only" } else { "no store.db" }
        )?;
    }
    for row in rows {
        writeln!(output, "{}", row_line(row))?;
    }
    if default_home.is_some() {
        writeln!(
            output,
            "matching_current_vault={} used_by_default_home={} kept_unrelated={} orphans={}",
            summary.matching_current_vault,
            summary.used_by_default_home,
            summary.kept_unrelated,
            summary.orphans
        )?;
    } else {
        writeln!(
            output,
            "matching_current_vault={} kept_unrelated={} orphans={}",
            summary.matching_current_vault, summary.kept_unrelated, summary.orphans
        )?;
    }
    let only_key: Vec<&LegacyItemRow> =
        rows.iter().filter(|row| row.is_only_current_key()).collect();
    let remedy = if context.key_store.side_by_side_home().is_some() {
        "rebuild it here with `locket init` first, or keep it"
    } else {
        "run `locket keychain migrate` first, or keep it"
    };
    for row in &only_key {
        writeln!(
            output,
            "WARNING: vault {} in the current store has no wrapped key; master:{} is its only key here and deleting it makes that vault unopenable ({remedy})",
            row.project_id, row.project_id
        )?;
    }
    let old_needs: Vec<&LegacyItemRow> =
        rows.iter().filter(|row| row.old_store_needs_it()).collect();
    for row in &old_needs {
        writeln!(
            output,
            "warning: the old store still references {} without a wrapped key; it can no longer open that vault once master:{} is deleted",
            row.project_id, row.project_id
        )?;
    }
    if rows.iter().any(|row| row.old_store_vault == Some(true) && row.old_store_wrapped) {
        writeln!(
            output,
            "note: the old store also references some of these vaults, but holds wrapped keys for them"
        )?;
    }

    if crate::commands::default_home::is_side_by_side(context) {
        let used = default_home.map_or_else(String::new, |_| {
            format!("{} item(s) are used by the default home; ", summary.used_by_default_home)
        });
        writeln!(
            output,
            "note: {used}this side-by-side home never deletes legacy items. After the swap, clean up from the default home with `locket doctor --prune-legacy-keychain --include-unrelated --old-store <old dir>`"
        )?;
    }
    Ok(())
}

/// Runs `doctor --prune-legacy-keychain --include-unrelated`: lists every
/// legacy item, then, unless `dry_run`, deletes exactly those after the
/// typed confirmation `delete <N> legacy items`. Returns the exit code.
/// A side-by-side home also lists what its default home still uses, and
/// refuses to delete.
///
/// The caller holds the agent startup exclusion (version gate and lease).
///
/// # Errors
///
/// Returns an error when the items cannot be listed (Linux, Windows), a
/// store cannot be read, confirmation is refused or impossible (no TTY),
/// or the delete cannot take the wrapped-key lock.
pub fn prune_including_unrelated(
    context: &RuntimeContext,
    output: &mut impl Write,
    old_store: Option<&Path>,
    dry_run: bool,
) -> Result<u8, CliError> {
    if !dry_run {
        crate::commands::default_home::refuse_legacy_delete(context)?;
    }
    let Some(migration) = context.key_store.legacy_migration() else {
        return Err(typed_cli_error(
            LocketError::MetadataInvalid,
            "this key store keeps no legacy per-project Keychain items",
        ));
    };
    let inventory = migration.legacy_keychain_inventory().map_err(|error| match error {
        PlatformError::KeychainEnumerationUnsupported => typed_cli_error(
            LocketError::PolicyValidationIncomplete,
            "--include-unrelated lists legacy Keychain items, which is supported only on macOS",
        ),
        other => other.into(),
    })?;
    let current = current_store_view(context, migration)?;
    let old = old_store.map(old_store_view).transpose()?;
    let default_home = crate::commands::default_home::default_home_view(context).transpose()?;
    let rows =
        classify(&inventory, &current, old.as_ref(), default_home.as_ref().map(|home| &home.view));
    write_listing(context, output, &rows, default_home.as_ref())?;

    if rows.is_empty() {
        writeln!(output, "nothing to delete")?;
        return Ok(0);
    }
    if dry_run {
        writeln!(output, "dry_run: yes (nothing deleted)")?;
        return Ok(0);
    }
    let expected = format!("delete {} legacy items", rows.len());
    if !context.confirmation_reader.is_interactive() {
        return Err(typed_cli_error(
            LocketError::UserVerificationFailed,
            format!(
                "deleting legacy Keychain items needs the typed confirmation `{expected}` in an interactive terminal; rerun from a TTY, or preview with --dry-run"
            ),
        ));
    }
    let answer =
        context.confirmation_reader.read_confirmation(&format!("type `{expected}` to confirm"))?;
    if answer.trim() != expected {
        return Err(typed_cli_error(
            LocketError::UserVerificationFailed,
            format!("confirmation did not match `{expected}`; nothing was deleted"),
        ));
    }
    let ids: Vec<String> = rows.iter().map(|row| row.project_id.clone()).collect();
    let report = migration.delete_legacy_items(&ids)?;
    writeln!(output, "deleted: {}", report.deleted.len())?;
    writeln!(output, "already_absent: {}", report.already_absent.len())?;
    writeln!(output, "failed: {}", report.failed.len())?;
    for (project_id, reason) in &report.failed {
        writeln!(output, "failed: master:{project_id}: {reason}")?;
    }
    Ok(u8::from(!report.failed.is_empty()))
}

#[cfg(test)]
mod tests {
    use super::{CurrentStoreView, LegacyItemCounts, OldStoreView, classify, counts, row_line};
    use locket_platform::LegacyKeychainInventory;

    fn inventory(ids: &[&str]) -> LegacyKeychainInventory {
        LegacyKeychainInventory::from_accounts(ids.iter().map(|id| format!("master:{id}")))
    }

    #[test]
    fn classifies_matches_unrelated_and_orphans() {
        let current = CurrentStoreView {
            projects: [("lk_a", "alpha"), ("lk_b", "beta"), ("lk_c", "gamma")]
                .map(|(id, name)| (id.to_owned(), name.to_owned()))
                .into(),
            wrapped_marks: [("lk_a", false), ("lk_b", true)]
                .map(|(id, mark)| (id.to_owned(), mark))
                .into(),
        };
        let rows =
            classify(&inventory(&["lk_a", "lk_b", "lk_c", "lk_x", "lk_y"]), &current, None, None);
        assert_eq!(
            counts(&rows),
            LegacyItemCounts {
                legacy: 5,
                matching_current_vault: 3,
                kept_unrelated: 1,
                orphans: 2,
                used_by_default_home: 0,
            }
        );
        assert!(rows[2].is_only_current_key(), "{:?}", rows[2]);
        assert_eq!(rows[0].name.as_deref(), Some("alpha"));
        assert!(row_line(&rows[3]).ends_with("old_store=n/a orphan"), "{}", row_line(&rows[3]));
    }

    #[test]
    fn an_old_store_names_its_vaults_and_keeps_them_from_being_orphans()
    -> Result<(), Box<dyn std::error::Error>> {
        let old = OldStoreView {
            projects: [("lk_x", "old-x"), ("lk_w", "old-w")]
                .map(|(id, name)| (id.to_owned(), name.to_owned()))
                .into(),
            wrapped: ["lk_w".to_owned()].into(),
        };
        let rows = classify(
            &inventory(&["lk_x", "lk_w", "lk_z"]),
            &CurrentStoreView::default(),
            Some(&old),
            None,
        );
        let by_id = |id: &str| rows.iter().find(|row| row.project_id == id).cloned();
        let x = by_id("lk_x").ok_or("lk_x")?;
        assert_eq!(x.name.as_deref(), Some("old-x"));
        assert!(x.old_store_needs_it() && !x.is_orphan());
        let w = by_id("lk_w").ok_or("lk_w")?;
        assert!(!w.old_store_needs_it() && !w.is_orphan());
        assert!(row_line(&w).contains("old_store=references (wrapped there)"));
        let z = by_id("lk_z").ok_or("lk_z")?;
        assert!(z.is_orphan());
        assert!(row_line(&z).contains("old_store=no orphan"));
        assert_eq!(counts(&rows).orphans, 1);
        Ok(())
    }

    #[test]
    fn the_default_home_marks_its_vaults_as_used_and_keeps_them_from_being_orphans()
    -> Result<(), Box<dyn std::error::Error>> {
        let home = OldStoreView {
            projects: [("lk_d", "live-d"), ("lk_w", "live-w")]
                .map(|(id, name)| (id.to_owned(), name.to_owned()))
                .into(),
            wrapped: ["lk_w".to_owned()].into(),
        };
        let rows = classify(
            &inventory(&["lk_d", "lk_w", "lk_z"]),
            &CurrentStoreView::default(),
            None,
            Some(&home),
        );
        let by_id = |id: &str| rows.iter().find(|row| row.project_id == id).cloned();
        let d = by_id("lk_d").ok_or("lk_d")?;
        assert_eq!(d.name.as_deref(), Some("live-d"));
        assert!(d.is_used_by_default_home() && !d.is_orphan());
        assert!(
            row_line(&d).ends_with("default_home=used by the default home (needs this item)"),
            "{}",
            row_line(&d)
        );
        let w = by_id("lk_w").ok_or("lk_w")?;
        assert!(row_line(&w).ends_with("default_home=used by the default home (wrapped there)"));
        let z = by_id("lk_z").ok_or("lk_z")?;
        assert!(z.is_orphan() && row_line(&z).ends_with("default_home=no orphan"));
        assert_eq!(
            counts(&rows),
            LegacyItemCounts {
                legacy: 3,
                matching_current_vault: 0,
                kept_unrelated: 0,
                orphans: 1,
                used_by_default_home: 2,
            }
        );
        Ok(())
    }
}
