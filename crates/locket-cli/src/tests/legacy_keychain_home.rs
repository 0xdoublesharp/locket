//! `doctor --prune-legacy-keychain --include-unrelated`, the legacy item
//! counts of plain `doctor`, and the side-by-side `LOCKET_HOME` rebuild
//! flow, all against counting mock keyrings and an injected Keychain
//! account lister. No test reaches the real OS Keychain.

use std::sync::Arc;

use locket_platform::{KeychainAccountLister, WrappedMasterKeyStore};

use super::keychain_migration::{CountingKeychain, Keychain, fresh, run, seed_legacy_vaults};
use super::*;

/// Lists the mock keyrings' account names the way the native search lists
/// the OS Keychain's: `root:local-v1` and `master:<project_id>`.
struct MockLister {
    root: Arc<CountingKeychain>,
    legacy: Arc<CountingKeychain>,
}

impl KeychainAccountLister for MockLister {
    fn list_accounts(&self, _service: &str) -> Result<Vec<String>, PlatformError> {
        let mut accounts = Vec::new();
        let root = self.root.items.lock().map_err(|_| PlatformError::MemoryPoisoned)?;
        accounts.extend(root.keys().cloned());
        drop(root);
        let legacy = self.legacy.items.lock().map_err(|_| PlatformError::MemoryPoisoned)?;
        accounts.extend(legacy.keys().map(|id| format!("master:{id}")));
        drop(legacy);
        Ok(accounts)
    }
}

/// A Keychain context whose store lists items through [`MockLister`], and
/// optionally serves a side-by-side home (no legacy fallback).
fn listed_context(directory: &tempfile::TempDir, side_by_side: bool) -> (Keychain, RuntimeContext) {
    let root = Arc::new(CountingKeychain::default());
    let legacy = Arc::new(CountingKeychain::default());
    let mut store = WrappedMasterKeyStore::new(
        directory.path().join(locket_platform::WRAPPED_MASTER_KEYS_FILE),
        Arc::clone(&root),
        Arc::clone(&legacy),
    )
    .with_account_lister(Arc::new(MockLister {
        root: Arc::clone(&root),
        legacy: Arc::clone(&legacy),
    }));
    if side_by_side {
        store = store.without_legacy_fallback(directory.path().to_path_buf());
    }
    let context = test_context_with_key_store(directory, Arc::new(store));
    (Keychain { root, legacy }, context)
}

fn legacy_ids(keychain: &Keychain) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    Ok(keychain.legacy.items.lock().map_err(|_| "poisoned")?.keys().cloned().collect())
}

/// Six legacy items: two migrated vaults, one rebuilt (fresh wrapped key),
/// one vault still legacy-only, and two orphans in no store.
fn six_legacy_items(
    context: &RuntimeContext,
    keychain: &Keychain,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let ids = seed_legacy_vaults(context, keychain, 4)?;
    let migrating = [ids[0].clone(), ids[1].clone(), ids[2].clone()];
    context
        .key_store
        .legacy_migration()
        .ok_or("no migration hooks")?
        .migrate_legacy_keys(&migrating)?;
    context.key_store.store_master_key(&ids[2], &[0x77; locket_crypto::KEY_LEN])?;
    for orphan in ["lk_proj_orphan_a", "lk_proj_orphan_b"] {
        keychain.legacy.store_master_key(orphan, &[9; locket_crypto::KEY_LEN])?;
    }
    keychain.reset();
    Ok(ids)
}

/// A confirmation reader that is not a terminal.
struct NoTty;

impl crate::ConfirmationReader for NoTty {
    fn read_confirmation(&self, _prompt: &str) -> Result<String, crate::CliError> {
        Err(crate::invalid_reference_error("no terminal"))
    }

    fn is_interactive(&self) -> bool {
        false
    }
}

fn confirming(context: &RuntimeContext, answer: &str) -> RuntimeContext {
    RuntimeContext {
        confirmation_reader: Arc::new(StaticConfirmationReader::new(answer)),
        ..fresh(context)
    }
}

fn run_error(
    context: &RuntimeContext,
    args: &[&str],
) -> Result<String, Box<dyn std::error::Error>> {
    match run(context, args) {
        Ok((code, text)) => Err(format!("expected an error, got {code}: {text}").into()),
        Err(error) => Ok(error.to_string()),
    }
}

#[test]
fn plain_doctor_counts_legacy_items_without_reading_any() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, false);
    six_legacy_items(&context, &keychain)?;

    let (_, text) = run(&fresh(&context), &["doctor"])?;
    assert!(
        text.contains(
            "legacy_keychain_items: legacy=6 matching_current_vault=4 kept_unrelated=1 orphans=2 root_present=yes"
        ),
        "{text}"
    );
    assert_eq!(keychain.legacy.loads(), 0, "plain doctor read a legacy item");
    assert_eq!(keychain.root.loads(), 0, "plain doctor read root:local-v1");
    Ok(())
}

#[test]
fn doctor_without_a_lister_skips_the_legacy_item_count() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (_keychain, context) = Keychain::context(&directory);
    let (_, text) = run(&context, &["doctor"])?;
    assert!(
        text.contains(
            "skip legacy_keychain_items: listing legacy Keychain items is supported only on macOS"
        ),
        "{text}"
    );
    Ok(())
}

#[test]
fn include_unrelated_lists_every_item_and_its_dry_run_deletes_nothing()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, false);
    let ids = six_legacy_items(&context, &keychain)?;

    let (code, text) = run(
        &fresh(&context),
        &["doctor", "--prune-legacy-keychain", "--include-unrelated", "--dry-run"],
    )?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("legacy_keychain_items: 6\n"), "{text}");
    assert!(
        text.contains(&format!(
            "master:{} name=legacy-00 current_vault=yes current_wrapped_key=yes old_store=n/a\n",
            ids[0]
        )),
        "{text}"
    );
    assert!(text.contains("master:lk_proj_orphan_a name=- current_vault=no current_wrapped_key=no old_store=n/a orphan\n"), "{text}");
    assert!(text.contains("matching_current_vault=4 kept_unrelated=1 orphans=2"), "{text}");
    assert!(
        text.contains(&format!(
            "WARNING: vault {} in the current store has no wrapped key",
            ids[3]
        )),
        "{text}"
    );
    assert!(text.contains("dry_run: yes (nothing deleted)"), "{text}");
    assert_eq!(legacy_ids(&keychain)?.len(), 6);
    assert_eq!(keychain.legacy.loads(), 0);
    Ok(())
}

#[test]
fn include_unrelated_deletes_exactly_the_listed_items_after_the_typed_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, false);
    six_legacy_items(&context, &keychain)?;
    let args = ["doctor", "--prune-legacy-keychain", "--include-unrelated"];

    let error = run_error(
        &RuntimeContext { confirmation_reader: Arc::new(NoTty), ..fresh(&context) },
        &args,
    )?;
    assert!(
        error.contains("interactive terminal") && error.contains("delete 6 legacy items"),
        "{error}"
    );
    let error = run_error(&confirming(&context, "delete 5 legacy items\n"), &args)?;
    assert!(error.contains("nothing was deleted"), "{error}");
    assert_eq!(legacy_ids(&keychain)?.len(), 6, "a refused confirmation deleted items");

    let (code, text) = run(&confirming(&context, "delete 6 legacy items\n"), &args)?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("deleted: 6\n") && text.contains("failed: 0\n"), "{text}");
    assert_eq!(legacy_ids(&keychain)?, Vec::<String>::new());
    // The root item and every wrapped key stay; no item was read.
    assert!(keychain.root.items.lock().map_err(|_| "poisoned")?.contains_key("root:local-v1"));
    assert_eq!(keychain.legacy.loads(), 0);
    Ok(())
}

#[test]
fn include_unrelated_names_old_store_vaults_and_warns_when_it_still_needs_an_item()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, false);
    six_legacy_items(&context, &keychain)?;
    let old = tempdir()?;
    let mut old_store = locket_store::Store::open(old.path().join("store.db"))?;
    old_store.initialize_schema()?;
    old_store.insert_project_if_absent("lk_proj_orphan_a", "old-alpha", 1)?;
    drop(old_store);
    let old_dir = old.path().display().to_string();

    let (_, text) = run(
        &fresh(&context),
        &[
            "doctor",
            "--prune-legacy-keychain",
            "--include-unrelated",
            "--old-store",
            &old_dir,
            "--dry-run",
        ],
    )?;
    assert!(
        text.contains("master:lk_proj_orphan_a name=old-alpha current_vault=no current_wrapped_key=no old_store=references (needs this item)\n"),
        "{text}"
    );
    assert!(text.contains("old_store=no orphan"), "{text}");
    assert!(text.contains("matching_current_vault=4 kept_unrelated=1 orphans=1"), "{text}");
    assert!(
        text.contains(
            "warning: the old store still references lk_proj_orphan_a without a wrapped key"
        ),
        "{text}"
    );
    // The old store is opened read-only and left as it was.
    assert!(!old.path().join(locket_platform::WRAPPED_MASTER_KEYS_FILE).exists());

    let missing = tempdir()?;
    let error = run_error(
        &fresh(&context),
        &[
            "doctor",
            "--prune-legacy-keychain",
            "--include-unrelated",
            "--old-store",
            &missing.path().display().to_string(),
            "--dry-run",
        ],
    )?;
    assert!(error.contains("no store.db"), "{error}");
    Ok(())
}

#[test]
fn include_unrelated_needs_the_prune_flag_and_old_store_needs_include_unrelated() {
    assert!(Cli::try_parse_from(["locket", "doctor", "--include-unrelated"]).is_err());
    assert!(
        Cli::try_parse_from([
            "locket",
            "doctor",
            "--prune-legacy-keychain",
            "--old-store",
            "/tmp/x"
        ])
        .is_err()
    );
}

#[test]
fn without_include_unrelated_prune_keeps_unrelated_and_orphan_items()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, false);
    let ids = six_legacy_items(&context, &keychain)?;
    run(&fresh(&context), &["doctor", "--prune-legacy-keychain"])?;
    // Only the two provably migrated items go.
    let mut expected = vec![
        ids[2].clone(),
        ids[3].clone(),
        "lk_proj_orphan_a".to_owned(),
        "lk_proj_orphan_b".to_owned(),
    ];
    expected.sort();
    assert_eq!(legacy_ids(&keychain)?, expected);
    Ok(())
}

const PROJECT_ID: &str = "lk_proj_0123456789abcdef";

fn write_locket_toml(directory: &tempfile::TempDir) -> Result<(), Box<dyn std::error::Error>> {
    std::fs::write(
        directory.path().join("locket.toml"),
        format!(
            "schema_version = 1\nproject_id = \"{PROJECT_ID}\"\nname = \"app\"\ndefault_profile = \"dev\"\n"
        ),
    )?;
    Ok(())
}

/// The side-by-side rebuild: a fresh home, an existing `locket.toml` whose
/// `project_id` also has a legacy item. `init` keeps the id and wraps a new
/// key under `root:local-v1`; `profile create` and `import --keep` follow;
/// none of them reads the legacy item.
#[test]
fn a_side_by_side_rebuild_keeps_the_project_id_and_reads_no_legacy_item()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, true);
    write_locket_toml(&directory)?;
    keychain.legacy.store_master_key(PROJECT_ID, &[0x42; locket_crypto::KEY_LEN])?;

    run(&fresh(&context), &["init", "--no-device", "--no-passkey"])?;
    let config = std::fs::read_to_string(directory.path().join("locket.toml"))?;
    assert!(config.contains(&format!("project_id = \"{PROJECT_ID}\"")), "{config}");
    assert!(keychain.root.items.lock().map_err(|_| "poisoned")?.contains_key("root:local-v1"));
    let wrapped = context.key_store.legacy_migration().ok_or("hooks")?.wrapped_project_ids()?;
    assert!(wrapped.contains(PROJECT_ID), "{wrapped:?}");
    assert_ne!(*context.key_store.load_master_key(PROJECT_ID)?, [0x42; locket_crypto::KEY_LEN]);

    run(&fresh(&context), &["profile", "create", "staging"])?;
    std::fs::write(directory.path().join(".env.staging"), "API_TOKEN=abc123\nOTHER=value\n")?;
    run(&fresh(&context), &["import", ".env.staging", "--profile", "staging", "--keep"])?;
    let (_, listed) = run(&fresh(&context), &["list", "--profile", "staging"])?;
    assert!(listed.contains("API_TOKEN"), "{listed}");

    assert_eq!(keychain.legacy.loads(), 0, "the side-by-side rebuild read a legacy item");
    assert_eq!(
        keychain.legacy.items.lock().map_err(|_| "poisoned")?.len(),
        1,
        "the live store's legacy item must stay"
    );
    Ok(())
}

/// A vault whose store rows exist in a side-by-side home but whose key was
/// never wrapped there fails with the `locket init` hint, reads no legacy
/// item, and writes no wrapped entry.
#[test]
fn a_side_by_side_home_without_a_wrapped_key_names_the_project_and_locket_init()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let memory = Arc::new(MemoryMasterKeyStore::default());
    let seeding = test_context_with_key_store(&directory, memory.clone());
    write_locket_toml(&directory)?;
    run(&seeding, &["init", "--no-device", "--no-passkey"])?;
    run(&fresh(&seeding), &["set", "TOKEN"])?;
    let key = memory.load_master_key(PROJECT_ID)?;

    let (keychain, context) = listed_context(&directory, true);
    keychain.legacy.store_master_key(PROJECT_ID, &key)?;
    let error = run_error(&fresh(&context), &["get", "TOKEN", "--reveal", "--force"])?;
    assert!(error.contains(&format!("project {PROJECT_ID}")), "{error}");
    assert!(error.contains("locket init"), "{error}");
    assert!(
        error.contains(&format!("LOCKET_HOME={}", directory.path().display()))
            || error.contains("LOCKET_HOME='"),
        "{error}"
    );
    assert_eq!(keychain.legacy.loads(), 0);
    assert!(!directory.path().join(locket_platform::WRAPPED_MASTER_KEYS_FILE).exists());

    let error = run_error(&fresh(&context), &["keychain", "migrate"])?;
    assert!(error.contains("side-by-side"), "{error}");
    assert_eq!(keychain.legacy.loads(), 0);
    Ok(())
}
