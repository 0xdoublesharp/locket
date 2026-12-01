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
    listed_context_at(directory, directory.path(), side_by_side)
}

/// [`listed_context`] with `store.db` and `master-keys.v1.json` in `home`;
/// the other test paths stay in `directory`.
fn listed_context_at(
    directory: &tempfile::TempDir,
    home: &std::path::Path,
    side_by_side: bool,
) -> (Keychain, RuntimeContext) {
    let root = Arc::new(CountingKeychain::default());
    let legacy = Arc::new(CountingKeychain::default());
    let mut store = WrappedMasterKeyStore::new(
        home.join(locket_platform::WRAPPED_MASTER_KEYS_FILE),
        Arc::clone(&root),
        Arc::clone(&legacy),
    )
    .with_account_lister(Arc::new(MockLister {
        root: Arc::clone(&root),
        legacy: Arc::clone(&legacy),
    }));
    if side_by_side {
        store = store.without_legacy_fallback(home.to_path_buf());
    }
    let context = RuntimeContext {
        store_path: home.join("store.db"),
        ..test_context_with_key_store(directory, Arc::new(store))
    };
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

/// Kept items that match a rebuilt current vault (a fresh, unmarked wrapped
/// key) get a note saying they are from the pre-rebuild store; the counts do
/// not change. `master_key_wrapping` no longer suggests plain prune for keys
/// it would not touch.
#[test]
fn doctor_explains_items_kept_for_rebuilt_vaults_and_points_past_plain_prune()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, false);
    six_legacy_items(&context, &keychain)?;
    let (_, text) = run(&fresh(&context), &["doctor"])?;
    assert!(
        text.contains(
            "legacy_keychain_items: legacy=6 matching_current_vault=4 kept_unrelated=1 orphans=2 root_present=yes (kept_unrelated uses the unverified migrated_from_legacy mark); 1 legacy item is from the pre-rebuild store and is kept until cleanup with --include-unrelated --old-store <old dir>; list or remove them"
        ),
        "{text}"
    );
    assert!(
        text.contains(
            "master_key_wrapping: 3 wrapped project key(s) under root:local-v1; `locket doctor --prune-legacy-keychain` (preview with --dry-run) removes the legacy items of the 2 marked as migrated from them, not of the other 1; for legacy items left from before a rebuild, follow the legacy_keychain_items line (`locket doctor --prune-legacy-keychain --include-unrelated --old-store <old dir>`)\n"
        ),
        "{text}"
    );

    // Every vault rebuilt: plain prune would remove nothing.
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, false);
    let ids = seed_legacy_vaults(&context, &keychain, 3)?;
    for id in &ids {
        context.key_store.store_master_key(id, &[0x66; locket_crypto::KEY_LEN])?;
    }
    keychain.reset();
    let (_, text) = run(&fresh(&context), &["doctor"])?;
    assert!(
        text.contains("legacy=3 matching_current_vault=3 kept_unrelated=3 orphans=0"),
        "{text}"
    );
    assert!(
        text.contains("; 3 legacy items are from the pre-rebuild store and are kept until cleanup with --include-unrelated --old-store <old dir>; "),
        "{text}"
    );
    assert!(
        text.contains(
            "master_key_wrapping: 3 wrapped project key(s) under root:local-v1, none marked as migrated from a legacy item, so `locket doctor --prune-legacy-keychain` removes no legacy item; for legacy items left from before a rebuild, follow the legacy_keychain_items line (`locket doctor --prune-legacy-keychain --include-unrelated --old-store <old dir>`)\n"
        ),
        "{text}"
    );
    assert!(!text.contains("remove legacy entries with"), "{text}");
    assert_eq!(keychain.legacy.loads(), 0);
    assert_eq!(keychain.root.loads(), 0);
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
            "kept: only key of current vault legacy-03 (master:{}); wrap it with `locket keychain migrate` or rebuild the vault first\n",
            ids[3]
        )),
        "{text}"
    );
    assert!(
        text.contains(
            "plan: orphans 2, wrapped in old store 0, wrapped here 3, old store needs 0, kept 1\n"
        ),
        "{text}"
    );
    assert!(
        text.contains("note: no old store was checked, so items an old Locket home still needs count as wrapped here; rerun with --old-store <old dir> to keep those for a separate retirement step\nstep 1: delete 5 legacy items: orphans 2, wrapped in old store 0, wrapped here 3\n"),
        "{text}"
    );
    assert!(text.contains("step 1 confirmation: `delete 5 legacy items`\n"), "{text}");
    assert!(!text.contains("step 2"), "{text}");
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
    let ids = six_legacy_items(&context, &keychain)?;
    let args = ["doctor", "--prune-legacy-keychain", "--include-unrelated"];

    let error = run_error(
        &RuntimeContext { confirmation_reader: Arc::new(NoTty), ..fresh(&context) },
        &args,
    )?;
    assert!(
        error.contains("interactive terminal") && error.contains("delete 5 legacy items"),
        "{error}"
    );
    let error = run_error(&confirming(&context, "delete 6 legacy items\n"), &args)?;
    assert!(error.contains("nothing was deleted"), "{error}");
    assert_eq!(legacy_ids(&keychain)?.len(), 6, "a refused confirmation deleted items");

    // The only key of the legacy-only vault is never deleted.
    let (code, text) = run(&confirming(&context, "delete 5 legacy items\n"), &args)?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("deleted: 5\n") && text.contains("failed: 0\n"), "{text}");
    assert_eq!(legacy_ids(&keychain)?, vec![ids[3].clone()]);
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
            "plan: orphans 1, wrapped in old store 0, wrapped here 3, old store needs 1, kept 1\n"
        ),
        "{text}"
    );
    assert!(text.contains("old store needs: master:lk_proj_orphan_a name=old-alpha\n"), "{text}");
    assert!(
        text.contains(&format!(
            "warning: the old store ({old_dir}) has no wrapped key migrated from the 1 item above; deleting them retires it, and it can no longer open those vaults except through their recovery codes or backups\n"
        )),
        "{text}"
    );
    assert!(
        text.contains("step 2 confirmation: `retire old store: delete 1 keys it needs`\n"),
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

#[test]
fn the_legacy_only_hint_offers_a_side_by_side_rebuild_after_keychain_migrate()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, false);
    seed_legacy_vaults(&context, &keychain, 2)?;
    let (_, text) = run(&fresh(&context), &["doctor"])?;
    assert!(
        text.contains(
            "warn legacy_only: 2 vault(s) not yet wrapped under root:local-v1; run `locket keychain migrate` once so later unlocks need 1 Keychain dialog, or rebuild side by side under `LOCKET_HOME` (see docs/specs/storage.md)\n"
        ),
        "{text}"
    );
    Ok(())
}

/// A side-by-side key store refuses both legacy deletes even when
/// `LOCKET_HOME` is not what made it side-by-side, and deletes nothing.
#[test]
fn a_side_by_side_key_store_refuses_both_legacy_deletes() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let (keychain, context) = listed_context(&directory, true);
    for orphan in ["lk_proj_orphan_a", "lk_proj_orphan_b"] {
        keychain.legacy.store_master_key(orphan, &[9; locket_crypto::KEY_LEN])?;
    }
    for args in [
        &["doctor", "--prune-legacy-keychain"][..],
        &["doctor", "--prune-legacy-keychain", "--include-unrelated"][..],
    ] {
        let error = run_error(&confirming(&context, "delete 2 legacy items\n"), args)?;
        assert_side_by_side_refusal(&error);
    }
    assert_eq!(legacy_ids(&keychain)?.len(), 2);
    let (code, text) = run(
        &fresh(&context),
        &["doctor", "--prune-legacy-keychain", "--include-unrelated", "--dry-run"],
    )?;
    assert_eq!(code, 0, "{text}");
    assert!(text.contains("note: this side-by-side home never deletes legacy items"), "{text}");
    assert_eq!(keychain.legacy.loads(), 0);
    Ok(())
}

fn assert_side_by_side_refusal(error: &str) {
    for needle in [
        "never deleted from a side-by-side LOCKET_HOME",
        "only from the default home, after the swap",
        "--old-store <old dir>",
        "nothing was deleted",
    ] {
        assert!(error.contains(needle), "missing {needle:?}: {error}");
    }
}

/// Set in the child test process that [`spawn_sandboxed`] starts.
#[cfg(unix)]
const SANDBOX_CHILD: &str = "LOCKET_CLI_SIDE_BY_SIDE_SANDBOX_CHILD";

/// The side-by-side `LOCKET_HOME` and the default data directory of a
/// sandboxed child, both under its temporary `HOME`.
#[cfg(unix)]
struct Sandbox {
    home: std::path::PathBuf,
    default_home: std::path::PathBuf,
}

/// `Some` in the sandboxed child. Checks that the default data directory
/// resolves inside the sandbox before any test writes there.
#[cfg(unix)]
fn sandbox() -> Result<Option<Sandbox>, Box<dyn std::error::Error>> {
    if std::env::var_os(SANDBOX_CHILD).is_none() {
        return Ok(None);
    }
    let home = std::path::PathBuf::from(std::env::var_os("LOCKET_HOME").ok_or("LOCKET_HOME")?);
    let user = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("HOME")?);
    let default_home = locket_platform::default_data_dir().ok_or("no default data dir")?;
    assert!(default_home.starts_with(&user), "{} is outside the sandbox", default_home.display());
    assert!(home.starts_with(user.parent().ok_or("sandbox")?), "{}", home.display());
    std::fs::create_dir_all(&default_home)?;
    Ok(Some(Sandbox { home, default_home }))
}

/// Runs this module's test `name` in a child test process whose `HOME`,
/// XDG directories and side-by-side `LOCKET_HOME` are in a sandbox, so the
/// default home it compares against is never real app data.
#[cfg(unix)]
fn spawn_sandboxed(name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let sandbox = tempdir()?;
    let user = sandbox.path().join("user");
    let locket_home = sandbox.path().join("side-home");
    std::fs::create_dir_all(&user)?;
    std::fs::create_dir_all(&locket_home)?;
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", &format!("tests::legacy_keychain_home::{name}"), "--nocapture"])
        .env(SANDBOX_CHILD, "1")
        .env("LOCKET_HOME", &locket_home)
        .env("HOME", &user)
        .env("XDG_DATA_HOME", user.join(".local/share"))
        .env("XDG_CONFIG_HOME", user.join(".config"))
        .env("XDG_CACHE_HOME", user.join(".cache"))
        .env("XDG_STATE_HOME", user.join(".local/state"))
        .env("XDG_RUNTIME_DIR", user.join("run"))
        .env_remove("LOCKET_AGENT_SOCKET")
        .output()?;
    let transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{transcript}");
    assert!(transcript.contains("1 passed"), "{transcript}");
    Ok(())
}

/// Set in the child test process that [`spawn_in_default_home`] starts.
#[cfg(unix)]
const DEFAULT_HOME_CHILD: &str = "LOCKET_CLI_DEFAULT_HOME_SANDBOX_CHILD";

/// `Some(default data directory)` in the child [`spawn_in_default_home`]
/// starts, after checking that it resolves inside the sandbox `HOME`.
#[cfg(unix)]
fn default_home_sandbox() -> Result<Option<std::path::PathBuf>, Box<dyn std::error::Error>> {
    if std::env::var_os(DEFAULT_HOME_CHILD).is_none() {
        return Ok(None);
    }
    assert!(std::env::var_os("LOCKET_HOME").is_none(), "LOCKET_HOME is set in the child");
    let user = std::path::PathBuf::from(std::env::var_os("HOME").ok_or("HOME")?);
    let default_home = locket_platform::default_data_dir().ok_or("no default data dir")?;
    assert!(default_home.starts_with(&user), "{} is outside the sandbox", default_home.display());
    std::fs::create_dir_all(&default_home)?;
    Ok(Some(default_home))
}

/// Runs this module's test `name` in a child test process whose `HOME` and
/// XDG directories are in a sandbox and `LOCKET_HOME` is unset, so the
/// current store is a default home that is never real app data.
#[cfg(unix)]
fn spawn_in_default_home(name: &str) -> Result<(), Box<dyn std::error::Error>> {
    let sandbox = tempdir()?;
    let user = sandbox.path().join("user");
    std::fs::create_dir_all(&user)?;
    let output = std::process::Command::new(std::env::current_exe()?)
        .args(["--exact", &format!("tests::legacy_keychain_home::{name}"), "--nocapture"])
        .env(DEFAULT_HOME_CHILD, "1")
        .env("HOME", &user)
        .env("XDG_DATA_HOME", user.join(".local/share"))
        .env("XDG_CONFIG_HOME", user.join(".config"))
        .env("XDG_CACHE_HOME", user.join(".cache"))
        .env("XDG_STATE_HOME", user.join(".local/state"))
        .env("XDG_RUNTIME_DIR", user.join("run"))
        .env_remove("LOCKET_HOME")
        .env_remove("LOCKET_AGENT_SOCKET")
        .output()?;
    let transcript = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.status.success(), "{transcript}");
    assert!(transcript.contains("1 passed"), "{transcript}");
    Ok(())
}

/// The lines of the delete plan: everything printed above a prompt.
#[cfg(unix)]
fn plan_lines(text: &str) -> Vec<&str> {
    text.lines()
        .filter(|line| {
            ["kept: ", "plan: ", "step 1: ", "old store needs: ", "warning: ", "step 2: "]
                .iter()
                .any(|prefix| line.starts_with(prefix))
        })
        .collect()
}

/// The retirement fixture of
/// [`include_unrelated_keeps_only_keys_and_retires_the_old_store_in_a_second_step`].
#[cfg(unix)]
struct RetireFixture {
    keychain: Keychain,
    context: RuntimeContext,
    _scratch: tempfile::TempDir,
    old: std::path::PathBuf,
    legacy_only: Vec<String>,
    only_key: String,
}

/// Seeds the default home at `default_home`: one current vault whose only
/// key is its legacy item (the old store wraps a copy of it, which does not
/// matter), eight vaults rebuilt with fresh keys, two orphans, and an old
/// store holding five keys migrated from their legacy items by a real store
/// and three vaults that only their legacy items open.
#[cfg(unix)]
fn seed_retire_fixture(
    default_home: &std::path::Path,
) -> Result<RetireFixture, Box<dyn std::error::Error>> {
    use locket_platform::LegacyKeychainMigration as _;

    let migrated: Vec<String> = (0..5).map(|n| format!("lk_proj_migrated_{n}")).collect();
    let legacy_only: Vec<String> = (0..3).map(|n| format!("lk_proj_legacy_only_{n}")).collect();
    let only_key = "lk_proj_only_key".to_owned();
    let rebuilt: Vec<String> = migrated.iter().chain(&legacy_only).cloned().collect();
    let mut vaults = rebuilt.clone();
    vaults.push(only_key.clone());

    let scratch = tempdir()?;
    let (keychain, context) = listed_context_at(&scratch, default_home, false);
    for (index, id) in vaults.iter().chain(&["lk_proj_orphan_a".to_owned()]).enumerate() {
        keychain.legacy.store_master_key(id, &[u8::try_from(index)?; locket_crypto::KEY_LEN])?;
    }
    keychain.legacy.store_master_key("lk_proj_orphan_b", &[0xb0; locket_crypto::KEY_LEN])?;

    let old = scratch.path().join("old");
    std::fs::create_dir_all(&old)?;
    let named: Vec<(&str, String)> =
        vaults.iter().map(|id| (id.as_str(), format!("old-{id}"))).collect();
    let named: Vec<(&str, &str)> = named.iter().map(|(id, name)| (*id, name.as_str())).collect();
    drop(seed_store(&old, &named)?);
    let old_keys = WrappedMasterKeyStore::new(
        old.join(locket_platform::WRAPPED_MASTER_KEYS_FILE),
        Arc::clone(&keychain.root),
        Arc::clone(&keychain.legacy),
    );
    let mut migrating = migrated;
    migrating.push(only_key.clone());
    old_keys.migrate_legacy_keys(&migrating)?;

    // The current store: the eight vaults rebuilt with fresh keys, and the
    // only-key vault never wrapped here.
    drop(seed_store(default_home, &named)?);
    for id in &rebuilt {
        context.key_store.store_master_key(id, &[0x77; locket_crypto::KEY_LEN])?;
    }
    keychain.reset();
    Ok(RetireFixture { keychain, context, _scratch: scratch, old, legacy_only, only_key })
}

/// The plan lines the dry run and the live run print for [`RetireFixture`].
#[cfg(unix)]
fn expected_retire_plan(fixture: &RetireFixture, old_dir: &str) -> Vec<String> {
    let only_key = &fixture.only_key;
    let mut expected = vec![
        format!(
            "kept: only key of current vault old-{only_key} (master:{only_key}); wrap it with `locket keychain migrate` or rebuild the vault first"
        ),
        "plan: orphans 2, wrapped in old store 5, old store needs 3, kept 1".to_owned(),
        "step 1: delete 7 legacy items: orphans 2, wrapped in old store 5, wrapped here 0"
            .to_owned(),
    ];
    expected.extend(
        fixture.legacy_only.iter().map(|id| format!("old store needs: master:{id} name=old-{id}")),
    );
    expected.push(format!(
        "warning: the old store ({old_dir}) has no wrapped key migrated from the 3 items above; deleting them retires it, and it can no longer open those vaults except through their recovery codes or backups"
    ));
    expected.push("step 2: retire old store: delete 3 keys it needs".to_owned());
    expected
}

/// After the swap, in the default home ([`seed_retire_fixture`]): the only
/// key is never deleted; orphans and items wrapped in the old store go
/// after the first typed confirmation; the three the old store needs go
/// only after the second, and declining it keeps them. The dry run shows
/// the same plan, and no Keychain item is read.
#[cfg(unix)]
#[test]
fn include_unrelated_keeps_only_keys_and_retires_the_old_store_in_a_second_step()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(default_home) = default_home_sandbox()? else {
        return spawn_in_default_home(
            "include_unrelated_keeps_only_keys_and_retires_the_old_store_in_a_second_step",
        );
    };
    let fixture = seed_retire_fixture(&default_home)?;
    let RetireFixture { keychain, context, old, legacy_only, only_key, .. } = &fixture;
    let old_wrapped = std::fs::read(old.join(locket_platform::WRAPPED_MASTER_KEYS_FILE))?;
    let old_dir = old.display().to_string();
    let args = [
        "doctor",
        "--prune-legacy-keychain",
        "--include-unrelated",
        "--old-store",
        old_dir.as_str(),
    ];
    let with_answers = |answers: &[&str]| {
        let reader = super::fleet_batch::ScriptedReader::new(answers, true);
        (RuntimeContext { confirmation_reader: reader.clone(), ..fresh(context) }, reader)
    };

    let mut dry = args.to_vec();
    dry.push("--dry-run");
    let (code, preview) = run(&fresh(context), &dry)?;
    assert_eq!(code, 0, "{preview}");
    let expected_plan = expected_retire_plan(&fixture, &old_dir);
    assert_eq!(plan_lines(&preview), expected_plan, "{preview}");
    assert!(preview.contains("step 1 confirmation: `delete 7 legacy items`\n"), "{preview}");
    assert!(
        preview.contains("step 2 confirmation: `retire old store: delete 3 keys it needs`\n"),
        "{preview}"
    );
    // The counts sit directly above the step they confirm.
    let summary_at = preview.find("plan: ").ok_or("plan")?;
    let last_row_at = preview.rfind("\nmaster:").ok_or("rows")?;
    assert!(last_row_at < summary_at, "{preview}");
    assert!(preview.ends_with("dry_run: yes (nothing deleted)\n"), "{preview}");
    assert_eq!(legacy_ids(keychain)?.len(), 11);

    // A first answer that does not match deletes nothing.
    let error = run_error(&with_answers(&["delete 8 legacy items"]).0, &args)?;
    assert!(error.contains("nothing was deleted"), "{error}");
    assert_eq!(legacy_ids(keychain)?.len(), 11);

    // Confirm the first step, decline the second.
    let (declining, reader) = with_answers(&["delete 7 legacy items", "keep them"]);
    let (code, text) = run(&declining, &args)?;
    assert_eq!(code, 0, "{text}");
    assert_eq!(
        reader.prompts(),
        [
            "type `delete 7 legacy items` to confirm",
            "type `retire old store: delete 3 keys it needs` to confirm"
        ]
    );
    assert_eq!(plan_lines(&text), expected_plan, "the live plan differs from the dry run: {text}");
    let step_one_at = text.find("step 1: ").ok_or("step 1")?;
    let deleted_at = text.find("\ndeleted: 7\n").ok_or("deleted")?;
    let needs_at = text.find("old store needs: ").ok_or("needs")?;
    let declined_at = text
        .find("retire_old_store: declined; kept the 3 items the old store needs\n")
        .ok_or("declined")?;
    assert!(step_one_at < deleted_at && deleted_at < needs_at && needs_at < declined_at, "{text}");
    assert!(!text.contains("nothing was deleted"), "{text}");
    let mut remaining = legacy_only.clone();
    remaining.push(only_key.clone());
    remaining.sort();
    assert_eq!(legacy_ids(keychain)?, remaining);

    // Run again: nothing is left for the first step, so only the
    // retirement prompt is shown, and confirming it deletes the three.
    let (retiring, reader) = with_answers(&["retire old store: delete 3 keys it needs"]);
    let (code, text) = run(&retiring, &args)?;
    assert_eq!(code, 0, "{text}");
    assert_eq!(reader.prompts(), ["type `retire old store: delete 3 keys it needs` to confirm"]);
    assert!(text.contains("plan: orphans 0, wrapped in old store 0, old store needs 3, kept 1\n"));
    assert!(!text.contains("step 1: "), "{text}");
    assert!(text.contains("retire_old_store: deleted: 3\nretire_old_store: already_absent: 0\nretire_old_store: failed: 0\n"), "{text}");
    assert_eq!(legacy_ids(keychain)?, vec![only_key.clone()]);

    // The only key stays; nothing was read; the old store is unchanged.
    assert_eq!(keychain.legacy.loads(), 0, "a legacy item was read");
    assert_eq!(keychain.root.loads(), 0, "root:local-v1 was read");
    assert_eq!(std::fs::read(old.join(locket_platform::WRAPPED_MASTER_KEYS_FILE))?, old_wrapped);
    Ok(())
}

/// A store at `dir/store.db` with `projects` (id, name).
#[cfg(unix)]
fn seed_store(
    dir: &std::path::Path,
    projects: &[(&str, &str)],
) -> Result<locket_store::Store, Box<dyn std::error::Error>> {
    let mut store = locket_store::Store::open(dir.join("store.db"))?;
    store.initialize_schema()?;
    for (id, name) in projects {
        store.insert_project_if_absent(id, name, 1)?;
    }
    Ok(store)
}

/// The default home holds four live vaults, one of them wrapped there; the
/// side-by-side home rebuilt two of them with fresh keys. The Keychain has
/// the four legacy items plus one orphan. `doctor` counts the four as used
/// by the default home, only the orphan as an orphan, refuses both delete
/// modes, and still lists with `--dry-run`.
#[cfg(unix)]
#[test]
fn a_side_by_side_home_counts_items_the_default_home_uses_and_refuses_to_delete_them()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(sandbox) = sandbox()? else {
        return spawn_sandboxed(
            "a_side_by_side_home_counts_items_the_default_home_uses_and_refuses_to_delete_them",
        );
    };
    let live = [
        ("lk_proj_live_00", "live-00"),
        ("lk_proj_live_01", "live-01"),
        ("lk_proj_live_02", "live-02"),
        ("lk_proj_live_03", "live-03"),
    ];
    drop(seed_store(&sandbox.default_home, &live)?);
    std::fs::write(
        sandbox.default_home.join(locket_platform::WRAPPED_MASTER_KEYS_FILE),
        r#"{"schema_version":1,"entries":{"lk_proj_live_03":{}}}"#,
    )?;

    let scratch = tempdir()?;
    let (keychain, context) = listed_context_at(&scratch, &sandbox.home, true);
    drop(seed_store(&sandbox.home, &live[..2])?);
    for (id, _) in &live[..2] {
        context.key_store.store_master_key(id, &[0x55; locket_crypto::KEY_LEN])?;
    }
    for (index, (id, _)) in live.iter().enumerate() {
        keychain.legacy.store_master_key(id, &[u8::try_from(index)?; locket_crypto::KEY_LEN])?;
    }
    keychain.legacy.store_master_key("lk_proj_orphan_a", &[9; locket_crypto::KEY_LEN])?;
    keychain.reset();
    let default_dir = sandbox.default_home.display().to_string();

    let (_, text) = run(&fresh(&context), &["doctor"])?;
    assert!(
        text.contains("locket_home_side_by_side") || text.contains("side_by_side=yes"),
        "{text}"
    );
    assert!(
        text.contains(
            "pass legacy_keychain_items: legacy=5 matching_current_vault=2 used_by_default_home=4 kept_unrelated=2 orphans=1 root_present=yes"
        ),
        "{text}"
    );
    assert!(text.contains(&format!("; 4 used by the default home ({default_dir})")), "{text}");
    assert!(text.contains("This side-by-side home deletes none"), "{text}");
    assert!(!text.contains("list or remove them"), "{text}");

    let (code, text) = run(
        &fresh(&context),
        &["doctor", "--prune-legacy-keychain", "--include-unrelated", "--dry-run"],
    )?;
    assert_eq!(code, 0, "{text}");
    assert!(
        text.contains(&format!("default_home: {default_dir} (store.db read-only)\n")),
        "{text}"
    );
    assert!(text.contains("master:lk_proj_live_00 name=live-00 current_vault=yes current_wrapped_key=yes old_store=n/a default_home=used by the default home (needs this item)\n"), "{text}");
    assert!(text.contains("master:lk_proj_live_02 name=live-02 current_vault=no current_wrapped_key=no old_store=n/a default_home=used by the default home (needs this item)\n"), "{text}");
    assert!(text.contains("master:lk_proj_live_03 name=live-03 current_vault=no current_wrapped_key=no old_store=n/a default_home=used by the default home (wrapped there)\n"), "{text}");
    assert!(text.contains("master:lk_proj_orphan_a name=- current_vault=no current_wrapped_key=no old_store=n/a default_home=no orphan\n"), "{text}");
    assert!(
        text.contains(
            "matching_current_vault=2 used_by_default_home=4 kept_unrelated=2 orphans=1\n"
        ),
        "{text}"
    );
    assert!(text.contains("note: 4 item(s) are used by the default home; this side-by-side home never deletes legacy items"), "{text}");
    assert!(text.contains("dry_run: yes (nothing deleted)"), "{text}");

    let (code, text) = run(&fresh(&context), &["doctor", "--prune-legacy-keychain", "--dry-run"])?;
    assert!(text.contains("dry_run=yes"), "{code}: {text}");

    let error = run_error(
        &confirming(&context, "delete 5 legacy items\n"),
        &["doctor", "--prune-legacy-keychain"],
    )?;
    assert_side_by_side_refusal(&error);
    assert!(error.contains(&sandbox.home.display().to_string()), "{error}");
    let error = run_error(
        &confirming(&context, "delete 5 legacy items\n"),
        &["doctor", "--prune-legacy-keychain", "--include-unrelated"],
    )?;
    assert_side_by_side_refusal(&error);

    assert_eq!(legacy_ids(&keychain)?.len(), 5, "a refused delete removed an item");
    assert_eq!(keychain.legacy.loads(), 0, "a legacy item was read");
    let wrapped = std::fs::read_to_string(
        sandbox.default_home.join(locket_platform::WRAPPED_MASTER_KEYS_FILE),
    )?;
    assert_eq!(wrapped, r#"{"schema_version":1,"entries":{"lk_proj_live_03":{}}}"#);
    Ok(())
}

#[cfg(unix)]
fn local_device(project_id: &str, id: &str, key: u8) -> crate::DeviceRecord {
    crate::DeviceRecord {
        id: id.to_owned(),
        project_id: project_id.to_owned(),
        member_id: None,
        name: id.to_owned(),
        label: id.to_owned(),
        signing_public_key: vec![key; 32],
        sealing_public_key: vec![key.wrapping_add(1); 32],
        fingerprint: crate::device_fingerprint_hex(&[key; 32], &[key.wrapping_add(1); 32]),
        safety_words: vec!["cedar".to_owned()],
        local: true,
        created_at: 10,
        last_seen_at: None,
        revoked_at: None,
    }
}

/// Seeds both homes with projects and active local devices.
#[cfg(unix)]
fn seed_devices(
    dir: &std::path::Path,
    devices: &[(&str, Option<(&str, u8)>)],
) -> Result<(), Box<dyn std::error::Error>> {
    let projects: Vec<(&str, &str)> = devices.iter().map(|(id, _)| (*id, *id)).collect();
    let store = seed_store(dir, &projects)?;
    for (project_id, device) in devices {
        if let Some((id, key)) = device {
            store.insert_device(&local_device(project_id, id, *key))?;
        }
    }
    Ok(())
}

/// Seeds the device fixture both device-identity tests share: one project
/// unchanged, one rebuilt, one only in the default home, one only here.
#[cfg(unix)]
fn seed_differing_devices(sandbox: &Sandbox) -> Result<(), Box<dyn std::error::Error>> {
    seed_devices(
        &sandbox.default_home,
        &[
            ("lk_proj_same", Some(("lk_dev_same", 1))),
            ("lk_proj_new", Some(("lk_dev_old", 2))),
            ("lk_proj_default_only", Some(("lk_dev_default", 3))),
            ("lk_proj_none", None),
        ],
    )?;
    seed_devices(
        &sandbox.home,
        &[
            ("lk_proj_same", Some(("lk_dev_same", 1))),
            ("lk_proj_new", Some(("lk_dev_new", 4))),
            ("lk_proj_default_only", None),
            ("lk_proj_here_only", Some(("lk_dev_here", 5))),
        ],
    )
}

/// The one `device_identity` check from a `doctor --json` report.
#[cfg(unix)]
fn device_identity_check(json: &str) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let report: serde_json::Value = serde_json::from_str(json)?;
    let checks: Vec<&serde_json::Value> = report["checks"]
        .as_array()
        .ok_or("checks")?
        .iter()
        .filter(|check| check["name"] == "device_identity")
        .collect();
    assert_eq!(checks.len(), 1, "{report}");
    Ok(checks[0].clone())
}

/// `doctor` in a side-by-side home summarises differing device identities in
/// one `info` check when no Team Sync is configured, and lists the
/// per-project ids and fingerprints only in `--json`.
#[cfg(unix)]
#[test]
fn a_side_by_side_home_summarises_differing_device_identities_in_one_check()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(sandbox) = sandbox()? else {
        return spawn_sandboxed(
            "a_side_by_side_home_summarises_differing_device_identities_in_one_check",
        );
    };
    seed_differing_devices(&sandbox)?;
    let scratch = tempdir()?;
    let (_keychain, context) = listed_context_at(&scratch, &sandbox.home, true);
    let fingerprint = |key: u8| crate::device_fingerprint_hex(&[key; 32], &[key + 1; 32]);

    let (_, text) = run(&fresh(&context), &["doctor"])?;
    let lines: Vec<&str> =
        text.lines().filter(|line| line.contains(" device_identity: ")).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].starts_with(
            "info device_identity: 3 of 4 project device identities differ from the default home, as expected after a side-by-side rebuild; no Team Sync is configured"
        ),
        "{text}"
    );
    assert!(!text.contains("lk_proj_"), "{text}");
    assert!(!text.contains("lk_dev_"), "{text}");

    let (_, json) = run(&fresh(&context), &["doctor", "--json"])?;
    let check = device_identity_check(&json)?;
    assert_eq!(check["status"], "info", "{check}");
    let items: Vec<&str> =
        check["items"].as_array().ok_or("items")?.iter().filter_map(|item| item.as_str()).collect();
    assert_eq!(items.len(), 3, "{check}");
    assert!(items[0].starts_with(&format!(
        "project lk_proj_default_only: device only in the default home (device_id=lk_dev_default fingerprint={}), none in this home;",
        fingerprint(3)
    )), "{check}");
    assert!(items[1].starts_with(&format!(
        "project lk_proj_here_only: device only in this home (device_id=lk_dev_here fingerprint={}), none in the default home;",
        fingerprint(5)
    )), "{check}");
    assert!(items[2].starts_with(&format!(
        "project lk_proj_new: device identity differs from the default home (this home: device_id=lk_dev_new fingerprint={}; default home: device_id=lk_dev_old fingerprint={});",
        fingerprint(4),
        fingerprint(2)
    )), "{check}");
    assert!(!json.contains("lk_proj_same") && !json.contains("lk_proj_none"), "{json}");
    Ok(())
}

/// With Team Sync configured in either home, the same summary is a warning:
/// other members see the rebuilt devices.
#[cfg(unix)]
#[test]
fn a_side_by_side_home_with_team_sync_warns_about_differing_device_identities()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(sandbox) = sandbox()? else {
        return spawn_sandboxed(
            "a_side_by_side_home_with_team_sync_warns_about_differing_device_identities",
        );
    };
    seed_differing_devices(&sandbox)?;
    let store = locket_store::Store::open(sandbox.default_home.join("store.db"))?;
    store.connection().execute(
        "INSERT INTO team_sync_credentials(project_id, ciphertext, nonce, updated_at) \
         VALUES ('lk_proj_new', x'00', zeroblob(24), 1)",
        [],
    )?;
    drop(store);
    let scratch = tempdir()?;
    let (_keychain, context) = listed_context_at(&scratch, &sandbox.home, true);

    let (_, text) = run(&fresh(&context), &["doctor"])?;
    let lines: Vec<&str> =
        text.lines().filter(|line| line.contains(" device_identity: ")).collect();
    assert_eq!(lines.len(), 1, "{text}");
    assert!(
        lines[0].starts_with(
            "warn device_identity: 3 of 4 project device identities differ from the default home; Team Sync is configured"
        ),
        "{text}"
    );
    Ok(())
}

#[cfg(unix)]
#[test]
fn a_side_by_side_home_with_the_same_device_identities_raises_no_device_warning()
-> Result<(), Box<dyn std::error::Error>> {
    let Some(sandbox) = sandbox()? else {
        return spawn_sandboxed(
            "a_side_by_side_home_with_the_same_device_identities_raises_no_device_warning",
        );
    };
    let devices = [("lk_proj_a", Some(("lk_dev_a", 1))), ("lk_proj_b", Some(("lk_dev_b", 7)))];
    seed_devices(&sandbox.default_home, &devices)?;
    seed_devices(&sandbox.home, &devices)?;
    let scratch = tempdir()?;
    let (_keychain, context) = listed_context_at(&scratch, &sandbox.home, true);

    let (_, text) = run(&fresh(&context), &["doctor"])?;
    assert!(
        text.contains("pass device_identity: 2 project device(s) match the default home (id and fingerprint)\n"),
        "{text}"
    );
    assert!(!text.contains("warn device_identity"), "{text}");
    Ok(())
}
