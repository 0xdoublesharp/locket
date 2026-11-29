//! Keychain access counters, `locket keychain migrate`, `unlock --all`, and the
//! doctor wrapping checks, all against counting mock keyrings.

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};

use locket_crypto::KeyBytes;
use locket_platform::WrappedMasterKeyStore;
use zeroize::Zeroizing;

use super::*;

/// Map-backed Keychain mock that counts loads independently of Locket's own
/// counters, and can refuse loads like a blocked Keychain dialog.
#[derive(Default)]
pub(super) struct CountingKeychain {
    pub(super) items: Mutex<BTreeMap<String, Zeroizing<KeyBytes>>>,
    loads: AtomicUsize,
    refuse: std::sync::atomic::AtomicBool,
}

impl CountingKeychain {
    pub(super) fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }

    fn reset(&self) {
        self.loads.store(0, Ordering::SeqCst);
    }

    fn refuse(&self, refuse: bool) {
        self.refuse.store(refuse, Ordering::SeqCst);
    }
}

impl MasterKeyStore for CountingKeychain {
    fn store_master_key(&self, id: &str, key: &KeyBytes) -> Result<(), PlatformError> {
        self.items
            .lock()
            .map_err(|_| PlatformError::MemoryPoisoned)?
            .insert(id.to_owned(), Zeroizing::new(*key));
        Ok(())
    }

    fn load_master_key(&self, id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        if self.refuse.load(Ordering::SeqCst) {
            return Err(PlatformError::KeyringInteractionRequired);
        }
        self.items
            .lock()
            .map_err(|_| PlatformError::MemoryPoisoned)?
            .get(id)
            .cloned()
            .ok_or(PlatformError::MasterKeyNotFound)
    }

    fn delete_master_key(&self, id: &str) -> Result<(), PlatformError> {
        self.items.lock().map_err(|_| PlatformError::MemoryPoisoned)?.remove(id);
        Ok(())
    }
}

pub(super) struct Keychain {
    pub(super) root: Arc<CountingKeychain>,
    pub(super) legacy: Arc<CountingKeychain>,
}

impl Keychain {
    pub(super) fn context(directory: &tempfile::TempDir) -> (Self, RuntimeContext) {
        let root = Arc::new(CountingKeychain::default());
        let legacy = Arc::new(CountingKeychain::default());
        let store = WrappedMasterKeyStore::new(
            directory.path().join(locket_platform::WRAPPED_MASTER_KEYS_FILE),
            Arc::clone(&root),
            Arc::clone(&legacy),
        );
        let context = test_context_with_key_store(directory, Arc::new(store));
        (Self { root, legacy }, context)
    }

    pub(super) fn reset(&self) {
        self.root.reset();
        self.legacy.reset();
    }
}

pub(super) fn run(
    context: &RuntimeContext,
    args: &[&str],
) -> Result<(u8, String), Box<dyn std::error::Error>> {
    let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?;
    let mut output = Vec::new();
    let code = run_with_context(cli, context, &mut output)?;
    Ok((code, String::from_utf8(output)?))
}

/// A fresh per-invocation key cache, like a new CLI process.
pub(super) fn fresh(context: &RuntimeContext) -> RuntimeContext {
    RuntimeContext {
        master_key_cache: crate::runtime::context::MasterKeyCache::new(),
        preissued_grants: crate::runtime::grant_pool::PreissuedGrants::default(),
        ..context.clone()
    }
}

pub(super) fn seed_legacy_vaults(
    context: &RuntimeContext,
    keychain: &Keychain,
    count: u8,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let store = crate::open_store(context)?;
    let mut ids = Vec::new();
    for index in 0..count {
        let id = format!("lk_proj_legacy_{index:02}");
        store.insert_project_if_absent(&id, &format!("legacy-{index:02}"), 1)?;
        keychain.legacy.store_master_key(&id, &[index; locket_crypto::KEY_LEN])?;
        ids.push(id);
    }
    Ok(ids)
}

#[test]
fn keychain_migrate_wraps_39_legacy_vaults_once_and_reruns_without_legacy_reads()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = Keychain::context(&directory);
    let ids = seed_legacy_vaults(&context, &keychain, 39)?;

    let (code, text) = run(&context, &["keychain", "migrate", "--json"])?;
    assert_eq!(code, 0, "{text}");
    let report: serde_json::Value = serde_json::from_str(&text)?;
    assert_eq!(report["keychain"]["root_creates"], 1, "{text}");
    assert_eq!(report["keychain"]["legacy_reads"], 39, "{text}");
    assert_eq!(report["keychain"]["migrated"], 39, "{text}");
    assert_eq!(report["keychain"]["agent"]["legacy_reads"], 0, "{text}");
    assert_eq!(report["summary"]["migrated"], 39, "{text}");
    assert_eq!(report["vaults"].as_array().map(Vec::len), Some(39));
    assert_eq!(keychain.legacy.loads(), 39, "each legacy item is read exactly once");

    // Idempotent: the rerun reads no Keychain item at all.
    keychain.reset();
    let (code, text) = run(&context, &["keychain", "migrate"])?;
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains("Keychain dialogs"), "nothing pending, no dialog notice: {text}");
    assert!(text.contains("summary: migrated=0 already_wrapped=39 missing_legacy=0 failed=0"));
    assert!(
        text.contains("keychain: reads=0 (root=0 legacy=0) migrated=0 cli=0 agent=0"),
        "{text}"
    );
    assert_eq!(keychain.legacy.loads() + keychain.root.loads(), 0);

    // Legacy items stay intact; every vault now loads from the wrapped file.
    for (index, id) in ids.iter().enumerate() {
        assert!(keychain.legacy.items.lock().map_err(|_| "poisoned")?.contains_key(id));
        let expected = u8::try_from(index)?;
        assert_eq!(*context.key_store.load_master_key(id)?, [expected; locket_crypto::KEY_LEN]);
    }
    assert_eq!(keychain.legacy.loads(), 0);
    Ok(())
}

#[test]
fn keychain_migrate_prints_the_dialog_budget_and_per_vault_outcomes()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = Keychain::context(&directory);
    seed_legacy_vaults(&context, &keychain, 2)?;
    crate::open_store(&context)?.insert_project_if_absent("lk_proj_keyless", "keyless", 1)?;
    // A passphrase-only vault has no Keychain item, so it adds no dialog.
    crate::open_store(&context)?.insert_project_if_absent("lk_proj_passphrase", "pass", 1)?;
    context.passphrase_store.store_master_key(
        "lk_proj_passphrase",
        &[9; locket_crypto::KEY_LEN],
        b"migrate fixture passphrase",
        crate::now_unix_nanos()?,
    )?;

    let (code, text) = run(&context, &["keychain", "migrate"])?;
    assert_eq!(code, 0, "{text}");
    // Three pending vaults, plus the root read before and again under the
    // lock while the wrapped file is empty.
    let notice = text.find("this will show up to 5 Keychain dialogs once; later unlocks need 1");
    let first_outcome = text.find("vault lk_proj_");
    assert!(notice.is_some() && notice < first_outcome, "{text}");
    assert!(text.contains("vault lk_proj_legacy_00 (legacy-00): migrated"), "{text}");
    assert!(text.contains("vault lk_proj_keyless (keyless): missing_legacy"), "{text}");
    assert!(text.contains("vault lk_proj_passphrase (pass): missing_legacy"), "{text}");
    assert!(text.contains("summary: migrated=2 already_wrapped=0 missing_legacy=2 failed=0"));
    // The new root is re-read once under the wrapped-key lock by the first
    // write into the empty file; the total stays within the dialog budget.
    assert!(
        text.contains("keychain: reads=3 (root=1 legacy=2) migrated=2 cli=3 agent=0"),
        "{text}"
    );

    // A refused legacy item fails that vault only and exits 1.
    crate::open_store(&context)?.insert_project_if_absent("lk_proj_refused", "refused", 1)?;
    keychain.legacy.store_master_key("lk_proj_refused", &[7; locket_crypto::KEY_LEN])?;
    keychain.legacy.refuse(true);
    let (code, text) = run(&context, &["keychain", "migrate"])?;
    assert_eq!(code, 1, "{text}");
    assert!(text.contains("vault lk_proj_refused (refused): failed"), "{text}");
    assert!(text.contains("already_wrapped=2"), "{text}");
    Ok(())
}

#[test]
fn keychain_migrate_notice_counts_both_reads_of_an_existing_root()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = Keychain::context(&directory);
    seed_legacy_vaults(&context, &keychain, 2)?;
    // Another binary already created the root; no key is wrapped yet.
    keychain.root.store_master_key(locket_platform::ROOT_KEK_ITEM, &[5; locket_crypto::KEY_LEN])?;
    keychain.reset();

    let (code, text) = run(&context, &["keychain", "migrate"])?;
    assert_eq!(code, 0, "{text}");
    // The root is read before the lock and again under it, so the notice
    // names every dialog the run can show.
    assert!(
        text.contains("this will show up to 4 Keychain dialogs once; later unlocks need 1"),
        "{text}"
    );
    assert!(
        text.contains("keychain: reads=4 (root=2 legacy=2) migrated=2 cli=4 agent=0"),
        "{text}"
    );
    assert_eq!(keychain.root.loads() + keychain.legacy.loads(), 4);
    Ok(())
}

#[test]
fn doctor_reports_legacy_only_vaults_next_to_master_key_wrapping()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = Keychain::context(&directory);
    let ids = seed_legacy_vaults(&context, &keychain, 3)?;
    // A passphrase-only vault has no Keychain item to migrate and is not counted.
    crate::open_store(&context)?.insert_project_if_absent("lk_proj_passphrase", "pass", 1)?;
    context.passphrase_store.store_master_key(
        "lk_proj_passphrase",
        &[9; locket_crypto::KEY_LEN],
        b"doctor fixture passphrase",
        crate::now_unix_nanos()?,
    )?;
    let (_, text) = run(&context, &["doctor"])?;
    assert!(text.contains("master_key_wrapping: 0 wrapped project keys"), "{text}");
    assert!(text.contains("legacy_only: 3 vault(s) not yet wrapped"), "{text}");

    context.key_store.load_master_key(&ids[0])?;
    let (_, text) = run(&context, &["doctor"])?;
    assert!(text.contains("master_key_wrapping: 1 wrapped project key(s)"), "{text}");
    assert!(text.contains("legacy_only: 2 vault(s)"), "{text}");

    run(&context, &["keychain", "migrate"])?;
    let (_, text) = run(&context, &["doctor"])?;
    assert!(text.contains("legacy_only: 0"), "{text}");
    Ok(())
}

#[test]
fn prune_dry_run_names_root_item_and_interactive_terminal_not_the_cwd_vault()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = Keychain::context(&directory);
    let project = init_project_in(&context, "coord-in")?;
    let doctor = |args: &[&str]| -> Result<(u8, String), Box<dyn std::error::Error>> {
        run(&fresh(&project), args)
    };

    // One wrapped entry, and the Keychain refuses every read (LOCKET_NO_PROMPT).
    keychain.root.refuse(true);
    keychain.legacy.refuse(true);
    let (_, text) = doctor(&["doctor", "--prune-legacy-keychain", "--dry-run"])?;
    assert!(
        text.contains("master_key_wrapping: verifying wrapped keys reads the root:local-v1 OS Keychain item, which needs approval in an interactive terminal"),
        "{text}"
    );
    assert!(text.contains("`locket doctor --prune-legacy-keychain --dry-run`"), "{text}");
    assert!(!text.contains("for vault"), "{text}");
    assert!(!text.contains("--project coord-in"), "{text}");

    // Zero wrapped entries: prune never reads the Keychain, and the best-effort
    // DOCTOR audit row no longer fails doctor with the cwd vault's unlock hint.
    fs::remove_file(directory.path().join(locket_platform::WRAPPED_MASTER_KEYS_FILE))?;
    let (_, text) = doctor(&["doctor", "--prune-legacy-keychain", "--dry-run"])?;
    assert!(text.contains("master_key_wrapping: dry_run=yes verified=0"), "{text}");
    assert!(!text.contains("for vault"), "{text}");
    Ok(())
}

#[cfg(unix)]
mod fixture_agent {
    use super::*;

    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    /// Runs an in-process agent sharing the CLI's key store, as `locket agent
    /// serve` shares the same Keychain and wrapped-key file.
    pub(super) struct FixtureAgent {
        stop: Option<tokio::sync::oneshot::Sender<()>>,
        server: Option<std::thread::JoinHandle<std::io::Result<()>>>,
    }

    impl FixtureAgent {
        pub(super) fn start(context: &RuntimeContext) -> Result<Self, Box<dyn std::error::Error>> {
            let listener = UnixListener::bind(crate::agent_socket_path(context))?;
            listener.set_nonblocking(true)?;
            let state = locket_agent::AgentSocketState::with_stores(
                "test",
                locket_agent::current_process_uid(),
                Arc::clone(&context.key_store),
                Arc::new(context.passphrase_store.clone()),
            )
            .with_canonical_store_path(context.store_path.clone());
            let (stop, mut shutdown) = tokio::sync::oneshot::channel::<()>();
            let server = std::thread::spawn(move || -> std::io::Result<()> {
                let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
                runtime.block_on(async {
                    let listener = tokio::net::UnixListener::from_std(listener)?;
                    loop {
                        tokio::select! {
                            _ = &mut shutdown => return Ok(()),
                            accepted = listener.accept() => {
                                let (stream, _) = accepted?;
                                let _ = tokio::time::timeout(
                                    Duration::from_secs(5),
                                    locket_agent::handle_connection(stream, state.clone()),
                                ).await?;
                            }
                        }
                    }
                })
            });
            Ok(Self { stop: Some(stop), server: Some(server) })
        }
    }

    impl Drop for FixtureAgent {
        fn drop(&mut self) {
            if let Some(stop) = self.stop.take() {
                let _ = stop.send(());
            }
            if let Some(server) = self.server.take() {
                let _ = server.join();
            }
        }
    }

    fn agent_context(
        directory: &tempfile::TempDir,
        vaults: usize,
    ) -> Result<(Keychain, RuntimeContext, Vec<String>), Box<dyn std::error::Error>> {
        let (keychain, context) = Keychain::context(directory);
        let mut ids = Vec::new();
        for index in 0..vaults {
            let project = init_project_in(&context, &format!("v{index}"))?;
            ids.push(crate::require_project(&project)?.config.project_id.into_string());
        }
        let context = RuntimeContext { agent_data_dir: Some(directory.path().into()), ..context };
        Ok((keychain, fresh(&context), ids))
    }

    #[test]
    fn batch_unlock_of_wrapped_vaults_reads_root_once_and_only_in_the_agent()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let (keychain, context, ids) = agent_context(&directory, 3)?;
        let _agent = FixtureAgent::start(&context)?;
        keychain.reset();

        let (_, text) =
            run(&context, &["unlock", "--project", "v0", "--project", "v1", "--project", "v2"])?;
        for index in 0..ids.len() {
            assert!(text.contains(&format!("vault v{index}: unlocked")), "{text}");
        }
        // Exactly one root read in total across both processes, all of it in the agent.
        assert_eq!(keychain.root.loads(), 1, "{text}");
        assert_eq!(keychain.legacy.loads(), 0, "{text}");
        assert!(
            text.ends_with("keychain: reads=1 (root=1 legacy=0) migrated=0 cli=0 agent=1\n"),
            "{text}"
        );

        // A single-vault unlock reports the agent's read the same way.
        keychain.reset();
        let (_, text) = run(&fresh(&context), &["unlock", "--project", "v0"])?;
        assert_eq!(keychain.root.loads(), 1);
        assert!(
            text.contains("keychain: reads=1 (root=1 legacy=0) migrated=0 cli=0 agent=1"),
            "{text}"
        );
        Ok(())
    }

    #[test]
    fn unlock_all_sends_ten_vaults_in_one_request_with_one_combined_report()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        let (keychain, context, ids) = agent_context(&directory, 10)?;
        // A vault with no profile cannot be unlocked; it is reported, not dropped.
        crate::open_store(&context)?.insert_project_if_absent("lk_proj_orphan", "orphan", 1)?;
        let _agent = FixtureAgent::start(&context)?;
        keychain.reset();

        let (_, text) = run(&context, &["unlock", "--all", "--ttl", "600"])?;
        let endpoint = crate::agent_socket_path(&context);
        for (index, id) in ids.iter().enumerate() {
            assert!(text.contains(&format!("vault v{index}: unlocked")), "{text}");
            assert!(!text.contains(&format!("vault {id}:")), "names, not ids: {text}");
            let status = crate::commands::agent::request_project_status_snapshot(&endpoint, id)?;
            assert_eq!(status["lock_state"], "unlocked", "{id}");
        }
        assert!(text.contains("vault orphan: skipped ("), "{text}");
        assert!(text.contains("unlocked: 10\nskipped: 1\n"), "{text}");
        assert_eq!(text.matches("keychain:").count(), 1, "{text}");
        assert!(
            text.ends_with("keychain: reads=1 (root=1 legacy=0) migrated=0 cli=0 agent=1\n"),
            "{text}"
        );
        assert_eq!(keychain.root.loads(), 1, "{text}");
        assert_eq!(keychain.legacy.loads(), 0, "{text}");

        // Explicit selections keep the eight-vault limit.
        let many: Vec<String> =
            (0..9).flat_map(|i| ["--project".to_owned(), format!("v{i}")]).collect();
        let args: Vec<&str> =
            std::iter::once("unlock").chain(many.iter().map(String::as_str)).collect();
        assert!(run(&context, &args).is_err());
        assert!(Cli::try_parse_from(["locket", "unlock", "--all", "--project", "v0"]).is_err());
        Ok(())
    }

    #[test]
    fn unlock_all_migrates_legacy_vaults_and_reports_them() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempdir()?;
        let (keychain, context, ids) = agent_context(&directory, 2)?;
        // Make v1 legacy-only: move its key from the wrapped file to a legacy item.
        let key = context.key_store.load_master_key(&ids[1])?;
        context.key_store.delete_master_key(&ids[1])?;
        keychain.legacy.store_master_key(&ids[1], &key)?;
        let _agent = FixtureAgent::start(&context)?;
        keychain.reset();

        let (_, text) = run(&context, &["unlock", "--all"])?;
        assert!(
            text.ends_with("keychain: reads=2 (root=1 legacy=1) migrated=1 cli=0 agent=2\n"),
            "{text}"
        );
        keychain.reset();
        let (_, text) = run(&fresh(&context), &["unlock", "--all"])?;
        assert!(
            text.ends_with("keychain: reads=1 (root=1 legacy=0) migrated=0 cli=0 agent=1\n"),
            "{text}"
        );
        assert_eq!(keychain.legacy.loads(), 0);
        Ok(())
    }
}

/// Commands that rewrite wrapped keys or Keychain items refuse while an agent
/// from another version runs, and unlock explains an older agent's answers.
#[cfg(unix)]
mod older_agent {
    use super::*;

    use super::super::agent_fixture::{OLD_AGENT_VERSION, RESTART_HINT, ScriptedAgent};
    use locket_agent::{ErrorEnvelope, ResponseEnvelope, SuccessEnvelope};

    /// A store with three legacy-only vaults whose context talks to an agent
    /// directory that starts out empty (no agent running).
    struct Legacy {
        directory: tempfile::TempDir,
        _agent_dir: tempfile::TempDir,
        keychain: Keychain,
        context: RuntimeContext,
    }

    impl Legacy {
        fn new() -> Result<Self, Box<dyn std::error::Error>> {
            let directory = tempdir()?;
            let (keychain, context) = Keychain::context(&directory);
            seed_legacy_vaults(&context, &keychain, 3)?;
            let agent_dir = short_agent_dir()?;
            let context =
                RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..context };
            Ok(Self { directory, _agent_dir: agent_dir, keychain, context })
        }

        fn wrapped_file(&self) -> std::path::PathBuf {
            self.directory.path().join(locket_platform::WRAPPED_MASTER_KEYS_FILE)
        }

        fn item_counts(&self) -> Result<(usize, usize), Box<dyn std::error::Error>> {
            let count = |keychain: &CountingKeychain| {
                keychain.items.lock().map(|items| items.len()).map_err(|_| "poisoned keychain")
            };
            Ok((count(&self.keychain.root)?, count(&self.keychain.legacy)?))
        }
    }

    /// Short socket path: macOS limits Unix socket paths to about 104 bytes.
    fn short_agent_dir() -> Result<tempfile::TempDir, Box<dyn std::error::Error>> {
        Ok(tempfile::Builder::new().prefix("a").rand_bytes(4).tempdir()?)
    }

    fn status(version: Option<&str>) -> serde_json::Value {
        let mut status = serde_json::json!({ "lock_state": "locked" });
        if let Some(version) = version {
            status["agent_version"] = version.into();
        }
        status
    }

    fn refusing_writes() -> ResponseEnvelope {
        ResponseEnvelope::Error(ErrorEnvelope::new("x", "AccessDenied", "scripted agent", false))
    }

    /// Runs one command and keeps its output even when it fails.
    fn run_capturing(
        context: &RuntimeContext,
        args: &[&str],
    ) -> Result<(Result<u8, String>, String), Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?;
        let mut output = Vec::new();
        let result = run_with_context(cli, context, &mut output).map_err(|error| error.to_string());
        Ok((result, String::from_utf8(output)?))
    }

    #[test]
    fn keychain_migrate_refuses_an_older_or_unversioned_agent_and_writes_nothing()
    -> Result<(), Box<dyn std::error::Error>> {
        for version in [Some(OLD_AGENT_VERSION), None] {
            let legacy = Legacy::new()?;
            let agent =
                ScriptedAgent::status_then(&legacy.context, status(version), refusing_writes())?;
            for args in [&["keychain", "migrate"][..], &["migrate", "--fleet"][..]] {
                let (result, output) = run_capturing(&fresh(&legacy.context), args)?;
                let error = result.err().ok_or("older agent was accepted")?;
                assert!(error.contains(RESTART_HINT), "{args:?}: {error}");
                assert!(error.contains(version.unwrap_or("an unknown version")), "{error}");
                assert!(!output.contains("== step 1/5"), "{output}");
            }
            assert!(agent.only_status_requests(), "{:?}", agent.methods());
            assert!(!legacy.wrapped_file().exists());
            assert_eq!(legacy.item_counts()?, (0, 3));
            assert_eq!(legacy.keychain.root.loads() + legacy.keychain.legacy.loads(), 0);
        }
        Ok(())
    }

    #[test]
    fn keychain_writes_refuse_an_agent_endpoint_that_does_not_answer()
    -> Result<(), Box<dyn std::error::Error>> {
        let legacy = Legacy::new()?;
        let agent = super::super::agent_fixture::SilentAgent::start(&legacy.context)?;
        for args in [
            &["keychain", "migrate"][..],
            &["migrate", "--fleet"][..],
            &["doctor", "--prune-legacy-keychain"][..],
        ] {
            let (result, output) = run_capturing(&fresh(&legacy.context), args)?;
            let error = result.err().ok_or("silent agent was ignored")?;
            assert!(error.contains(RESTART_HINT), "{args:?}: {error}");
            assert!(!output.contains("== step 1/5"), "{output}");
        }
        drop(agent);
        assert!(!legacy.wrapped_file().exists());
        assert_eq!(legacy.item_counts()?, (0, 3));
        assert_eq!(legacy.keychain.root.loads() + legacy.keychain.legacy.loads(), 0);
        Ok(())
    }

    #[test]
    fn keychain_migrate_proceeds_with_no_agent_or_a_matching_agent()
    -> Result<(), Box<dyn std::error::Error>> {
        // No agent: the socket path does not exist.
        let legacy = Legacy::new()?;
        let (code, text) = run(&fresh(&legacy.context), &["keychain", "migrate"])?;
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("summary: migrated=3 "), "{text}");
        assert_eq!(legacy.item_counts()?, (1, 3));
        let legacy = Legacy::new()?;
        let (_, output) = run_capturing(&fresh(&legacy.context), &["migrate", "--fleet"])?;
        assert!(output.contains("== step 1/5: locket keychain migrate\n"), "{output}");
        assert!(output.contains("summary: migrated=3 "), "{output}");

        let legacy = Legacy::new()?;
        let _agent = ScriptedAgent::status_then(
            &legacy.context,
            status(Some(env!("CARGO_PKG_VERSION"))),
            refusing_writes(),
        )?;
        let (code, text) = run(&fresh(&legacy.context), &["keychain", "migrate"])?;
        assert_eq!(code, 0, "{text}");
        assert!(text.contains("summary: migrated=3 "), "{text}");

        // `migrate --fleet` starts its first step; the scripted agent then
        // refuses the unlock, which stops the session at step 2.
        let legacy = Legacy::new()?;
        let _agent = ScriptedAgent::status_then(
            &legacy.context,
            status(Some(env!("CARGO_PKG_VERSION"))),
            refusing_writes(),
        )?;
        let (_, output) = run_capturing(&fresh(&legacy.context), &["migrate", "--fleet"])?;
        assert!(output.contains("== step 1/5: locket keychain migrate\n"), "{output}");
        assert!(output.contains("summary: migrated=3 "), "{output}");
        assert!(legacy.wrapped_file().exists());
        Ok(())
    }

    #[test]
    fn prune_refuses_an_older_agent_but_its_dry_run_and_a_matching_agent_proceed()
    -> Result<(), Box<dyn std::error::Error>> {
        let legacy = Legacy::new()?;
        run(&fresh(&legacy.context), &["keychain", "migrate"])?;
        assert_eq!(legacy.item_counts()?, (1, 3));

        let older = ScriptedAgent::status_then(
            &legacy.context,
            status(Some(OLD_AGENT_VERSION)),
            refusing_writes(),
        )?;
        let (result, _) =
            run_capturing(&fresh(&legacy.context), &["doctor", "--prune-legacy-keychain"])?;
        let error = result.err().ok_or("older agent was accepted")?;
        assert!(error.contains(RESTART_HINT), "{error}");
        assert_eq!(legacy.item_counts()?, (1, 3));
        // A dry run deletes nothing, so it still reports.
        let (_, text) =
            run(&fresh(&legacy.context), &["doctor", "--prune-legacy-keychain", "--dry-run"])?;
        assert!(text.contains("master_key_wrapping: dry_run=yes verified=3"), "{text}");
        assert_eq!(legacy.item_counts()?, (1, 3));
        drop(older);

        let _current = ScriptedAgent::status_then(
            &legacy.context,
            status(Some(env!("CARGO_PKG_VERSION"))),
            refusing_writes(),
        )?;
        run(&fresh(&legacy.context), &["doctor", "--prune-legacy-keychain"])?;
        assert_eq!(legacy.item_counts()?, (1, 0));

        // No agent running: prune proceeds.
        let legacy = Legacy::new()?;
        run(&fresh(&legacy.context), &["keychain", "migrate"])?;
        run(&fresh(&legacy.context), &["doctor", "--prune-legacy-keychain"])?;
        assert_eq!(legacy.item_counts()?, (1, 0));
        Ok(())
    }

    #[test]
    fn include_unrelated_prune_refuses_an_older_agent_before_listing_anything()
    -> Result<(), Box<dyn std::error::Error>> {
        let legacy = Legacy::new()?;
        let _older = ScriptedAgent::status_then(
            &legacy.context,
            status(Some(OLD_AGENT_VERSION)),
            refusing_writes(),
        )?;
        let (result, output) = run_capturing(
            &fresh(&legacy.context),
            &["doctor", "--prune-legacy-keychain", "--include-unrelated"],
        )?;
        let error = result.err().ok_or("older agent was accepted")?;
        assert!(error.contains(RESTART_HINT), "{error}");
        assert!(output.is_empty(), "{output}");
        assert_eq!(legacy.item_counts()?, (0, 3));
        Ok(())
    }

    /// Two initialized vaults (`v0`, `v1`) and an agent directory.
    fn vaults()
    -> Result<(tempfile::TempDir, tempfile::TempDir, RuntimeContext), Box<dyn std::error::Error>>
    {
        let directory = tempdir()?;
        let (_keychain, context) = Keychain::context(&directory);
        init_project_in(&context, "v0")?;
        init_project_in(&context, "v1")?;
        let agent_dir = short_agent_dir()?;
        let context = RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..context };
        Ok((directory, agent_dir, fresh(&context)))
    }

    #[test]
    fn unlock_all_against_an_older_agent_says_to_restart_it()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, _agent_dir, context) = vaults()?;
        // A 0.3.20 agent ignores `all` and applies the explicit batch limit.
        let _agent = ScriptedAgent::status_then(
            &context,
            status(Some(OLD_AGENT_VERSION)),
            ResponseEnvelope::Error(ErrorEnvelope::new(
                "x",
                "MetadataInvalid",
                "unlock batch requires 1 to 8 vaults",
                false,
            )),
        )?;
        let (result, _) = run_capturing(&context, &["unlock", "--all"])?;
        let error = result.err().ok_or("unlock --all succeeded")?;
        assert!(error.contains(RESTART_HINT), "{error}");
        assert!(!error.contains("1 to 8 vaults"), "{error}");
        Ok(())
    }

    #[test]
    fn unlock_reports_agent_counts_unknown_when_the_agent_omits_them()
    -> Result<(), Box<dyn std::error::Error>> {
        let (_directory, _agent_dir, context) = vaults()?;
        let _agent = ScriptedAgent::status_then(
            &context,
            status(Some(OLD_AGENT_VERSION)),
            ResponseEnvelope::Success(SuccessEnvelope::new("x", serde_json::json!({}))),
        )?;
        let unknown = "cli=0 agent=unknown (restart the agent to see Keychain counts)\n";
        for args in [
            &["unlock", "--project", "v0"][..],
            &["unlock", "--project", "v0", "--project", "v1"][..],
            &["unlock", "--all"][..],
        ] {
            let (code, text) = run(&fresh(&context), args)?;
            assert_eq!(code, 0, "{args:?}: {text}");
            assert!(text.ends_with(unknown), "{args:?}: {text}");
            assert!(!text.contains("agent=0"), "{args:?}: {text}");
        }
        Ok(())
    }
}

#[test]
fn recover_without_the_root_wrapping_key_stops_before_touching_wrapped_entries()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = Keychain::context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "init",
            "--recovery-code",
            "--no-device",
            "--no-passkey",
            "--name",
            "app",
        ])?,
        &context,
        &mut output,
    )?;
    let code = recovery_code_from_output(&String::from_utf8(output)?)?.to_owned();
    context.key_store.store_master_key("lk_proj_other", &[4; locket_crypto::KEY_LEN])?;
    keychain.root.delete_master_key(locket_platform::ROOT_KEK_ITEM)?;
    let wrapped_path = directory.path().join(locket_platform::WRAPPED_MASTER_KEYS_FILE);
    let before = fs::read(&wrapped_path)?;

    let recovering = context_with_recovery_code(&fresh(&context), &format!("{code}\n"));
    let result = run_with_context(
        Cli::try_parse_from(["locket", "recover", "--force"])?,
        &recovering,
        &mut Vec::new(),
    );
    assert!(
        matches!(result, Err(crate::CliError::Platform(PlatformError::RootWrappingKeyMissing))),
        "{result:?}"
    );
    assert_eq!(fs::read(&wrapped_path)?, before, "recover changed the wrapped key file");
    Ok(())
}

#[test]
fn doctor_prune_keeps_the_legacy_item_of_a_vault_rebuilt_under_its_project_id()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = Keychain::context(&directory);
    let ids = seed_legacy_vaults(&context, &keychain, 2)?;
    run(&context, &["keychain", "migrate"])?;
    // The first vault is rebuilt with a new key under the same project id;
    // its legacy item is now an older store's only copy.
    context.key_store.store_master_key(&ids[0], &[0x77; locket_crypto::KEY_LEN])?;

    for args in [
        &["doctor", "--prune-legacy-keychain", "--dry-run"][..],
        &["doctor", "--prune-legacy-keychain"],
    ] {
        let (_, text) = run(&fresh(&context), args)?;
        let expected = format!("kept_unrelated_legacy=1 kept_projects=[{}]", ids[0]);
        assert!(text.contains(&expected), "{text}");
    }
    let legacy = keychain.legacy.items.lock().map_err(|_| "poisoned")?;
    let reference = legacy.get(&ids[0]).map(|key| **key);
    let migrated_kept = legacy.contains_key(&ids[1]);
    drop(legacy);
    assert_eq!(reference, Some([0; locket_crypto::KEY_LEN]));
    assert!(!migrated_kept, "the migrated vault's legacy item is pruned");
    Ok(())
}
