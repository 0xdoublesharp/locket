//! End-to-end tests for agent-first `import` and `profile create`.
//!
//! A fixture agent holds the vault unlocked while the CLI's keyring refuses
//! every non-interactive read and counts the attempts. Agent-routed commands
//! must succeed with zero keyring reads.
#![cfg(unix)]
#[allow(unused_imports)]
use super::*;

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::CliError;

/// Keyring double that counts reads and can refuse them like a locked macOS
/// keychain under `LOCKET_NO_PROMPT=1`.
#[derive(Default)]
struct RefusingKeyStore {
    keys: MemoryMasterKeyStore,
    refuse: AtomicBool,
    loads: AtomicUsize,
}

impl RefusingKeyStore {
    fn start_refusing(&self) {
        self.refuse.store(true, Ordering::SeqCst);
        self.loads.store(0, Ordering::SeqCst);
    }

    fn loads(&self) -> usize {
        self.loads.load(Ordering::SeqCst)
    }
}

impl MasterKeyStore for RefusingKeyStore {
    fn store_master_key(
        &self,
        project_id: &str,
        key: &locket_crypto::KeyBytes,
    ) -> Result<(), PlatformError> {
        self.keys.store_master_key(project_id, key)
    }

    fn load_master_key(
        &self,
        project_id: &str,
    ) -> Result<zeroize::Zeroizing<locket_crypto::KeyBytes>, PlatformError> {
        self.loads.fetch_add(1, Ordering::SeqCst);
        if self.refuse.load(Ordering::SeqCst) {
            return Err(PlatformError::KeyringInteractionRequired);
        }
        self.keys.load_master_key(project_id)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), PlatformError> {
        self.keys.delete_master_key(project_id)
    }
}

/// In-process agent bound to the test context's socket.
struct FixtureAgent {
    shutdown: Arc<tokio::sync::Notify>,
    handle: std::thread::JoinHandle<Result<(), String>>,
}

impl FixtureAgent {
    fn start(context: &RuntimeContext) -> Result<Self, Box<dyn std::error::Error>> {
        let config = locket_agent::AgentSocketConfig::new(
            crate::agent_socket_path(context),
            "test-agent".to_owned(),
        );
        let state = locket_agent::AgentSocketState::with_stores(
            "test-agent",
            locket_agent::current_process_uid(),
            context.key_store.clone(),
            Arc::new(context.passphrase_store.clone()),
        )
        .with_canonical_store_path(context.store_path.clone());
        let shutdown = Arc::new(tokio::sync::Notify::new());
        let shutdown_signal = shutdown.clone();
        let (ready_sender, ready_receiver) =
            std::sync::mpsc::channel::<Result<(), locket_agent::SocketServerError>>();
        let handle = std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .map_err(|error| error.to_string())?;
            runtime.block_on(async move {
                let listener = match locket_agent::bind_socket_listener(&config) {
                    Ok(listener) => {
                        let _ignored = ready_sender.send(Ok(()));
                        listener
                    }
                    Err(error) => {
                        let _ignored = ready_sender.send(Err(error));
                        return Ok(());
                    }
                };
                loop {
                    tokio::select! {
                        () = shutdown_signal.notified() => return Ok(()),
                        accepted = listener.accept() => {
                            let (stream, _addr) = accepted.map_err(|error| error.to_string())?;
                            let connection_state = state.clone();
                            tokio::spawn(async move {
                                let _outcome =
                                    locket_agent::handle_connection(stream, connection_state).await;
                            });
                        }
                    }
                }
            })
        });
        ready_receiver.recv()??;
        Ok(Self { shutdown, handle })
    }

    fn unlock(context: &RuntimeContext) -> Result<(), Box<dyn std::error::Error>> {
        let resolved = crate::require_project(context)?;
        Self::unlock_vault(context, resolved.config.project_id.as_str())
    }

    fn unlock_vault(
        context: &RuntimeContext,
        project_id: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let payload = serde_json::json!({
            "project_id": project_id,
            "passphrase": serde_json::Value::Null,
            "ttl_seconds": 120_u64,
            "method": locket_agent::UnlockMethod::OsKeychain,
        });
        let _: serde_json::Value = crate::commands::exec::run::agent_invoke(
            context,
            locket_agent::AgentMethod::Unlock,
            &payload,
            "unlock for agent-first test",
        )?;
        Ok(())
    }

    fn stop(self) -> Result<(), Box<dyn std::error::Error>> {
        self.shutdown.notify_waiters();
        self.handle.join().map_err(|_| "agent thread panicked")??;
        Ok(())
    }
}

struct Fixture {
    project: tempfile::TempDir,
    _agent_dir: tempfile::TempDir,
    keys: Arc<RefusingKeyStore>,
    /// Context without an agent directory: the local keychain path.
    local: RuntimeContext,
    /// Fresh context (empty master-key cache) that talks to the agent.
    agent_context: RuntimeContext,
}

const PRODUCTION_ENV: &str = "API_TOKEN=agent-first-token-fixture\nDB_URL=agent-first-db-fixture\n";

fn run(context: &RuntimeContext, args: &[&str]) -> Result<(u8, String), CliError> {
    let mut output = Vec::new();
    let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))
        .map_err(|error| crate::invalid_reference_error(error.to_string()))?;
    let code = run_with_context(cli, context, &mut output)?;
    Ok((code, String::from_utf8_lossy(&output).into_owned()))
}

/// Initializes a project with `dev` and `prod` profiles and writes
/// `.env.production`, all with the keyring still answering.
fn fixture() -> Result<Fixture, Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let project = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let local = test_context_with_key_store(&project, keys.clone());
    run(&local, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
    run(&local, &["profile", "create", "prod"])?;
    fs::write(project.path().join(".env.production"), PRODUCTION_ENV)?;
    // Short socket path: macOS limits Unix socket paths to about 104 bytes.
    let agent_dir = tempfile::Builder::new().prefix("a").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let agent_context = RuntimeContext {
        agent_data_dir: Some(agent_dir.path().into()),
        ..test_context_with_key_store(&project, keys.clone())
    };
    Ok(Fixture { project, _agent_dir: agent_dir, keys, local, agent_context })
}

fn profile_secret_names(
    context: &RuntimeContext,
    profile: &str,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let store = crate::open_store(context)?;
    let project_id = crate::require_project(context)?.config.project_id;
    let profile =
        store.get_profile_by_name(project_id.as_str(), profile)?.ok_or("profile missing")?;
    let mut names: Vec<String> = store
        .list_active_secrets_by_profile(project_id.as_str(), &profile.id)?
        .into_iter()
        .map(|secret| secret.name)
        .collect();
    names.sort();
    Ok(names)
}

fn env_archive_rows(
    context: &RuntimeContext,
) -> Result<Vec<serde_json::Value>, Box<dyn std::error::Error>> {
    let store = locket_store::Store::open(&context.store_path)?;
    let mut statement = store.connection().prepare(
        "SELECT metadata_json FROM audit_log WHERE action = 'ENV_ARCHIVE' ORDER BY sequence",
    )?;
    let rows =
        statement.query_map([], |row| row.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(rows.iter().map(|row| serde_json::from_str(row)).collect::<Result<_, _>>()?)
}

fn archived_files(directory: &Path) -> Result<usize, Box<dyn std::error::Error>> {
    if !directory.exists() {
        return Ok(0);
    }
    Ok(fs::read_dir(directory)?.count())
}

#[test]
fn agent_unlocked_import_into_named_profile_never_reads_the_keychain()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();

    let preview = run(
        &fixture.agent_context,
        &[
            "import",
            ".env.production",
            "--profile",
            "prod",
            "--only",
            "API_TOKEN",
            "--dry-run",
            "--json",
        ],
    );
    let result =
        run(&fixture.agent_context, &["import", ".env.production", "--profile", "prod", "--keep"]);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, output) = preview?;
    assert_eq!(code, 0, "{output}");
    let preview: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(preview["dry_run"], true);
    assert_eq!(preview["imported_names"], serde_json::json!(["API_TOKEN"]));
    assert_eq!(preview["filtered_out_names"], serde_json::json!(["DB_URL"]));
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(loads, 0, "agent-routed import must not read the keychain");
    assert_eq!(profile_secret_names(&fixture.local, "prod")?, ["API_TOKEN", "DB_URL"]);
    assert_eq!(profile_secret_names(&fixture.local, "dev")?, Vec::<String>::new());
    assert!(!output.contains("agent-first-token-fixture"));
    Ok(())
}

#[test]
fn agent_routed_archive_if_matching_archives_and_audits_like_the_local_path()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let source = fixture.project.path().join(".env.production");
    let backups = fixture.project.path().join("backups");
    let archive_args = [
        "import",
        ".env.production",
        "--profile",
        "prod",
        "--archive",
        "backups",
        "--archive-if-matching",
    ];
    // Seed the values, then archive once through the local keychain path.
    run(&fixture.local, &["import", ".env.production", "--profile", "prod", "--keep"])?;
    let (code, output) = run(&fixture.local, &archive_args)?;
    assert_eq!(code, 0, "{output}");
    assert!(!source.exists());
    let local_rows = env_archive_rows(&fixture.local)?;
    assert_eq!(local_rows.len(), 1);

    fs::write(&source, PRODUCTION_ENV)?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();
    let result = run(&fixture.agent_context, &archive_args);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(loads, 0, "agent-routed archive must not read the keychain");
    assert!(output.contains("verified_matching: 2\n"), "{output}");
    assert!(output.contains("delete_env: archived\n"), "{output}");
    assert!(!source.exists());
    assert_eq!(archived_files(&backups)?, 2);

    let rows = env_archive_rows(&fixture.local)?;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[1], local_rows[0], "agent-written ENV_ARCHIVE row differs from local");
    assert_eq!(rows[1]["source_file"], ".env.production");
    assert_eq!(rows[1]["profile_name"], "prod");
    assert_eq!(rows[1]["verified_policy"], serde_json::Value::Null);
    assert_eq!(rows[1]["archive_without_verify"], false);
    Ok(())
}

#[test]
fn agent_routed_archive_if_matching_keeps_a_mismatched_file()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let source = fixture.project.path().join(".env.production");
    let backups = fixture.project.path().join("backups");
    run(&fixture.local, &["import", ".env.production", "--profile", "prod", "--keep"])?;
    let changed = "API_TOKEN=agent-first-token-fixture\nDB_URL=agent-first-db-changed\n";
    fs::write(&source, changed)?;

    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();
    let result = run(
        &fixture.agent_context,
        &[
            "import",
            ".env.production",
            "--profile",
            "prod",
            "--archive",
            "backups",
            "--archive-if-matching",
        ],
    );
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(loads, 0);
    assert!(output.contains("mismatched_names: DB_URL\n"), "{output}");
    assert!(output.contains("delete_env: kept\n"), "{output}");
    assert_eq!(fs::read_to_string(&source)?, changed);
    assert_eq!(archived_files(&backups)?, 0);
    assert_eq!(env_archive_rows(&fixture.local)?, Vec::<serde_json::Value>::new());
    assert!(!output.contains("agent-first-db"));
    Ok(())
}

#[test]
fn agent_locked_vault_falls_back_to_the_keychain_with_a_typed_unlock_error()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    fixture.keys.start_refusing();

    let result =
        run(&fixture.agent_context, &["import", ".env.production", "--profile", "prod", "--keep"]);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let Err(error) = result else {
        return Err("a locked vault with a refusing keychain must fail".into());
    };
    assert!(
        matches!(
            error,
            CliError::UnlockRequired {
                cause: crate::runtime::error::UnlockRequiredCause::KeychainInteraction,
                ..
            }
        ),
        "{error:?}"
    );
    assert!(error.is_keychain_interaction_required());
    assert_eq!(error.locket_kind(), Some(locket_core::LocketError::UnlockRequired));
    assert_eq!(error.exit_code(), locket_core::LocketError::UnlockRequired.exit_code());
    assert!(loads > 0, "the locked agent path must fall back to the keychain");
    assert_eq!(profile_secret_names(&fixture.local, "prod")?, Vec::<String>::new());
    let json = crate::commands::discovery::error_json(&error);
    assert_eq!(json["error"]["code"], "UnlockRequired");
    Ok(())
}

#[test]
fn agent_unlocked_profile_create_never_reads_the_keychain() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = fixture()?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();

    let result = run(&fixture.agent_context, &["profile", "create", "staging"]);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert!(output.starts_with("created profile staging ("), "{output}");
    assert_eq!(loads, 0, "agent-routed profile create must not read the keychain");

    let store = crate::open_store(&fixture.local)?;
    let project_id = crate::require_project(&fixture.local)?.config.project_id;
    let staging = store
        .get_profile_by_name(project_id.as_str(), "staging")?
        .ok_or("staging profile missing")?;
    for purpose in
        [locket_crypto::KeyPurpose::ProfileSecret, locket_crypto::KeyPurpose::ProfileFingerprint]
    {
        assert!(
            store
                .get_key_by_scope(project_id.as_str(), Some(&staging.id), purpose.as_str())?
                .is_some(),
            "missing {purpose:?} key"
        );
    }
    Ok(())
}

#[test]
fn agent_locked_profile_create_fails_typed_without_an_orphan_profile()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    fixture.keys.start_refusing();

    let result = run(&fixture.agent_context, &["profile", "create", "staging"]);
    agent.stop()?;
    let Err(error) = result else {
        return Err("a locked vault with a refusing keychain must fail".into());
    };
    assert!(error.is_keychain_interaction_required(), "{error:?}");
    let store = crate::open_store(&fixture.local)?;
    let project_id = crate::require_project(&fixture.local)?.config.project_id;
    assert!(store.get_profile_by_name(project_id.as_str(), "staging")?.is_none());
    Ok(())
}

#[test]
fn agent_unlocked_profile_create_repairs_a_keyless_orphan_without_the_keychain()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let project_id = crate::require_project(&fixture.local)?.config.project_id;
    let orphan = locket_core::ProfileId::generate()?;
    let store = crate::open_store(&fixture.local)?;
    assert!(store.insert_profile_if_absent(
        orphan.as_str(),
        project_id.as_str(),
        "staging",
        false,
        1
    )?);
    drop(store);

    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();
    let result = run(&fixture.agent_context, &["profile", "create", "staging"]);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(output, format!("repaired profile keys for staging ({orphan})\n"));
    assert_eq!(loads, 0, "agent-routed orphan repair must not read the keychain");
    let store = crate::open_store(&fixture.local)?;
    for purpose in
        [locket_crypto::KeyPurpose::ProfileSecret, locket_crypto::KeyPurpose::ProfileFingerprint]
    {
        assert!(
            store
                .get_key_by_scope(project_id.as_str(), Some(orphan.as_str()), purpose.as_str())?
                .is_some(),
            "missing {purpose:?} key"
        );
    }
    Ok(())
}

#[test]
fn agent_unlocked_import_of_a_malformed_file_keeps_line_diagnostics()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    fs::write(
        fixture.project.path().join(".env.production"),
        "API_TOKEN=ok\nnot a valid line\nDB_URL='unterminated\n",
    )?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();
    let result =
        run(&fixture.agent_context, &["import", ".env.production", "--profile", "prod", "--keep"]);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let Err(error) = result else {
        return Err("a malformed file must fail".into());
    };
    assert_eq!(error.locket_kind(), Some(locket_core::LocketError::MetadataInvalid));
    assert_eq!(
        error.to_string(),
        "line 2: expected a name and '='; line 3: unterminated quoted value"
    );
    assert_eq!(loads, 0);
    assert_eq!(profile_secret_names(&fixture.local, "prod")?, Vec::<String>::new());
    Ok(())
}

const LINKED_VALUE: &str = "agent-first-linked-fixture";

/// Stores `@shared/GLOBAL_TOKEN`, links it as `API_TOKEN` in `dev`, and writes
/// `.env` for `dev`. Returns the Global Vault project id.
fn link_api_token(fixture: &Fixture, env: &str) -> Result<String, Box<dyn std::error::Error>> {
    let writer = RuntimeContext {
        secret_value_reader: Arc::new(StaticSecretValueReader::new(LINKED_VALUE)),
        ..fixture.local.clone()
    };
    for (context, args) in [
        (&fixture.local, &["shared", "init"][..]),
        (&writer, &["shared", "set", "GLOBAL_TOKEN"][..]),
        (&fixture.local, &["link", "API_TOKEN", "GLOBAL_TOKEN"][..]),
    ] {
        let (code, output) = run(context, args)?;
        assert_eq!(code, 0, "{output}");
    }
    fs::write(fixture.project.path().join(".env"), env)?;
    let store = crate::open_store(&fixture.local)?;
    let (shared, _) = crate::commands::secrets::links::shared_vault_target(&store)?;
    Ok(shared.id)
}

/// Whether `dev` holds a local `API_TOKEN` and whether its link still resolves.
fn api_token_state(fixture: &Fixture) -> Result<(bool, bool), Box<dyn std::error::Error>> {
    let store = crate::open_store(&fixture.local)?;
    let project_id = crate::require_project(&fixture.local)?.config.project_id;
    let dev = store.get_profile_by_name(project_id.as_str(), "dev")?.ok_or("profile missing")?;
    let local_copy = store
        .list_secrets_by_name(project_id.as_str(), &dev.id, "API_TOKEN")?
        .iter()
        .any(|secret| secret.state == "active");
    let linked =
        store.resolve_active_secret_link(project_id.as_str(), &dev.id, "API_TOKEN")?.is_some();
    Ok((local_copy, linked))
}

#[test]
fn agent_unlocked_import_skips_linked_names_without_a_local_copy_or_keychain_read()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let shared_id =
        link_api_token(&fixture, &format!("API_TOKEN={LINKED_VALUE}\nDB_URL=agent-first-db\n"))?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    FixtureAgent::unlock_vault(&fixture.agent_context, &shared_id)?;
    fixture.keys.start_refusing();

    let result = run(&fixture.agent_context, &["import", ".env", "--keep", "--json"]);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(loads, 0, "agent-routed linked import must not read the keychain");
    assert!(!output.contains(LINKED_VALUE));
    let report: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(report["imported_names"], serde_json::json!(["DB_URL"]));
    assert_eq!(report["skipped_names"], serde_json::json!(["API_TOKEN"]));
    assert_eq!(api_token_state(&fixture)?, (false, true), "linked name must not be shadowed");
    Ok(())
}

#[test]
fn agent_routed_archive_if_matching_verifies_linked_values_without_the_keychain()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let source = fixture.project.path().join(".env");
    let backups = fixture.project.path().join("backups");
    let archive_args = ["import", ".env", "--archive", "backups", "--archive-if-matching"];
    let shared_id = link_api_token(&fixture, "API_TOKEN=agent-first-linked-changed\n")?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    FixtureAgent::unlock_vault(&fixture.agent_context, &shared_id)?;
    fixture.keys.start_refusing();

    // A mismatched linked value keeps the file and names the key.
    let mismatched = run(&fixture.agent_context, &archive_args);
    let mismatched_loads = fixture.keys.loads();
    let changed = fs::read_to_string(&source)?;
    let mismatched_archives = archived_files(&backups)?;
    // A matching linked value archives.
    fs::write(&source, format!("API_TOKEN={LINKED_VALUE}\n"))?;
    let matching = run(&fixture.agent_context, &archive_args);
    let loads = fixture.keys.loads();
    agent.stop()?;

    let (code, output) = mismatched?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(mismatched_loads, 0);
    assert!(output.contains("mismatched_names: API_TOKEN\n"), "{output}");
    assert!(output.contains("delete_env: kept\n"), "{output}");
    assert!(!output.contains("agent-first-linked"));
    assert_eq!(changed, "API_TOKEN=agent-first-linked-changed\n");
    assert_eq!(mismatched_archives, 0);

    let (code, output) = matching?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(loads, 0, "agent-routed linked archive must not read the keychain");
    assert!(output.contains("verified_matching: 1\n"), "{output}");
    assert!(output.contains("delete_env: archived\n"), "{output}");
    assert!(!output.contains(LINKED_VALUE));
    assert!(!source.exists());
    assert_eq!(archived_files(&backups)?, 1);
    assert_eq!(env_archive_rows(&fixture.local)?.len(), 1);
    assert_eq!(api_token_state(&fixture)?, (false, true));
    Ok(())
}

#[test]
fn agent_routed_linked_verification_fails_closed_while_the_global_vault_is_locked()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let contents = format!("DB_URL=agent-first-db\nAPI_TOKEN={LINKED_VALUE}\n");
    link_api_token(&fixture, &contents)?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();

    let result = run(
        &fixture.agent_context,
        &["import", ".env", "--archive", "backups", "--archive-if-matching"],
    );
    let loads = fixture.keys.loads();
    agent.stop()?;
    let Err(error) = result else {
        return Err("linked verification with a locked Global Vault must fail".into());
    };
    assert_eq!(error.locket_kind(), Some(locket_core::LocketError::UnlockRequired));
    assert_eq!(error.to_string(), locket_agent::SHARED_LINK_UNLOCK_REQUIRED_MESSAGE);
    assert_eq!(loads, 0);
    assert_eq!(profile_secret_names(&fixture.local, "dev")?, Vec::<String>::new());
    assert_eq!(api_token_state(&fixture)?, (false, true));
    assert_eq!(fs::read_to_string(fixture.project.path().join(".env"))?, contents);
    assert_eq!(archived_files(&fixture.project.path().join("backups"))?, 0);
    Ok(())
}

#[test]
fn local_import_skips_linked_names_like_the_agent() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    link_api_token(&fixture, &format!("API_TOKEN={LINKED_VALUE}\nDB_URL=agent-first-db\n"))?;

    let (code, output) = run(&fixture.local, &["import", ".env", "--keep", "--json"])?;
    assert_eq!(code, 0, "{output}");
    assert!(!output.contains(LINKED_VALUE));
    let report: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(report["imported_names"], serde_json::json!(["DB_URL"]));
    assert_eq!(report["skipped_names"], serde_json::json!(["API_TOKEN"]));
    assert_eq!(api_token_state(&fixture)?, (false, true), "linked name must not be shadowed");
    Ok(())
}
