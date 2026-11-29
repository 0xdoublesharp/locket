//! End-to-end tests for agent-first `import` and `profile create`.
//!
//! A fixture agent holds the vault unlocked while the CLI's keyring refuses
//! every non-interactive read and counts the attempts. Agent-routed commands
//! must succeed with zero keyring reads.
#![cfg(unix)]
#[allow(unused_imports)]
use super::*;

use super::agent_fixture::{FixtureAgent, RefusingKeyStore};
use crate::CliError;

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
    assert_eq!(local_rows.len(), 2, "{local_rows:?}");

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
    assert_eq!(rows.len(), 4, "{rows:?}");
    // Each writer leaves PENDING then SUCCESS; only the operation id and the
    // copy it names differ.
    for row in rows.iter().chain(&local_rows) {
        assert!(row["archive_path"].as_str().is_some_and(|path| path.starts_with('/')), "{row}");
    }
    let without_operation = |row: &serde_json::Value| {
        let mut row = row.clone();
        row.as_object_mut().map(|object| {
            object.remove("operation_id");
            object.remove("archive_path")
        });
        row
    };
    for (agent, local) in rows[2..].iter().zip(&local_rows) {
        assert_eq!(
            without_operation(agent),
            without_operation(local),
            "agent-written ENV_ARCHIVE row differs from local"
        );
    }
    assert_eq!(rows[2]["status"], "PENDING");
    assert_eq!(rows[2]["operation_id"], rows[3]["operation_id"]);
    assert_ne!(rows[2]["operation_id"], local_rows[0]["operation_id"]);
    assert_eq!(rows[3]["status"], "SUCCESS");
    assert_eq!(rows[3]["source_file"], ".env.production");
    assert_eq!(rows[3]["profile_name"], "prod");
    assert_eq!(rows[3]["verified_policy"], serde_json::Value::Null);
    assert_eq!(rows[3]["archive_without_verify"], false);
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
fn agent_routed_archive_refuses_consumers_and_records_the_explicit_override()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    let source = fixture.project.path().join(".env.production");
    let backups = fixture.project.path().join("backups");
    fs::write(fixture.project.path().join("Makefile"), "include .env.production\n")?;
    run(&fixture.local, &["import", ".env.production", "--profile", "prod", "--keep"])?;
    let args = [
        "import",
        ".env.production",
        "--profile",
        "prod",
        "--archive",
        "backups",
        "--archive-if-matching",
        "--json",
    ];
    let mut despite = args.to_vec();
    despite.push("--archive-despite-consumers");

    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();
    let refused = run(&fixture.agent_context, &args);
    let refused_rows = env_archive_rows(&fixture.local);
    let archived = run(&fixture.agent_context, &despite);
    let loads = fixture.keys.loads();
    agent.stop()?;

    let (code, output) = refused?;
    assert_eq!(code, 0, "{output}");
    let report: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(report["delete_env"], "kept", "{report}");
    let reason = report["archive_blocked_reason"].as_str().ok_or("missing blocked reason")?;
    assert!(reason.contains("includes .env.production in Makefile"), "{reason}");
    assert!(reason.contains("--archive-despite-consumers"), "{reason}");
    assert_eq!(refused_rows?, Vec::<serde_json::Value>::new());

    let (code, output) = archived?;
    assert_eq!(code, 0, "{output}");
    let report: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(report["delete_env"], "archived", "{report}");
    assert_eq!(loads, 0, "agent-routed archive must not read the keychain");
    assert!(!source.exists());
    assert_eq!(archived_files(&backups)?, 1);
    let rows = env_archive_rows(&fixture.local)?;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0]["status"], "PENDING");
    assert_eq!(rows[1]["status"], "SUCCESS");
    for row in &rows {
        assert_eq!(row["archive_despite_consumers"], true, "{row}");
    }
    Ok(())
}

#[test]
fn agent_routed_archive_if_matching_compares_the_effective_value_under_source_precedence()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    // TOKEN: machine-local only. PAIR: machine-local LIVE shadows user-local OLD.
    for (name, source, value) in [
        ("TOKEN", crate::SecretSourceArg::MachineLocal, "precedence-token-live"),
        ("PAIR", crate::SecretSourceArg::MachineLocal, "precedence-pair-live"),
        ("PAIR", crate::SecretSourceArg::UserLocal, "precedence-pair-old"),
    ] {
        crate::set_secret_value(
            &fixture.local,
            &test_secret_write_args_for_source(name, source),
            value,
            "manual",
            1000,
        )?;
    }
    let source = fixture.project.path().join(".env");
    let backups = fixture.project.path().join("backups");
    let args = ["import", ".env", "--archive", "backups", "--archive-if-matching", "--json"];
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();

    let stale = "TOKEN=precedence-token-stale\nPAIR=precedence-pair-old\n";
    fs::write(&source, stale)?;
    let kept = run(&fixture.agent_context, &args);
    fs::write(&source, "TOKEN=precedence-token-live\nPAIR=precedence-pair-live\n")?;
    let archived = if kept.is_ok() { Some(run(&fixture.agent_context, &args)) } else { None };
    let loads = fixture.keys.loads();
    agent.stop()?;

    let (code, output) = kept?;
    assert_eq!(code, 0, "{output}");
    let report: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(report["imported"], 0, "{report}");
    assert_eq!(report["mismatched_names"], serde_json::json!(["PAIR", "TOKEN"]), "{report}");
    assert_eq!(report["delete_env"], "kept", "{report}");
    let (code, output) = archived.ok_or("second import did not run")??;
    assert_eq!(code, 0, "{output}");
    let report: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(report["verified_matching_names"], serde_json::json!(["PAIR", "TOKEN"]));
    assert_eq!(report["delete_env"], "archived", "{report}");
    assert_eq!(loads, 0, "agent-routed archive must not read the keychain");
    assert!(!source.exists());
    assert_eq!(archived_files(&backups)?, 1);
    let store = crate::open_store(&fixture.local)?;
    let project_id = crate::require_project(&fixture.local)?.config.project_id;
    let dev = store.get_profile_by_name(project_id.as_str(), "dev")?.ok_or("dev")?;
    assert!(
        store.get_active_secret(project_id.as_str(), &dev.id, "TOKEN", "user-local")?.is_none()
    );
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
    assert_eq!(env_archive_rows(&fixture.local)?.len(), 2);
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

#[test]
fn import_archive_and_profile_create_refuse_an_older_agent_without_routing_through_it()
-> Result<(), Box<dyn std::error::Error>> {
    use super::agent_fixture::{OLD_AGENT_VERSION, RESTART_HINT, ScriptedAgent};

    let fixture = fixture()?;
    let source = fixture.project.path().join(".env.production");
    let project_id = crate::require_project(&fixture.local)?.config.project_id;
    // The older agent holds the vault unlocked and would accept the import.
    let agent = ScriptedAgent::status_then(
        &fixture.agent_context,
        serde_json::json!({
            "agent_version": OLD_AGENT_VERSION,
            "lock_state": "unlocked",
            "project_id": project_id.as_str(),
        }),
        locket_agent::ResponseEnvelope::Success(locket_agent::SuccessEnvelope::new(
            "routed",
            serde_json::json!({}),
        )),
    )?;
    fixture.keys.start_refusing();

    let commands: [&[&str]; 3] = [
        &["import", ".env.production", "--profile", "prod"],
        &[
            "import",
            ".env.production",
            "--profile",
            "prod",
            "--archive",
            "backups",
            "--archive-if-matching",
        ],
        &["profile", "create", "staging"],
    ];
    for args in commands {
        let error = run(&fixture.agent_context, args).err().ok_or("older agent was accepted")?;
        let message = error.to_string();
        assert!(message.contains(RESTART_HINT), "{args:?}: {message}");
        assert!(message.contains(OLD_AGENT_VERSION), "{args:?}: {message}");
    }

    // Refused before any write: no agent write request, no local keychain
    // fallback, no secrets, no archive, no profile.
    assert!(agent.only_status_requests(), "{:?}", agent.methods());
    assert_eq!(fixture.keys.loads(), 0);
    assert_eq!(profile_secret_names(&fixture.local, "prod")?, Vec::<String>::new());
    assert_eq!(fs::read_to_string(&source)?, PRODUCTION_ENV);
    assert!(!fixture.project.path().join("backups").exists());
    let store = crate::open_store(&fixture.local)?;
    assert!(store.get_profile_by_name(project_id.as_str(), "staging")?.is_none());
    Ok(())
}

#[test]
fn protected_writes_refuse_an_agent_endpoint_that_does_not_answer()
-> Result<(), Box<dyn std::error::Error>> {
    use super::agent_fixture::{RESTART_HINT, SilentAgent};

    let fixture = fixture()?;
    let source = fixture.project.path().join(".env.production");
    let project_id = crate::require_project(&fixture.local)?.config.project_id;
    let _agent = SilentAgent::start(&fixture.agent_context)?;
    fixture.keys.start_refusing();

    let commands: [&[&str]; 3] = [
        &["import", ".env.production", "--profile", "prod"],
        &[
            "import",
            ".env.production",
            "--profile",
            "prod",
            "--archive",
            "backups",
            "--archive-if-matching",
        ],
        &["profile", "create", "staging"],
    ];
    for args in commands {
        let error = run(&fixture.agent_context, args).err().ok_or("silent agent was ignored")?;
        let message = error.to_string();
        assert!(message.contains(RESTART_HINT), "{args:?}: {message}");
    }
    // Refused before any local fallback: no keychain read and no write.
    assert_eq!(fixture.keys.loads(), 0);
    assert_eq!(profile_secret_names(&fixture.local, "prod")?, Vec::<String>::new());
    assert_eq!(fs::read_to_string(&source)?, PRODUCTION_ENV);
    assert!(!fixture.project.path().join("backups").exists());
    let store = crate::open_store(&fixture.local)?;
    assert!(store.get_profile_by_name(project_id.as_str(), "staging")?.is_none());
    Ok(())
}

/// Whether `dev` holds an active `name` row for `source`.
fn dev_has_source_row(
    fixture: &Fixture,
    name: &str,
    source: &str,
) -> Result<bool, Box<dyn std::error::Error>> {
    let store = crate::open_store(&fixture.local)?;
    let project_id = crate::require_project(&fixture.local)?.config.project_id;
    let dev = store.get_profile_by_name(project_id.as_str(), "dev")?.ok_or("dev")?;
    Ok(store.get_active_secret(project_id.as_str(), &dev.id, name, source)?.is_some())
}

/// Runs `args` and parses its JSON report, checking it exits 0.
fn run_json(
    context: &RuntimeContext,
    args: &[&str],
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let (code, output) = run(context, args)?;
    assert_eq!(code, 0, "{output}");
    Ok(serde_json::from_str(&output)?)
}

/// Runs `flow` with the local context, or with an unlocked fixture agent's
/// context while the keychain refuses, and checks the agent path read no key.
fn with_route(
    fixture: &Fixture,
    through_agent: bool,
    flow: impl FnOnce(&RuntimeContext) -> Result<(), Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    if !through_agent {
        return flow(&fixture.local);
    }
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();
    let result = flow(&fixture.agent_context);
    let loads = fixture.keys.loads();
    agent.stop()?;
    result?;
    assert_eq!(loads, 0, "the agent path must not read the keychain");
    Ok(())
}

#[test]
fn import_layers_into_a_higher_source_and_skips_a_shadowed_or_existing_one()
-> Result<(), Box<dyn std::error::Error>> {
    for through_agent in [false, true] {
        let fixture = fixture()?;
        for (name, source, value) in [
            ("LAYERED", crate::SecretSourceArg::UserLocal, "layer-user-local-fixture"),
            ("SHADOWED", crate::SecretSourceArg::MachineLocal, "layer-machine-local-fixture"),
        ] {
            crate::set_secret_value(
                &fixture.local,
                &test_secret_write_args_for_source(name, source),
                value,
                "manual",
                1000,
            )?;
        }
        fs::write(fixture.project.path().join(".env.local"), "LAYERED=layer-new-fixture\n")?;
        fs::write(
            fixture.project.path().join(".env"),
            "SHADOWED=layer-shadowed-fixture\nLAYERED=layer-other-fixture\n",
        )?;
        with_route(&fixture, through_agent, |context| {
            // A machine-local import over a user-local value is intended layering.
            let report = run_json(
                context,
                &["import", ".env.local", "--source", "machine-local", "--keep", "--json"],
            )?;
            assert_eq!(report["imported_names"], serde_json::json!(["LAYERED"]), "{report}");
            // A user-local import under a machine-local value would be
            // shadowed, and a name the target source already holds is kept.
            let report = run_json(context, &["import", ".env", "--keep", "--json"])?;
            assert_eq!(report["imported"], 0, "{report}");
            assert_eq!(report["skipped_names"], serde_json::json!(["LAYERED", "SHADOWED"]));
            Ok(())
        })?;
        assert!(dev_has_source_row(&fixture, "LAYERED", "machine-local")?);
        assert!(dev_has_source_row(&fixture, "LAYERED", "user-local")?);
        assert!(!dev_has_source_row(&fixture, "SHADOWED", "user-local")?);
    }
    Ok(())
}

/// Stores `value` for `name` in `dev` under `source`.
fn set_dev_value(
    fixture: &Fixture,
    name: &str,
    source: crate::SecretSourceArg,
    value: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    crate::set_secret_value(
        &fixture.local,
        &test_secret_write_args_for_source(name, source),
        value,
        "manual",
        1000,
    )?;
    Ok(())
}

#[test]
fn an_overwrite_archive_is_blocked_when_a_higher_source_shadows_the_written_value()
-> Result<(), Box<dyn std::error::Error>> {
    for through_agent in [false, true] {
        let fixture = fixture()?;
        set_dev_value(&fixture, "TOKEN", crate::SecretSourceArg::MachineLocal, "shadow-live")?;
        let source = fixture.project.path().join(".env");
        fs::write(&source, "TOKEN=shadow-written\nOTHER=shadow-other\n")?;
        with_route(&fixture, through_agent, |context| {
            for extra in [&["--dry-run"][..], &[][..]] {
                let args = [
                    &["import", ".env", "--overwrite", "--archive", "backups", "--json"][..],
                    extra,
                ]
                .concat();
                let report = run_json(context, &args)?;
                assert_eq!(report["delete_env"], "kept", "{report}");
                assert_eq!(report["mismatched_names"], serde_json::json!(["TOKEN"]), "{report}");
                let reason = report["archive_blocked_reason"].as_str().unwrap_or_default();
                assert!(reason.contains("TOKEN") && !reason.contains("OTHER"), "{report}");
                assert!(!report.to_string().contains("shadow-"), "{report}");
            }
            Ok(())
        })?;
        assert!(source.is_file());
        assert_eq!(archived_files(&fixture.project.path().join("backups"))?, 0);
        // The overwrite still wrote the import source.
        assert!(dev_has_source_row(&fixture, "TOKEN", "user-local")?);
    }
    Ok(())
}

#[test]
fn an_expired_effective_secret_never_matches_for_an_archive()
-> Result<(), Box<dyn std::error::Error>> {
    for through_agent in [false, true] {
        let fixture = fixture()?;
        set_dev_value(&fixture, "TOKEN", crate::SecretSourceArg::UserLocal, "expired-value")?;
        {
            let store = crate::open_store(&fixture.local)?;
            let project_id = crate::require_project(&fixture.local)?.config.project_id;
            let dev = store.get_profile_by_name(project_id.as_str(), "dev")?.ok_or("dev")?;
            let secret = store
                .get_active_secret(project_id.as_str(), &dev.id, "TOKEN", "user-local")?
                .ok_or("secret")?;
            let policy =
                locket_store::SecretExpiryPolicy { expires_at: Some(1), rotate_after_days: None };
            assert!(store.set_secret_expiry_policy(&secret.id, policy, 2)?);
        }
        let source = fixture.project.path().join(".env");
        fs::write(&source, "TOKEN=expired-value\n")?;
        with_route(&fixture, through_agent, |context| {
            let skipped = ["import", ".env", "--archive", "backups", "--archive-if-matching"];
            let report = run_json(context, &[&skipped[..], &["--json"][..]].concat())?;
            assert_eq!(report["delete_env"], "kept", "{report}");
            assert_eq!(report["mismatched_names"], serde_json::json!(["TOKEN"]), "{report}");
            // Overwriting keeps the expiry, so runtime would still refuse it.
            let overwrite = ["import", ".env", "--overwrite", "--archive", "backups", "--json"];
            let report = run_json(context, &overwrite)?;
            assert_eq!(report["delete_env"], "kept", "{report}");
            assert_eq!(report["mismatched_names"], serde_json::json!(["TOKEN"]), "{report}");
            Ok(())
        })?;
        assert!(source.is_file());
        assert_eq!(archived_files(&fixture.project.path().join("backups"))?, 0);
    }
    Ok(())
}

fn dry_run_report(
    context: &RuntimeContext,
    extra: &[&str],
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let mut args = vec!["import", ".env.production", "--profile", "prod", "--dry-run", "--json"];
    args.extend_from_slice(extra);
    let (code, output) = run(context, &args)?;
    assert_eq!(code, 0, "{output}");
    assert!(!output.contains("agent-first-token-fixture"), "{output}");
    Ok(serde_json::from_str(&output)?)
}

#[test]
fn dry_run_reports_whether_skipped_values_were_compared() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = fixture()?;
    run(&fixture.local, &["import", ".env.production", "--profile", "prod", "--keep"])?;
    let archive = fixture.project.path().join("archive");
    let archive_arg = archive.to_str().ok_or("path")?;
    let matching = ["--archive", archive_arg, "--archive-if-matching"];

    // Local: a plain dry run skips by name; --archive-if-matching compares.
    let plain = dry_run_report(&fixture.local, &[])?;
    assert_eq!(plain["skipped"], 2, "{plain}");
    assert_eq!(plain["values_compared"], false, "{plain}");
    let compared = dry_run_report(&fixture.local, &matching)?;
    assert_eq!(compared["values_compared"], true, "{compared}");
    let (_, text) =
        run(&fixture.local, &["import", ".env.production", "--profile", "prod", "--dry-run"])?;
    assert!(text.contains("values_compared: no"), "{text}");
    assert!(
        text.contains(
            "skipped names were not compared with the vault; use `locket parity --against`"
        ),
        "{text}"
    );
    // A real import does not report it.
    let (_, real) = run(
        &fixture.local,
        &["import", ".env.production", "--profile", "prod", "--keep", "--json"],
    )?;
    assert!(!real.contains("values_compared"), "{real}");

    // Agent: the same verdicts, with no keychain read.
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    FixtureAgent::unlock(&fixture.agent_context)?;
    fixture.keys.start_refusing();
    let plain = dry_run_report(&fixture.agent_context, &[]);
    let compared = dry_run_report(&fixture.agent_context, &matching);
    let loads = fixture.keys.loads();
    agent.stop()?;
    assert_eq!(plain?["values_compared"], false);
    assert_eq!(compared?["values_compared"], true);
    assert_eq!(loads, 0, "agent-routed dry runs must not read the keychain");
    Ok(())
}

#[test]
fn locked_agent_dry_run_compares_nothing_and_matching_asks_for_an_unlock()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = fixture()?;
    run(&fixture.local, &["import", ".env.production", "--profile", "prod", "--keep"])?;
    let archive = fixture.project.path().join("archive");
    let archive_arg = archive.to_str().ok_or("path")?;
    let agent = FixtureAgent::start(&fixture.agent_context)?;
    let fresh = RuntimeContext {
        agent_data_dir: fixture.agent_context.agent_data_dir.clone(),
        ..test_context_with_key_store(&fixture.project, fixture.keys.clone())
    };
    let plain = dry_run_report(&fresh, &[]);
    let matching = run(
        &fresh,
        &[
            "import",
            ".env.production",
            "--profile",
            "prod",
            "--dry-run",
            "--archive",
            archive_arg,
            "--archive-if-matching",
        ],
    );
    agent.stop()?;
    let plain = plain?;
    assert_eq!(plain["skipped"], 2, "{plain}");
    assert_eq!(plain["values_compared"], false, "{plain}");
    let Err(error) = matching else {
        return Err("--archive-if-matching with a locked agent must ask for an unlock".into());
    };
    assert_eq!(error.locket_kind(), Some(locket_core::LocketError::UnlockRequired));
    Ok(())
}
