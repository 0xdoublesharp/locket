//! Keychain read counts in `import --json`, `parity --json`, `doctor --json`
//! and `locket run --report-keychain`, checked against counting mock keyrings.
#![cfg(unix)]

#[allow(unused_imports)]
use super::*;

use super::agent_fixture::FixtureAgent;
use super::keychain_migration::{Keychain, fresh, run};
use serde_json::Value;

const VALUE: &str = "keychain-json-fixture";

/// A project with `API_TOKEN` in `dev`, imported from `.env`, and a fresh
/// context with zeroed mock counters, like a new CLI process.
fn project(
    directory: &tempfile::TempDir,
) -> Result<(Keychain, RuntimeContext), Box<dyn std::error::Error>> {
    let (keychain, context) = Keychain::context(directory);
    run(&context, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
    fs::write(directory.path().join(".env"), format!("API_TOKEN={VALUE}\n"))?;
    let (code, text) = run(&context, &["import", ".env", "--profile", "dev", "--keep"])?;
    assert_eq!(code, 0, "{text}");
    // A name the vault lacks, so a later import must load keys to write it.
    fs::write(
        directory.path().join(".env"),
        format!("API_TOKEN={VALUE}\nNEW_TOKEN={VALUE}-new\n"),
    )?;
    keychain.reset();
    Ok((keychain, fresh(&context)))
}

/// Checks a `keychain` object against the mock's own load counts.
fn assert_counts(report: &Value, keychain: &Keychain) {
    let counts = &report["keychain"];
    let root = u64::try_from(keychain.root.loads()).unwrap_or(u64::MAX);
    let legacy = u64::try_from(keychain.legacy.loads()).unwrap_or(u64::MAX);
    assert!(root + legacy > 0, "the command must have read the Keychain: {report}");
    assert_eq!(counts["reads"], root + legacy, "{report}");
    assert_eq!(counts["root"], root, "{report}");
    assert_eq!(counts["legacy"], legacy, "{report}");
    assert_eq!(counts["migrated"], 0, "{report}");
    // No agent runs, so every read is this process's.
    assert_eq!(counts["cli"], root + legacy, "{report}");
    assert_eq!(counts["agent"], 0, "{report}");
}

#[test]
fn import_json_reports_the_keychain_reads_it_made() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = project(&directory)?;
    let (code, text) = run(&context, &["import", ".env", "--profile", "dev", "--keep", "--json"])?;
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains(VALUE));
    assert_counts(&serde_json::from_str(&text)?, &keychain);
    Ok(())
}

#[test]
fn parity_json_reports_the_keychain_reads_for_both_value_sources()
-> Result<(), Box<dyn std::error::Error>> {
    for args in [
        &["parity", "--against", ".env", "--json"][..],
        &["parity", "--project-files", "--json"][..],
    ] {
        let directory = tempdir()?;
        let (keychain, context) = project(&directory)?;
        let (_, text) = run(&context, args)?;
        assert!(!text.contains(VALUE));
        let report: Value = serde_json::from_str(&text)?;
        assert_eq!(report["in_sync"], false, "NEW_TOKEN is missing from the vault: {text}");
        assert_counts(&report, &keychain);
    }
    Ok(())
}

#[test]
fn doctor_json_has_a_top_level_keychain_object() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = project(&directory)?;
    let (_, text) = run(&context, &["doctor", "--json"])?;
    // Doctor loads the audit key for its DOCTOR row without a dialog.
    assert_counts(&serde_json::from_str(&text)?, &keychain);
    Ok(())
}

#[test]
fn run_report_keychain_prints_one_stderr_line_with_the_agent_reads()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = project(&directory)?;
    fs::set_permissions(
        directory.path(),
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )?;
    let context = RuntimeContext { agent_data_dir: Some(directory.path().into()), ..context };
    // The agent takes policy snapshots only while the vault is unlocked;
    // locking it again makes the run's own unlock read the Keychain.
    let agent = FixtureAgent::start_with(&context, |state| {
        state.with_user_verifier(Arc::new(MemoryLocalUserVerifier::allowing()))
    })?;
    FixtureAgent::unlock(&context)?;
    let (code, text) =
        run(&context, &["policy", "add", "deploy", "--", test_shell(), "-c", "exit 0"])?;
    assert_eq!(code, 0, "{text}");
    let (code, text) = run(&context, &["policy", "allow", "deploy", "API_TOKEN"])?;
    assert_eq!(code, 0, "{text}");
    agent.expire_all_unlocks()?;

    let run_with_report = |args: &[&str]| -> Result<(String, String), Box<dyn std::error::Error>> {
        let Some(crate::Command::Run(args)) =
            Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?.command
        else {
            return Err("run arguments did not parse".into());
        };
        let (mut stdout, mut stderr) = (Vec::new(), Vec::new());
        crate::commands::exec::run::run_command_with_diagnostics(
            &fresh(&context),
            &mut stdout,
            &mut stderr,
            &args,
        )?;
        Ok((String::from_utf8(stdout)?, String::from_utf8(stderr)?))
    };

    let report_line = |stderr: &str| -> Result<String, Box<dyn std::error::Error>> {
        let lines: Vec<&str> =
            stderr.lines().filter(|line| line.starts_with("keychain:")).collect();
        assert_eq!(lines.len(), 1, "{stderr}");
        Ok(lines[0].to_owned())
    };

    // A run that loads the key itself reports the read as the CLI's.
    keychain.reset();
    let (stdout, stderr) = run_with_report(&["run", "--report-keychain", "deploy"])?;
    assert!(!stdout.contains("keychain:"), "{stdout}");
    assert_eq!((keychain.root.loads(), keychain.legacy.loads()), (1, 0), "{stderr}");
    assert_eq!(
        report_line(&stderr)?,
        "keychain: reads=1 (root=1 legacy=0) migrated=0 cli=1 agent=0"
    );

    // A `require_agent` policy unlocks through the agent, which reports its read.
    let toml_path = directory.path().join("locket.toml");
    let toml = fs::read_to_string(&toml_path)?;
    assert!(toml.contains("[commands.deploy]\n"), "{toml}");
    fs::write(
        &toml_path,
        toml.replace("[commands.deploy]\n", "[commands.deploy]\nrequire_agent = true\n"),
    )?;
    FixtureAgent::unlock(&context)?;
    approve_test_policy(&context, "deploy")?;
    agent.expire_all_unlocks()?;
    keychain.reset();
    let (_, stderr) = crate::runtime::prompts::with_auto_unlock_gate(true, || {
        run_with_report(&["run", "--report-keychain", "deploy"])
    })?;
    // The verified unlock and the run audit both use the agent-held key.
    assert_eq!((keychain.root.loads(), keychain.legacy.loads()), (1, 0), "{stderr}");
    assert_eq!(
        report_line(&stderr)?,
        "keychain: reads=1 (root=1 legacy=0) migrated=0 cli=0 agent=1"
    );

    // A failed run still reports, and its own error wins.
    let Some(crate::Command::Run(args)) =
        Cli::try_parse_from(["locket", "run", "--report-keychain", "no-such-policy"])?.command
    else {
        return Err("run arguments did not parse".into());
    };
    let mut stderr = Vec::new();
    let result = crate::commands::exec::run::run_command_with_diagnostics(
        &fresh(&context),
        &mut Vec::new(),
        &mut stderr,
        &args,
    );
    assert!(result.is_err());
    report_line(&String::from_utf8(stderr)?)?;

    // Off by default.
    let (_, stderr) = run_with_report(&["run", "deploy"])?;
    assert!(!stderr.contains("keychain:"), "{stderr}");
    Ok(())
}

#[test]
fn json_error_reports_carry_the_keychain_object() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (_keychain, context) = project(&directory)?;
    for args in [
        &["parity", "--against", "missing.env", "--json"][..],
        &["import", "missing.env", "--profile", "dev", "--keep", "--json"][..],
    ] {
        let (code, text) = run(&context, args)?;
        assert_ne!(code, 0, "{text}");
        let report: Value = serde_json::from_str(&text)?;
        assert!(report["error"].is_object(), "{text}");
        assert_eq!(report["keychain"]["reads"], 0, "{text}");
        assert_eq!(report["keychain"]["agent"], 0, "{text}");
    }
    Ok(())
}

/// `doctor` inside a project whose vault key would need a Keychain dialog
/// shows none: the device key probe is skipped, not prompted.
#[test]
fn doctor_skips_the_device_key_probe_instead_of_prompting() -> Result<(), Box<dyn std::error::Error>>
{
    use super::agent_fixture::RefusingKeyStore;

    let directory = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let context = test_context_with_key_store(&directory, keys.clone());
    run(&context, &["init", "--name", "app", "--profile", "dev", "--no-passkey"])?;
    let check = |text: &str| -> Result<Value, Box<dyn std::error::Error>> {
        let report: Value = serde_json::from_str(text)?;
        report["checks"]
            .as_array()
            .ok_or("checks")?
            .iter()
            .find(|check| check["name"] == "device_private_key_storage")
            .cloned()
            .ok_or_else(|| format!("no device check: {report}").into())
    };
    // With keys that read silently, the probe runs.
    let (_, text) = run(&fresh(&context), &["doctor", "--json"])?;
    let probe = check(&text)?;
    assert_eq!(probe["status"], "pass", "{probe}");

    keys.start_requiring_interaction();
    let (_, text) = run(&fresh(&context), &["doctor", "--json"])?;
    assert_eq!(keys.prompted_loads(), 0, "doctor must not show a Keychain dialog: {text}");
    let probe = check(&text)?;
    assert_eq!(probe["status"], "skip", "{probe}");
    assert_eq!(
        probe["detail"],
        "locked-safe metadata-only invocation (the vault key needs approval; run `locket unlock`)",
        "{probe}"
    );
    Ok(())
}

/// A vault with only a legacy Keychain item is never read by `doctor`.
#[test]
fn doctor_never_reads_a_legacy_item_for_the_device_key_probe()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let (keychain, context) = Keychain::context(&directory);
    run(&context, &["init", "--name", "app", "--profile", "dev", "--no-passkey"])?;
    let project_id = crate::require_project(&context)?.config.project_id.to_string();
    // Move the wrapped key back to a legacy item, as on a pre-0.3.18 store.
    let key = context.key_store.load_master_key(&project_id)?;
    fs::remove_file(directory.path().join(locket_platform::WRAPPED_MASTER_KEYS_FILE))?;
    keychain.legacy.store_master_key(&project_id, &key)?;
    keychain.reset();

    let (_, text) = run(&fresh(&context), &["doctor", "--json"])?;
    assert_eq!(keychain.legacy.loads(), 0, "doctor read the legacy item: {text}");
    assert!(
        !directory.path().join(locket_platform::WRAPPED_MASTER_KEYS_FILE).exists(),
        "doctor migrated the legacy item: {text}"
    );
    let report: Value = serde_json::from_str(&text)?;
    let probe = report["checks"]
        .as_array()
        .ok_or("checks")?
        .iter()
        .find(|check| check["name"] == "device_private_key_storage")
        .ok_or("no device check")?;
    assert_eq!(probe["status"], "skip", "{probe}");
    Ok(())
}

/// A run that delivers an `@shared` value loads the consuming vault's key
/// and the Global Vault's key locally, under one `root:local-v1` read.
#[test]
fn a_run_with_shared_values_reads_the_root_once() -> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempdir()?;
    fs::set_permissions(directory.path(), fs::Permissions::from_mode(0o700))?;
    let (keychain, context) = Keychain::context(&directory);
    let context = RuntimeContext { agent_data_dir: Some(directory.path().into()), ..context };
    run(&context, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
    let writer = RuntimeContext {
        secret_value_reader: Arc::new(StaticSecretValueReader::new(VALUE)),
        ..context.clone()
    };
    run(&writer, &["shared", "init"])?;
    run(&writer, &["set", "GLOBAL_TOKEN", "--project", "@shared"])?;
    let script = format!("test \"$GLOBAL_TOKEN\" = {VALUE}");
    let argv = toml::Value::try_from(vec![test_shell(), "-c", &script])?;
    let toml_path = directory.path().join("locket.toml");
    let source = fs::read_to_string(&toml_path)?;
    fs::write(
        &toml_path,
        format!("{source}\n[commands.check]\nargv={argv}\nshared_secrets=['GLOBAL_TOKEN']\n"),
    )?;
    let shared_id = {
        let store = crate::open_store(&context)?;
        crate::commands::secrets::links::shared_vault_target(&store)?.0.id
    };
    let agent = FixtureAgent::start(&context)?;
    let result = (|| -> Result<(u8, String), Box<dyn std::error::Error>> {
        FixtureAgent::unlock(&context)?;
        FixtureAgent::unlock_vault(&context, &shared_id)?;
        approve_test_policy(&context, "check")?;
        keychain.reset();
        run(&fresh(&context), &["run", "check"])
    })();
    agent.stop()?;
    let (code, text) = result?;
    assert_eq!(code, 0, "{text}");
    assert!(!text.contains(VALUE), "{text}");
    assert_eq!(keychain.root.loads(), 1, "one root read for both vaults: {text}");
    assert_eq!(keychain.legacy.loads(), 0);
    Ok(())
}

/// A run refused before any value is needed (an unapproved or unknown
/// policy) shows no Keychain dialog: it records its DENIED row only when the
/// audit key loads silently, and otherwise records none.
#[test]
fn a_refused_run_shows_no_keychain_dialog() -> Result<(), Box<dyn std::error::Error>> {
    use super::agent_fixture::RefusingKeyStore;

    let directory = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let context = test_context_with_key_store(&directory, keys.clone());
    run(&context, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
    let (code, text) =
        run(&context, &["policy", "add", "deploy", "--", test_shell(), "-c", "exit 0"])?;
    assert_eq!(code, 0, "{text}");
    // Edit the command after approval: it needs `policy refresh` again.
    let toml_path = directory.path().join("locket.toml");
    let toml = fs::read_to_string(&toml_path)?;
    fs::write(&toml_path, toml.replace("exit 0", "exit 1"))?;
    let denied = || -> Result<Vec<String>, Box<dyn std::error::Error>> {
        let store = locket_store::Store::open(&context.store_path)?;
        let mut statement = store.connection().prepare(
            "SELECT json_extract(metadata_json, '$.failure_reason') FROM audit_log \
             WHERE action = 'RUN_POLICY' AND status = 'DENIED' ORDER BY sequence",
        )?;
        let rows = statement.query_map([], |row| row.get(0))?.collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    };
    let refuse = |policy: &str| -> Result<String, Box<dyn std::error::Error>> {
        let cli = Cli::try_parse_from(["locket", "run", policy])?;
        let result = run_with_context(cli, &fresh(&context), &mut Vec::new());
        Ok(result.err().ok_or("a refused run succeeded")?.to_string())
    };
    let before = denied()?;

    // A key that would need a dialog: no prompt, and no row.
    keys.start_requiring_interaction();
    for policy in ["deploy", "no-such-policy"] {
        let error = refuse(policy)?;
        if policy == "deploy" {
            assert!(error.contains("locket policy refresh deploy"), "{error}");
        }
    }
    assert_eq!(keys.prompted_loads(), 0, "a refused run showed a Keychain dialog");
    assert_eq!(denied()?, before, "a row needing a dialog was written");

    // A silently readable key: still no prompt, and each refusal is recorded.
    keys.stop_requiring_interaction();
    keys.reset_counts();
    for policy in ["deploy", "no-such-policy"] {
        refuse(policy)?;
    }
    assert_eq!(keys.prompted_loads(), 0, "a refused run showed a Keychain dialog");
    let mut expected = before;
    expected.extend(["policy_unapproved".to_owned(), "policy_not_found".to_owned()]);
    assert_eq!(denied()?, expected);
    Ok(())
}
