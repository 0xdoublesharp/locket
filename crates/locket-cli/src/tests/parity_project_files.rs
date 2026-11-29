//! `locket parity --project-files`: every live env file, values compared,
//! names only.
#![cfg(unix)]
#[allow(unused_imports)]
use super::*;

use super::agent_fixture::{FixtureAgent, RefusingKeyStore};
use crate::CliError;
use serde_json::{Value, json};

const VALUES: [&str; 6] = [
    "pf-alpha-fixture",
    "pf-beta-fixture",
    "pf-gamma-fixture",
    "pf-prod-fixture",
    "pf-changed-fixture",
    "pf-nested-fixture",
];

fn run(context: &RuntimeContext, args: &[&str]) -> Result<(u8, String), CliError> {
    let mut output = Vec::new();
    let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))
        .map_err(|error| crate::invalid_reference_error(error.to_string()))?;
    let code = run_with_context(cli, context, &mut output)?;
    Ok((code, String::from_utf8_lossy(&output).into_owned()))
}

struct Fixture {
    project: tempfile::TempDir,
    keys: Arc<RefusingKeyStore>,
}

impl Fixture {
    /// `dev` (default) holds `ALPHA`, `BETA` and `GAMMA`, split coord.in-style
    /// over `.env` (`ALPHA`, `BETA`) and `.env.local` (`BETA`, `GAMMA`).
    /// `prod` holds `PROD_TOKEN` from `.env.production`.
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let project = tempdir()?;
        let keys = Arc::new(RefusingKeyStore::default());
        let fixture = Self { project, keys };
        let local = fixture.fresh_local();
        run(&local, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
        run(&local, &["profile", "create", "prod"])?;
        fixture.write(".env", "ALPHA=pf-alpha-fixture\nBETA=pf-beta-fixture\n")?;
        fixture.write(".env.local", "BETA=pf-beta-fixture\nGAMMA=pf-gamma-fixture\n")?;
        fixture.write(".env.production", "PROD_TOKEN=pf-prod-fixture\n")?;
        for (file, profile) in [(".env", "dev"), (".env.local", "dev"), (".env.production", "prod")]
        {
            let (code, output) = run(&local, &["import", file, "--profile", profile, "--keep"])?;
            assert_eq!(code, 0, "{output}");
        }
        Ok(fixture)
    }

    fn write(&self, rel: &str, text: &str) -> std::io::Result<()> {
        let path = self.project.path().join(rel);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        fs::write(path, text)
    }

    /// A fresh context, so no master key is cached from earlier commands.
    fn fresh_local(&self) -> RuntimeContext {
        test_context_with_key_store(&self.project, self.keys.clone())
    }

    fn parity(context: &RuntimeContext) -> Result<(u8, Value), Box<dyn std::error::Error>> {
        let (code, output) = run(context, &["parity", "--project-files", "--json"])?;
        assert_no_values(&output);
        Ok((code, serde_json::from_str(&output)?))
    }
}

fn assert_no_values(output: &str) {
    for value in VALUES {
        assert!(!output.contains(value), "parity printed a value: {output}");
    }
}

fn file<'a>(report: &'a Value, path: &str) -> Result<&'a Value, Box<dyn std::error::Error>> {
    report["files"]
        .as_array()
        .ok_or("files")?
        .iter()
        .find(|file| file["file"] == path)
        .ok_or_else(|| format!("{path} missing from {report}").into())
}

fn profile<'a>(report: &'a Value, name: &str) -> Result<&'a Value, Box<dyn std::error::Error>> {
    report["profiles"]
        .as_array()
        .ok_or("profiles")?
        .iter()
        .find(|profile| profile["profile"] == name)
        .ok_or_else(|| format!("{name} missing from {report}").into())
}

#[test]
fn project_files_compares_every_profile_and_unions_keys_split_across_files()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let (code, report) = Fixture::parity(&fixture.fresh_local())?;
    assert_eq!(code, 0, "{report}");
    assert_eq!(report["route"], "local");
    assert_eq!(report["comparison"], "values");
    assert_eq!(report["metadata_only"], true);
    assert_eq!(file(&report, ".env")?["profile"], "dev");
    assert_eq!(file(&report, ".env")?["matching"], json!(["ALPHA", "BETA"]));
    assert_eq!(file(&report, ".env.local")?["profile"], "dev");
    assert_eq!(file(&report, ".env.local")?["matching"], json!(["BETA", "GAMMA"]));
    assert_eq!(file(&report, ".env.production")?["profile"], "prod");
    assert_eq!(file(&report, ".env.production")?["matching"], json!(["PROD_TOKEN"]));
    // GAMMA is only in `.env.local` and ALPHA only in `.env`: neither is
    // vault-only, because the profile is checked against both files.
    assert_eq!(profile(&report, "dev")?["vault_only"], json!([]));
    assert_eq!(profile(&report, "dev")?["files"], json!([".env", ".env.local"]));
    assert_eq!(profile(&report, "prod")?["vault_only"], json!([]));
    assert_eq!(report["in_sync"], true);

    let (code, text) = run(&fixture.fresh_local(), &["parity", "--project-files"])?;
    assert_eq!(code, 0, "{text}");
    assert_no_values(&text);
    assert!(text.contains(".env.local [dev]: matching 2 | differs: -"), "{text}");
    assert!(text.contains("profile dev: vault_only: -"), "{text}");
    assert!(text.contains("in_sync: yes"), "{text}");
    Ok(())
}

#[test]
fn project_files_exits_one_on_a_changed_value() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    fixture.write(".env.local", "BETA=pf-beta-fixture\nGAMMA=pf-changed-fixture\n")?;
    let (code, report) = Fixture::parity(&fixture.fresh_local())?;
    assert_eq!(code, 1, "{report}");
    assert_eq!(file(&report, ".env.local")?["differs"], json!(["GAMMA"]));
    assert_eq!(file(&report, ".env")?["differs"], json!([]));
    assert_eq!(report["in_sync"], false);

    // A changed value wins over a vault-only name.
    fixture.write(".env", "BETA=pf-beta-fixture\n")?;
    let (code, report) = Fixture::parity(&fixture.fresh_local())?;
    assert_eq!(code, 1, "{report}");
    assert_eq!(profile(&report, "dev")?["vault_only"], json!(["ALPHA"]));

    // A file whose target profile does not exist cannot match: exit 1.
    fixture.write(
        ".env.local",
        "BETA=pf-beta-fixture\nGAMMA=pf-gamma-fixture\nALPHA=pf-alpha-fixture\n",
    )?;
    fixture.write(".env.staging", "STAGING_ONLY=x\n")?;
    let (code, report) = Fixture::parity(&fixture.fresh_local())?;
    assert_eq!(code, 1, "{report}");
    let staging = file(&report, ".env.staging")?;
    assert_eq!(staging["status"], "profile_missing", "{staging}");
    assert_eq!(staging["missing"], json!(["STAGING_ONLY"]), "{staging}");
    Ok(())
}

#[test]
fn project_files_exits_two_when_only_vault_names_are_left() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = Fixture::new()?;
    fixture.write(".env", "ALPHA=pf-alpha-fixture\n")?;
    fixture.write(".env.local", "GAMMA=pf-gamma-fixture\n")?;
    let (code, report) = Fixture::parity(&fixture.fresh_local())?;
    assert_eq!(code, 2, "{report}");
    assert_eq!(profile(&report, "dev")?["vault_only"], json!(["BETA"]));
    assert_eq!(report["vault_only_count"], 1);
    assert_eq!(report["in_sync"], true);
    let (code, text) = run(&fixture.fresh_local(), &["parity", "--project-files"])?;
    assert_eq!(code, 2, "{text}");
    assert!(text.contains("profile dev: vault_only: BETA"), "{text}");
    assert!(text.contains("(exit 2)"), "{text}");

    // `--against` keeps vault_only informational.
    let (code, output) = run(&fixture.fresh_local(), &["parity", "--against", ".env", "--json"])?;
    assert_eq!(code, 0, "{output}");
    Ok(())
}

#[test]
fn project_files_skips_conflicting_and_empty_files_and_includes_duplicates()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    fixture.write("packages/db/.env", "ALPHA=pf-nested-fixture\n")?;
    fixture.write("packages/web/.env", "BETA=pf-beta-fixture\n")?;
    fixture.write("packages/empty/.env", "# nothing\n")?;
    let (code, report) = Fixture::parity(&fixture.fresh_local())?;
    assert_eq!(code, 0, "{report}");
    let conflict = file(&report, "packages/db/.env")?;
    assert_eq!(conflict["status"], "skipped", "{conflict}");
    assert!(
        conflict["reason"].as_str().is_some_and(|reason| reason.starts_with("conflict: ALPHA")),
        "{conflict}"
    );
    assert_eq!(conflict["differs"], json!([]), "{conflict}");
    let empty = file(&report, "packages/empty/.env")?;
    assert_eq!(empty["status"], "skipped", "{empty}");
    let duplicate = file(&report, "packages/web/.env")?;
    assert_eq!(duplicate["status"], "compared", "{duplicate}");
    assert_eq!(duplicate["duplicate"], true, "{duplicate}");
    assert_eq!(duplicate["matching"], json!(["BETA"]), "{duplicate}");
    Ok(())
}

#[test]
fn project_files_rejects_profile_against_and_check_plaintext()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    for args in [
        &["parity", "--project-files", "--profile", "dev"][..],
        &["parity", "--project-files", "--against", ".env"],
        &["parity", "--project-files", "--check-plaintext"],
    ] {
        assert!(run(&fixture.fresh_local(), args).is_err(), "{args:?} must be refused");
    }
    let (code, _) = run(&fixture.fresh_local(), &["parity", "--project-files", "--literal"])?;
    assert_eq!(code, 0);
    Ok(())
}

#[test]
fn agent_unlocked_project_files_reads_the_keychain_zero_times()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;
    let fixture = Fixture::new()?;
    fixture.write(".env.local", "BETA=pf-beta-fixture\nGAMMA=pf-changed-fixture\n")?;
    let (local_code, local_report) = Fixture::parity(&fixture.fresh_local())?;

    let agent_dir = tempfile::Builder::new().prefix("a").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let agent_context =
        RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..fixture.fresh_local() };
    let agent = FixtureAgent::start(&agent_context)?;
    FixtureAgent::unlock(&agent_context)?;
    fixture.keys.start_refusing();
    let result = Fixture::parity(&agent_context);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, mut report) = result?;
    assert_eq!(loads, 0, "agent-routed parity must not read the keychain");
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["route"], "agent");
    assert_eq!(file(&report, ".env.local")?["differs"], json!(["GAMMA"]));
    report["route"] = json!("local");
    assert_eq!(report, local_report);
    assert_eq!(code, local_code);
    Ok(())
}
