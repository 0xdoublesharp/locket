//! `locket parity --against <FILE>`: value comparison, metadata only.
#![cfg(unix)]
#[allow(unused_imports)]
use super::*;

use super::agent_fixture::{FixtureAgent, RefusingKeyStore};
use crate::CliError;
use serde_json::{Value, json};

const TOKEN: &str = "parity-token-fixture";
const DB_URL: &str = "parity-db-fixture";
const CHANGED: &str = "parity-changed-fixture";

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
    local: RuntimeContext,
}

impl Fixture {
    /// A project whose `prod` profile holds `API_TOKEN`, `DB_URL` and
    /// `VAULT_ONLY`, imported from `.env.production`.
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        let project = tempdir()?;
        let keys = Arc::new(RefusingKeyStore::default());
        let local = test_context_with_key_store(&project, keys.clone());
        run(&local, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
        run(&local, &["profile", "create", "prod"])?;
        let fixture = Self { project, keys, local };
        fixture.write(&format!("API_TOKEN={TOKEN}\nDB_URL={DB_URL}\nVAULT_ONLY=x\n"))?;
        let (code, output) =
            run(&fixture.local, &["import", ".env.production", "--profile", "prod", "--keep"])?;
        assert_eq!(code, 0, "{output}");
        fixture.write(&format!("API_TOKEN={TOKEN}\nDB_URL={DB_URL}\n"))?;
        Ok(fixture)
    }

    fn write(&self, text: &str) -> std::io::Result<()> {
        fs::write(self.project.path().join(".env.production"), text)
    }

    /// A fresh context, so no master key is cached from earlier commands.
    fn fresh_local(&self) -> RuntimeContext {
        test_context_with_key_store(&self.project, self.keys.clone())
    }

    fn parity(&self, context: &RuntimeContext) -> Result<(u8, Value), Box<dyn std::error::Error>> {
        let (code, output) = run(context, &["parity", "--against", ".env.production", "--json"])?;
        for value in [TOKEN, DB_URL, CHANGED] {
            assert!(!output.contains(value), "parity printed a value: {output}");
        }
        Ok((code, serde_json::from_str(&output)?))
    }
}

#[test]
fn parity_against_reports_matching_values_and_exits_zero() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = Fixture::new()?;
    let context = fixture.fresh_local();
    let before = fixture.keys.loads();
    let (code, report) = fixture.parity(&context)?;
    assert_eq!(code, 0, "{report}");
    // The profile comes from the file name, as the fleet view maps it.
    assert_eq!(report["profile"], "prod");
    assert_eq!(report["route"], "local");
    assert_eq!(report["matching"], json!(["API_TOKEN", "DB_URL"]));
    assert_eq!(report["differs"], json!([]));
    assert_eq!(report["missing"], json!([]));
    assert_eq!(report["vault_only"], json!(["VAULT_ONLY"]));
    assert_eq!(report["in_sync"], true);
    assert_eq!(report["metadata_only"], true);
    assert_eq!(fixture.keys.loads() - before, 1, "the local route costs one unlock");
    Ok(())
}

#[test]
fn parity_against_flags_a_changed_value_and_a_missing_name()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    fixture.write(&format!("API_TOKEN={CHANGED}\nDB_URL={DB_URL}\nNEW_KEY={TOKEN}\n"))?;
    let (code, report) = fixture.parity(&fixture.fresh_local())?;
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["matching"], json!(["DB_URL"]));
    assert_eq!(report["differs"], json!(["API_TOKEN"]));
    assert_eq!(report["missing"], json!(["NEW_KEY"]));
    assert_eq!(report["in_sync"], false);

    // Text output carries the same names and exit code, never a value.
    let (code, output) = run(&fixture.fresh_local(), &["parity", "--against", ".env.production"])?;
    assert_eq!(code, 1, "{output}");
    assert!(output.contains("differs: API_TOKEN\n"), "{output}");
    assert!(output.contains("missing: NEW_KEY\n"), "{output}");
    assert!(output.contains("in_sync: no\n"), "{output}");
    assert!(!output.contains(CHANGED) && !output.contains(TOKEN), "{output}");

    // Nothing was written: the missing name is still absent.
    let (_, report) = fixture.parity(&fixture.fresh_local())?;
    assert_eq!(report["missing"], json!(["NEW_KEY"]));
    Ok(())
}

#[test]
fn parity_against_reports_an_expired_value_apart() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let store = locket_store::Store::open(&fixture.local.store_path)?;
    let project_id = crate::require_project(&fixture.local)?.config.project_id;
    let prod = store.get_profile_by_name(project_id.as_str(), "prod")?.ok_or("prod missing")?;
    let token = store
        .get_active_secret(project_id.as_str(), &prod.id, "API_TOKEN", "user-local")?
        .ok_or("API_TOKEN missing")?;
    store.set_secret_expiry_policy(
        &token.id,
        locket_store::SecretExpiryPolicy { expires_at: Some(1), rotate_after_days: None },
        2,
    )?;
    let (code, report) = fixture.parity(&fixture.fresh_local())?;
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["expired"], json!(["API_TOKEN"]));
    assert_eq!(report["matching"], json!(["DB_URL"]));
    assert_eq!(report["differs"], json!([]));
    Ok(())
}

#[test]
fn parity_against_rejects_repeated_profiles_and_check_plaintext() {
    let fixture = Fixture::new().unwrap();
    let repeated = run(
        &fixture.local,
        &["parity", "--against", ".env.production", "--profile", "prod", "--profile", "dev"],
    );
    assert!(repeated.is_err());
    let conflicting =
        run(&fixture.local, &["parity", "--against", ".env.production", "--check-plaintext"]);
    assert!(conflicting.is_err());
}

#[test]
fn agent_unlocked_parity_reads_the_keychain_zero_times_and_matches_the_local_report()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    fixture.write(&format!("API_TOKEN={CHANGED}\nDB_URL={DB_URL}\nNEW_KEY={TOKEN}\n"))?;
    let (local_code, local_report) = fixture.parity(&fixture.fresh_local())?;

    let agent_dir = tempfile::Builder::new().prefix("a").rand_bytes(4).tempdir()?;
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    }
    let agent_context =
        RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..fixture.fresh_local() };
    let agent = FixtureAgent::start(&agent_context)?;
    FixtureAgent::unlock(&agent_context)?;
    fixture.keys.start_refusing();
    let result = fixture.parity(&agent_context);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (code, mut report) = result?;
    assert_eq!(loads, 0, "agent-routed parity must not read the keychain");
    assert_eq!(code, 1, "{report}");
    assert_eq!(report["route"], "agent");
    assert_eq!(report["differs"], json!(["API_TOKEN"]));
    report["route"] = json!("local");
    assert_eq!(report, local_report);
    assert_eq!(code, local_code);
    Ok(())
}
