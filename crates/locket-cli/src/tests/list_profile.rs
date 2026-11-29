//! `locket list --project <P> --profile <name>`: metadata-only key listing.
#[allow(unused_imports)]
use super::*;

use crate::CliError;

const VALUE: &str = "list-profile-value-fixture";

fn run(context: &RuntimeContext, args: &[&str]) -> Result<(u8, String), CliError> {
    let mut output = Vec::new();
    let cli = Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))
        .map_err(|error| crate::invalid_reference_error(error.to_string()))?;
    let code = run_with_context(cli, context, &mut output)?;
    Ok((code, String::from_utf8_lossy(&output).into_owned()))
}

#[test]
fn list_selects_a_project_and_profile_and_prints_names_only()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    run(&context, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
    run(&context, &["profile", "create", "prod"])?;
    fs::write(project.path().join(".env.production"), format!("PROD_ONLY={VALUE}\n"))?;
    fs::write(project.path().join(".env"), format!("DEV_ONLY={VALUE}\n"))?;
    run(&context, &["import", ".env.production", "--profile", "prod", "--keep"])?;
    run(&context, &["import", ".env", "--keep"])?;

    // From outside the project, select it by name.
    let outside = tempdir()?;
    let elsewhere = RuntimeContext { cwd: outside.path().to_path_buf(), ..context.clone() };
    let (code, output) = run(&elsewhere, &["list", "--project", "app", "--profile", "prod"])?;
    assert_eq!(code, 0, "{output}");
    assert!(output.contains("PROD_ONLY source=user-local"), "{output}");
    assert!(!output.contains("DEV_ONLY"), "{output}");
    assert!(!output.contains(VALUE), "{output}");

    // Inside the project, --profile alone picks another profile; no flag keeps the default.
    let (_, prod) = run(&context, &["list", "--profile", "prod"])?;
    assert!(prod.contains("PROD_ONLY") && !prod.contains("DEV_ONLY"), "{prod}");
    let (_, dev) = run(&context, &["list"])?;
    assert!(dev.contains("DEV_ONLY") && !dev.contains("PROD_ONLY"), "{dev}");

    let missing = run(&elsewhere, &["list", "--project", "app", "--profile", "nope"]);
    assert!(missing.is_err());
    Ok(())
}

#[test]
fn list_json_prints_names_and_metadata_for_the_selected_profile()
-> Result<(), Box<dyn std::error::Error>> {
    let project = tempdir()?;
    let context = test_context(&project);
    run(&context, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
    run(&context, &["profile", "create", "prod"])?;
    fs::write(project.path().join(".env.production"), format!("PROD_ONLY={VALUE}\n"))?;
    fs::write(project.path().join(".env"), format!("DEV_ONLY={VALUE}\n"))?;
    run(&context, &["import", ".env.production", "--profile", "prod", "--keep"])?;
    run(&context, &["import", ".env", "--keep"])?;

    let (code, output) = run(&context, &["list", "--profile", "prod", "--json"])?;
    assert_eq!(code, 0, "{output}");
    assert!(!output.contains(VALUE), "{output}");
    let report: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(report["profile"], "prod", "{report}");
    assert_eq!(report["metadata_only"], true, "{report}");
    let secrets = report["secrets"].as_array().ok_or("secrets")?;
    assert_eq!(secrets.len(), 1, "{report}");
    assert_eq!(secrets[0]["name"], "PROD_ONLY", "{report}");
    assert_eq!(secrets[0]["source"], "user-local", "{report}");
    assert_eq!(secrets[0]["version"], 1, "{report}");

    // An empty profile is still valid JSON, and an unknown one is a JSON error.
    run(&context, &["profile", "create", "staging"])?;
    let (code, output) = run(&context, &["list", "--profile", "staging", "--json"])?;
    assert_eq!(code, 0, "{output}");
    let report: serde_json::Value = serde_json::from_str(&output)?;
    assert_eq!(report["secrets"], serde_json::json!([]), "{report}");
    let (code, output) = run(&context, &["list", "--profile", "missing", "--json"])?;
    assert_ne!(code, 0, "{output}");
    let error: serde_json::Value = serde_json::from_str(&output)?;
    assert!(error.get("error").is_some() || error.get("code").is_some(), "{error}");
    Ok(())
}
