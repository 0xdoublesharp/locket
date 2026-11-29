//! The approved policy digest covers `default_profile`, and approvals made
//! under the earlier digest are re-approved through `policy setup --fleet`.
#![cfg(unix)]

use super::agent_fixture::{FixtureAgent, RefusingKeyStore};
use super::fleet_batch::{Fleet, ScriptedReader, cli, cli_result};
#[allow(unused_imports)]
use super::*;
use crate::commands::fleet::setup::untagged_policy_source_digest;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const REAPPROVE: &str = "re-approve (policy digest now covers default_profile; no command changes)";

fn project_id(ctx: &RuntimeContext) -> TestResult<String> {
    Ok(crate::require_project(ctx)?.config.project_id.to_string())
}

fn live_toml(ctx: &RuntimeContext) -> TestResult<toml::Value> {
    Ok(toml::from_str(&fs::read_to_string(ctx.cwd.join("locket.toml"))?)?)
}

fn approved_digest(ctx: &RuntimeContext, policy: &str) -> TestResult<String> {
    let store = locket_store::Store::open(&ctx.store_path)?;
    let index = store.get_command_policy_index(&project_id(ctx)?, policy)?.ok_or("index")?;
    Ok(index.normalized_json["source_digest"].as_str().ok_or("source_digest")?.to_owned())
}

/// Every approved index row, as stored.
fn index_rows(ctx: &RuntimeContext) -> TestResult<Vec<(String, String, String)>> {
    let store = locket_store::Store::open(&ctx.store_path)?;
    let mut statement = store.connection().prepare(
        "SELECT project_id || '/' || name, policy_json, normalized_json FROM command_policies ORDER BY 1",
    )?;
    let rows = statement
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    Ok(rows)
}

/// Rewrites the approvals of `ctx` as the earlier digest stored them: the
/// command and `locket.toml` are unchanged, only the digest predates
/// `default_profile` and the version tag.
fn approve_under_earlier_digest(ctx: &RuntimeContext) -> TestResult {
    let source = live_toml(ctx)?;
    let project_id = project_id(ctx)?;
    let mut store = locket_store::Store::open(&ctx.store_path)?;
    for name in source["commands"].as_table().ok_or("commands")?.keys() {
        let index = store.get_command_policy_index(&project_id, name)?.ok_or("index")?;
        let mut normalized = index.normalized_json.clone();
        normalized["source_digest"] = json!(untagged_policy_source_digest(&source, name)?);
        store.upsert_command_policy_index(
            &project_id,
            name,
            &index.policy_json,
            &normalized,
            crate::now_unix_nanos()?,
            None,
        )?;
    }
    Ok(())
}

/// A successful `RUN_POLICY` of `policy` under `dev`, stamped with the
/// earlier digest as a run before the upgrade was.
fn seed_run_under_earlier_digest(ctx: &RuntimeContext, policy: &str) -> TestResult {
    let project_id = project_id(ctx)?;
    let mut store = crate::open_store(ctx)?;
    let profile = store.get_profile_by_name(&project_id, "dev")?.ok_or("profile")?;
    let audit_key =
        crate::load_project_key(ctx, &store, &project_id, locket_crypto::KeyPurpose::Audit)?;
    let meta = json!({
        "schema_version": 1, "action": "RUN_POLICY", "status": "SUCCESS", "command": "run",
        "policy": policy,
        "policy_digest": untagged_policy_source_digest(&live_toml(ctx)?, policy)?,
    });
    store.append_audit(
        audit_key.as_ref(),
        &locket_store::AuditWrite {
            project_id: &project_id,
            profile_id: Some(&profile.id),
            action: "RUN_POLICY",
            status: "SUCCESS",
            secret_name: None,
            command: Some("run"),
            metadata_json: &meta,
            timestamp: crate::now_unix_nanos()?,
        },
    )?;
    Ok(())
}

fn set_default_profile(ctx: &RuntimeContext, profile: &str) -> TestResult {
    let path = ctx.cwd.join("locket.toml");
    let text = fs::read_to_string(&path)?;
    let line = text
        .lines()
        .find(|line| line.trim_start().starts_with("default_profile"))
        .ok_or("default_profile line")?;
    fs::write(&path, text.replacen(line, &format!("default_profile = \"{profile}\""), 1))?;
    Ok(())
}

/// A fleet whose projects each hold approved `dev` and `test` policies.
fn approved_fleet(names: &[&str]) -> TestResult<(Fleet, Vec<RuntimeContext>)> {
    let fleet = Fleet::new()?;
    let projects = names.iter().map(|name| fleet.project(name)).collect::<TestResult<Vec<_>>>()?;
    let phrase = format!("approve {} policies", 2 * names.len());
    let reader = ScriptedReader::new(&["", &phrase], true);
    let (code, out) = cli(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    for name in names {
        assert_eq!(fleet.state(name)?, "staged");
    }
    Ok((fleet, projects))
}

#[test]
fn changing_default_profile_invalidates_approval_and_readiness() -> TestResult {
    let (fleet, projects) = approved_fleet(&["alpha"])?;
    let alpha = &projects[0];
    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--verify-timeout", "60"])?;
    assert_eq!(code, 0, "{out}");
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    let approved = approved_digest(alpha, "test")?;

    cli(alpha, &["profile", "create", "prod"])?;
    set_default_profile(alpha, "prod")?;
    assert_ne!(
        locket_core::policy::policy_source_digest(&live_toml(alpha)?, "test")?,
        approved,
        "default_profile is part of the approved revision"
    );
    // The approved runs no longer count, and the moved policy cannot run.
    assert_eq!(fleet.state("alpha")?, "pending_approval");
    let (_, status) = cli(&fleet.base, &["status", "--fleet", "--json"])?;
    let status: serde_json::Value = serde_json::from_str(&status)?;
    let row = status["projects"]
        .as_array()
        .ok_or("projects")?
        .iter()
        .find(|row| row["name"] == "alpha")
        .ok_or("alpha row")?;
    assert_eq!(row["verified_runs"], 0, "{row}");
    let runs = run_policy_rows(alpha)?.len();
    let (result, out) = cli_result(alpha, &["run", "test"])?;
    let error = result.err().ok_or_else(|| format!("a moved policy ran: {out}"))?;
    assert!(error.contains("policy refresh"), "{error}");
    assert!(
        run_policy_rows(alpha)?.iter().skip(runs).all(|(status, _)| status != "SUCCESS"),
        "a moved policy ran"
    );
    assert!(!out.contains("fixture-value"), "{out}");
    Ok(())
}

#[test]
fn stale_digest_approvals_are_reapproved_in_one_confirmation() -> TestResult {
    let (fleet, projects) = approved_fleet(&["alpha", "beta"])?;
    for ctx in &projects {
        approve_under_earlier_digest(ctx)?;
    }
    seed_run_under_earlier_digest(&projects[0], "test")?;
    assert_eq!(fleet.state("alpha")?, "pending_approval");
    assert_eq!(fleet.state("beta")?, "pending_approval");
    let (result, out) = cli_result(&projects[0], &["run", "test"])?;
    let error = result.err().ok_or_else(|| format!("a stale approval ran: {out}"))?;
    assert!(error.contains("policy refresh"), "{error}");

    let tomls = projects
        .iter()
        .map(|ctx| fs::read(ctx.cwd.join("locket.toml")))
        .collect::<Result<Vec<_>, _>>()?;
    let rows = index_rows(&fleet.base)?;

    // Without a terminal, the review prints and nothing is written.
    let reader = ScriptedReader::new(&[], false);
    let (result, out) = cli_result(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert!(result.is_err(), "{out}");
    assert!(out.contains("nothing was written"), "{out}");
    assert!(out.contains(&format!("policy_setup: test ({REAPPROVE})")), "{out}");
    assert_eq!(index_rows(&fleet.base)?, rows);
    assert_eq!(fleet.state("alpha")?, "pending_approval");

    let reader = ScriptedReader::new(&["", "approve 4 policies"], true);
    let (code, out) = cli(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains("policy_setup_fleet: 4 policies to re-approve across 2 projects"),
        "{out}"
    );
    assert!(out.contains(&format!("policy_setup: dev ({REAPPROVE})")), "{out}");
    assert!(out.contains("default_profile: dev"), "{out}");
    assert!(out.contains("runs before re-approval don't count toward readiness"), "{out}");
    assert!(out.contains("`locket fleet verify` runs them again"), "{out}");
    assert!(out.contains("re-approved: alpha (dev, test)"), "{out}");
    assert!(out.contains("re-approved: beta (dev, test)"), "{out}");
    assert!(out.contains("approved_policies: 4"), "{out}");
    assert_eq!(reader.prompts(), ["policy setup --fleet skip", "policy setup --fleet"]);
    for (ctx, before) in projects.iter().zip(&tomls) {
        assert_eq!(&fs::read(ctx.cwd.join("locket.toml"))?, before, "re-approval rewrote it");
        assert_eq!(
            approved_digest(ctx, "test")?,
            locket_core::policy::policy_source_digest(&live_toml(ctx)?, "test")?
        );
    }

    // The run stamped with the earlier digest no longer counts.
    assert_eq!(fleet.state("alpha")?, "staged");
    let (code, out) = cli(&projects[0], &["run", "test"])?;
    assert_eq!(code, 0, "{out}");
    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--verify-timeout", "60"])?;
    assert_eq!(code, 0, "{out}");
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    assert_eq!(fleet.state("beta")?, "ready_to_archive");
    Ok(())
}

#[test]
fn real_command_edits_are_left_for_policy_refresh_with_their_diff() -> TestResult {
    let (fleet, projects) = approved_fleet(&["alpha", "beta"])?;
    for ctx in &projects {
        approve_under_earlier_digest(ctx)?;
    }
    let alpha = &projects[0];
    let mut edited = live_toml(alpha)?;
    edited["commands"]["test"]["argv"] = toml::Value::try_from(["make", "check"])?;
    fs::write(alpha.cwd.join("locket.toml"), toml::to_string(&edited)?)?;
    let alpha_toml = fs::read(alpha.cwd.join("locket.toml"))?;

    let reader = ScriptedReader::new(&["", "approve 2 policies"], true);
    let (code, out) = cli(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(
            "skipped: alpha (policy test changed since approval; review it with `locket policy refresh --all --project alpha`)"
        ),
        "{out}"
    );
    assert!(out.contains("re-approved: beta (dev, test)"), "{out}");
    assert!(!out.contains("re-approved: alpha"), "{out}");
    assert_eq!(fs::read(alpha.cwd.join("locket.toml"))?, alpha_toml);
    assert_eq!(fleet.state("alpha")?, "pending_approval");
    assert_eq!(fleet.state("beta")?, "staged");

    let reader = ScriptedReader::new(&["test"], true);
    let (code, out) = cli(
        &RuntimeContext { confirmation_reader: reader, ..alpha.clone() },
        &["policy", "refresh", "test"],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("status: changed since last approval"), "{out}");
    assert!(out.contains(r#"argv: ["make","check"]"#), "{out}");
    assert!(out.contains("default_profile: dev"), "{out}");
    Ok(())
}

#[test]
fn policy_refresh_all_reapproves_a_stale_digest() -> TestResult {
    let (fleet, projects) = approved_fleet(&["alpha"])?;
    let alpha = &projects[0];
    approve_under_earlier_digest(alpha)?;
    assert_eq!(fleet.state("alpha")?, "pending_approval");
    let reader = ScriptedReader::new(&["approve 2 policies"], true);
    let (code, out) = cli(
        &RuntimeContext { confirmation_reader: reader, ..alpha.clone() },
        &["policy", "refresh", "--all"],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("status: changed since last approval"), "{out}");
    assert!(out.contains("default_profile: dev"), "{out}");
    assert_eq!(fleet.state("alpha")?, "staged");
    Ok(())
}

#[test]
fn a_default_profile_moved_before_the_upgrade_is_shown_in_the_reapproval() -> TestResult {
    let (fleet, projects) = approved_fleet(&["alpha"])?;
    let alpha = &projects[0];
    cli(alpha, &["profile", "create", "prod"])?;
    set_default_profile(alpha, "prod")?;
    // The earlier digest ignored default_profile, so it still matches.
    approve_under_earlier_digest(alpha)?;

    let reader = ScriptedReader::new(&[], false);
    let (result, out) = cli_result(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert!(result.is_err(), "{out}");
    assert!(out.contains("default_profile: prod"), "{out}");
    assert!(out.contains(&format!("policy_setup: dev ({REAPPROVE})")), "{out}");
    Ok(())
}

/// The agent verifies and stamps exactly the digest the CLI approves and
/// readiness compares, for each `default_profile` the project moves through.
#[test]
fn agent_and_cli_agree_on_the_approved_digest() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let project = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let local = test_context_with_key_store(&project, keys.clone());
    cli(&local, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
    fs::write(project.path().join(".env"), "API_KEY=digest-fixture-value\n")?;
    cli(&local, &["import", ".env", "--keep"])?;
    cli(&local, &["profile", "create", "prod"])?;
    let agent_dir = tempfile::Builder::new().prefix("r").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let ctx = RuntimeContext {
        agent_data_dir: Some(agent_dir.path().into()),
        ..test_context_with_key_store(&project, keys)
    };
    let agent = FixtureAgent::start(&ctx)?;
    let result = (|| -> TestResult {
        FixtureAgent::unlock(&ctx)?;
        cli(&ctx, &["policy", "add", "dev", "--", "/bin/sh", "-c", "exit 0"])?;
        for (profile, needs_refresh) in [("dev", false), ("prod", true), ("dev", true)] {
            set_default_profile(&ctx, profile)?;
            let live = locket_core::policy::policy_source_digest(&live_toml(&ctx)?, "dev")?;
            if needs_refresh {
                assert_ne!(approved_digest(&ctx, "dev")?, live, "{profile}");
                let before = run_policy_rows(&ctx)?.len();
                let (result, out) = cli_result(&ctx, &["run", "dev"])?;
                assert!(result.is_err() || result == Ok(1), "{profile}: {out}");
                assert!(
                    run_policy_rows(&ctx)?
                        .iter()
                        .skip(before)
                        .all(|(status, _)| status != "SUCCESS"),
                    "{profile}"
                );
                let reader = ScriptedReader::new(&["dev"], true);
                let refresh = RuntimeContext { confirmation_reader: reader, ..ctx.clone() };
                let (_, out) = cli(&refresh, &["policy", "refresh", "dev"])?;
                assert!(out.contains(&format!("default_profile: {profile}")), "{out}");
            }
            assert_eq!(approved_digest(&ctx, "dev")?, live, "{profile}");
            let (code, out) = cli(&ctx, &["run", "dev"])?;
            assert_eq!(code, 0, "{profile}: {out}");
            let rows = run_policy_rows(&ctx)?;
            let (status, metadata) = rows.last().ok_or("RUN_POLICY row")?;
            assert_eq!(status, "SUCCESS", "{profile}");
            assert_eq!(metadata["policy_digest"], json!(live), "{profile}");
        }
        Ok(())
    })();
    agent.stop()?;
    result
}

fn run_policy_rows(ctx: &RuntimeContext) -> TestResult<Vec<(String, serde_json::Value)>> {
    let store = locket_store::Store::open(&ctx.store_path)?;
    let mut statement = store.connection().prepare(
        "SELECT status, metadata_json FROM audit_log WHERE action = 'RUN_POLICY' ORDER BY sequence",
    )?;
    let rows = statement
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter()
        .map(|(status, metadata)| Ok((status, serde_json::from_str(&metadata)?)))
        .collect()
}
