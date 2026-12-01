use std::fs;
use std::path::Path;
use std::sync::Arc;

use clap::Parser;
use locket_core::LocketError;
use locket_platform::MasterKeyStore;
use serde_json::{Value, json};

use super::{cross_project::ProjectKeys, *};
use crate::{
    Cli, CliError, LOCKET_TOML, RuntimeContext, invalid_reference_error, run_with_context,
};

fn run_cli_args(context: &RuntimeContext, args: &[&str]) -> Result<String, CliError> {
    run_cli_result(context, args).map(|(_, output)| output)
}

fn run_cli_result(context: &RuntimeContext, args: &[&str]) -> Result<(u8, String), CliError> {
    let mut output = Vec::new();
    let mut full = vec!["locket"];
    full.extend_from_slice(args);
    let cli = Cli::try_parse_from(full).map_err(|err| invalid_reference_error(err.to_string()))?;
    let code = run_with_context(cli, context, &mut output)?;
    Ok((code, String::from_utf8_lossy(&output).into_owned()))
}

fn cli_json(
    context: &RuntimeContext,
    args: &[&str],
    expected_code: u8,
) -> Result<Value, Box<dyn std::error::Error>> {
    let (code, output) = run_cli_result(context, args)?;
    assert_eq!(code, expected_code, "{args:?}: {output}");
    Ok(serde_json::from_str(&output)?)
}

#[test]
fn exec_rejects_expired_local_and_linked_secrets_before_spawning()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::commands::secrets::expiry::SECRET_EXPIRED_MESSAGE;
    use locket_store::SecretExpiryPolicy;

    let workspace = tempdir()?;
    let context = test_context_with_key_store(&workspace, Arc::new(ProjectKeys::default()));
    run_cli_args(&context, &["init", "--name", "expiry-consumer", "--no-device", "--no-passkey"])?;
    run_cli_args(&context, &["set", "LOCAL_TOKEN"])?;
    run_cli_args(&context, &["set", "LOCAL_TOKEN", "--source", "machine-local"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "GLOBAL_TOKEN"])?;
    run_cli_args(&context, &["link", "LINKED_TOKEN", "@shared/GLOBAL_TOKEN"])?;

    let store = crate::open_store(&context)?;
    let project = crate::require_project(&context)?;
    let profile = crate::default_profile(&store, &project.config)?;
    for (name, linked, source) in
        [("LOCAL_TOKEN", false, "machine-local"), ("LINKED_TOKEN", true, "user-local")]
    {
        let selected = store
            .resolve_effective_secret(&profile.project_id, &profile.id, name)?
            .ok_or("missing selected secret metadata")?;
        assert_eq!(selected.linked, linked);
        assert_eq!(selected.secret.source, source);
        let expired = SecretExpiryPolicy { expires_at: Some(1), rotate_after_days: None };
        assert!(store.set_secret_expiry_policy(&selected.secret.id, expired, 2)?);

        for selection in [["--secret", name], ["--all", "--force"]] {
            let args = ["exec", selection[0], selection[1], "--", test_true()];
            let error = run_cli_args(&context, &args).err().ok_or("expected expiry refusal")?;
            assert_eq!(error.locket_kind(), Some(LocketError::MetadataInvalid));
            assert_eq!(error.to_string(), SECRET_EXPIRED_MESSAGE);
        }
        assert!(store.set_secret_expiry_policy(
            &selected.secret.id,
            SecretExpiryPolicy::default(),
            3
        )?);
    }

    let sessions: u32 =
        store
            .connection()
            .query_row("SELECT count(*) FROM runtime_sessions", [], |row| row.get(0))?;
    assert_eq!(sessions, 0);
    assert_eq!(run_cli_result(&context, &["exec", "--all", "--force", "--", test_true()])?.0, 0);
    Ok(())
}

#[test]
fn link_and_unlink_report_mutations_denials_and_usage_changes()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let initial_value = "first-fixture-value";
    let changed_value = "second-fixture-value";
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, initial_value)
    };
    let changed = RuntimeContext {
        secret_value_reader: Arc::new(StaticSecretValueReader::new(changed_value)),
        ..context.clone()
    };
    run_cli_args(&context, &["init", "--name", "link-consumer", "--profile", "dev"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "FIRST"])?;
    run_cli_args(&changed, &["shared", "set", "SECOND"])?;

    let missing = cli_json(
        &context,
        &["link", "RPC", "@shared/MISSING", "--json"],
        LocketError::SecretNotFound.exit_code(),
    )?;
    assert_eq!(missing["error"]["code"], "SecretNotFound");
    assert_eq!(missing["error"]["message"], "secret MISSING not found in @shared");
    assert_eq!(
        run_cli_args(&context, &["link", "RPC", "@shared/FIRST"])?.trim(),
        "linked RPC -> @shared/FIRST (profile=dev)",
    );
    let usage = run_cli_args(&context, &["shared", "usages", "FIRST"])?;
    assert_eq!(
        usage,
        "@shared/FIRST is used by 1 project link(s):\n  link-consumer (dev) -> RPC\n"
    );
    assert_eq!(
        run_cli_args(&context, &["get", "RPC", "--reveal", "--force"])?.trim(),
        initial_value,
    );

    let relink = cli_json(&context, &["link", "RPC", "SECOND", "--json"], 0)?;
    assert_eq!(relink["local_name"], "RPC");
    assert_eq!(relink["target_secret_name"], "SECOND");
    assert_eq!(relink["profile"], "dev");
    let old = cli_json(&context, &["shared", "usages", "FIRST", "--json"], 0)?;
    assert_eq!(old["usage_count"], 0);
    assert_eq!(old["usages"], json!([]));
    assert_eq!(
        run_cli_args(&context, &["get", "RPC", "--reveal", "--force"])?.trim(),
        changed_value,
    );
    assert_eq!(run_cli_args(&context, &["unlink", "RPC"])?.trim(), "unlinked RPC");
    assert_eq!(
        run_cli_args(&context, &["shared", "usages", "SECOND"])?.trim(),
        "@shared/SECOND: not linked by any project",
    );

    let missing = run_cli_args(&context, &["unlink", "RPC"]);
    assert!(matches!(missing, Err(CliError::Typed { kind: LocketError::SecretNotFound, message })
        if message == "no shared link found for RPC"));
    let missing =
        cli_json(&context, &["unlink", "RPC", "--json"], LocketError::SecretNotFound.exit_code())?;
    assert_eq!(missing["error"]["code"], "SecretNotFound");

    let project = crate::require_project(&context)?;
    let store = crate::open_store(&context)?;
    assert!(store.set_profile_dangerous(project.config.project_id.as_str(), "dev", true)?);
    let denied = run_cli_args(&context, &["link", "RPC", "FIRST"]);
    assert!(
        matches!(denied, Err(CliError::Typed { kind: LocketError::DangerousProfileConfirmationRequired, message })
        if message.contains("--use-dangerous"))
    );
    cli_json(&context, &["link", "RPC", "FIRST", "--use-dangerous", "--json"], 0)?;
    let denied = cli_json(
        &context,
        &["unlink", "RPC", "--json"],
        LocketError::DangerousProfileConfirmationRequired.exit_code(),
    )?;
    assert_eq!(denied["error"]["code"], "DangerousProfileConfirmationRequired");
    let usage = run_cli_args(&context, &["shared", "usages", "FIRST"])?;
    assert!(usage.contains("link-consumer (dev [dangerous]) -> RPC"));
    let removed = cli_json(&context, &["unlink", "RPC", "--use-dangerous", "--json"], 0)?;
    assert_eq!(removed, json!({"local_name": "RPC", "profile": "dev", "unlinked": true}));
    let usage = cli_json(&context, &["shared", "usages", "FIRST", "--json"], 0)?;
    assert_eq!(usage["usage_count"], 0);
    Ok(())
}

#[test]
fn promote_keeps_local_values_and_needs_overwrite_for_a_conflict()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, "global-before-overwrite")
    };
    let changed = RuntimeContext {
        secret_value_reader: Arc::new(StaticSecretValueReader::new("local-promotion-value")),
        ..context.clone()
    };
    run_cli_args(&context, &["init", "--name", "promotion-source"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "EXISTING"])?;
    run_cli_args(&changed, &["set", "LOCAL"])?;

    let missing = cli_json(
        &context,
        &["promote", "MISSING", "--json"],
        LocketError::SecretNotFound.exit_code(),
    )?;
    assert_eq!(missing["error"]["code"], "SecretNotFound");
    let conflict = run_cli_args(&context, &["promote", "LOCAL", "--as", "@shared/EXISTING"]);
    assert!(
        matches!(conflict, Err(CliError::Typed { kind: LocketError::SecretAlreadyExists, message })
        if message.contains("--overwrite"))
    );
    let shared = || run_cli_args(&context, &["shared", "get", "EXISTING", "--reveal", "--force"]);
    assert_eq!(shared()?.trim(), "global-before-overwrite");

    let keep = run_cli_args(&context, &["promote", "LOCAL", "--keep-local"])?;
    assert_eq!(keep.trim(), "promoted LOCAL -> @shared/LOCAL (create, v1) (kept local copy)");
    let usages = cli_json(&context, &["shared", "usages", "LOCAL", "--json"], 0)?;
    assert_eq!(usages["usage_count"], 0);
    assert_eq!(
        run_cli_args(&context, &["get", "LOCAL", "--reveal", "--force"])?.trim(),
        "local-promotion-value",
    );
    let overwritten =
        cli_json(&context, &["promote", "LOCAL", "--as", "EXISTING", "--overwrite", "--json"], 0)?;
    assert_eq!(overwritten["action"], "rotate");
    assert_eq!(overwritten["version"], 2);
    assert_eq!(overwritten["linked"], true);
    assert!(!overwritten.to_string().contains("local-promotion-value"));
    assert_eq!(shared()?.trim(), "local-promotion-value");
    let usages = cli_json(&context, &["shared", "usages", "EXISTING", "--json"], 0)?;
    assert_eq!(usages["usages"][0]["local_name"], "LOCAL");
    Ok(())
}

#[test]
fn duplicates_reindex_backfills_an_older_secret_and_reports_only_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let value = "duplicate-secret-canary";
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, value)
    };
    run_cli_args(&context, &["init", "--name", "pre-index-project", "--profile", "dev"])?;
    // This write predates the Global Vault fingerprint key.
    run_cli_args(&context, &["set", "OLD_LOCAL"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "CURRENT_SHARED"])?;
    assert_eq!(
        run_cli_args(&context, &["duplicates"])?.trim(),
        "no duplicate secret values detected",
    );
    let empty = cli_json(&context, &["duplicates", "--json"], 0)?;
    assert_eq!(empty, json!({"reindexed": 0, "group_count": 0, "groups": []}));

    let reindexed = cli_json(&context, &["duplicates", "--reindex", "--json"], 0)?;
    assert_eq!(reindexed["reindexed"], 2);
    assert_eq!(reindexed["group_count"], 1);
    assert_eq!(reindexed["groups"][0]["count"], 2);
    assert!(!reindexed.to_string().contains("dedup_tag"));
    assert!(!reindexed.to_string().contains(value));

    let text = run_cli_args(&context, &["duplicates"])?;
    assert!(text.contains("found 1 duplicate value group(s) (metadata only)"));
    assert!(text.contains("dup-1 (2 copies)"));
    assert!(text.contains("pre-index-project / dev / OLD_LOCAL (user-local)"));
    assert!(text.contains("@shared / default / CURRENT_SHARED (user-local)"));
    assert!(!text.contains(value));
    Ok(())
}

fn add_check_policy(root: &Path) -> Result<(), Box<dyn std::error::Error>> {
    let path = root.join(LOCKET_TOML);
    let policy = fs::read_to_string(&path)?;
    let argv = toml::Value::try_from(vec![
        test_shell(),
        "-c",
        r#"printf '%s' "$RPC_URL" > received-rpc"#,
    ])?;
    fs::write(
        path,
        format!("{policy}\n[commands.check]\nargv={argv}\nrequired_secrets=['RPC_URL']\n"),
    )?;
    Ok(())
}

#[cfg(unix)]
#[test]
fn approved_run_and_compose_unlock_the_global_and_project_vaults_in_one_prompt()
-> Result<(), Box<dyn std::error::Error>> {
    use super::agent_fixture::FixtureAgent;
    use super::e2e_policy_run::ExecutionVerifier;
    use crate::runtime::prompts::with_auto_unlock_gate;

    let directory = tempdir()?;
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&directory, "shared-autounlock-fixture")
    };
    for args in [
        &["init", "--name", "app", "--profile", "dev"][..],
        &["shared", "init"],
        &["shared", "set", "SHARED_TOKEN"],
        &["link", "RPC_URL", "@shared/SHARED_TOKEN"],
    ] {
        run_cli_args(&context, args)?;
    }
    add_check_policy(&context.cwd)?;
    approve_test_policy(&context, "check")?;
    let project = crate::require_project(&context)?;
    let store = crate::open_store(&context)?;
    let global =
        crate::commands::discovery::global_vault_project(&store)?.ok_or("Global Vault missing")?;
    let context = RuntimeContext { agent_data_dir: Some(directory.path().into()), ..context };
    fs::set_permissions(
        directory.path(),
        <fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o700),
    )?;
    let (sender, prompts) = std::sync::mpsc::channel();
    let agent = FixtureAgent::start_with(&context, |state| {
        state.with_user_verifier(Arc::new(ExecutionVerifier { prompts: sender, allow: true }))
    })?;
    agent.seed_policy_metadata(&context)?;
    let result = (|| -> Result<(), Box<dyn std::error::Error>> {
        with_auto_unlock_gate(true, || run_cli_args(&context, &["run", "check"]))?;
        assert_eq!(
            fs::read_to_string(context.cwd.join("received-rpc"))?,
            "shared-autounlock-fixture"
        );
        assert!(agent.is_unlocked(project.config.project_id.as_str())?);
        assert!(agent.is_unlocked(&global.id)?);
        let reason = prompts.try_recv()?.reason;
        assert!(reason.contains("app (dev), Global Vault (default)"), "{reason}");
        assert!(reason.contains("policy check"), "{reason}");
        assert!(prompts.try_recv().is_err());

        assert_eq!(agent.expire_all_unlocks()?, 2);
        let argv = ["docker", "compose", "--profile", "fixture", "up", "private-service"]
            .map(str::to_owned);
        let mut env = locket_exec::EnvMap::new();
        env.insert(
            "DOCKER_HOST".to_owned(),
            locket_exec::env_value("unix:///var/run/docker.sock".to_owned()),
        );
        let compose = |enabled| {
            with_auto_unlock_gate(enabled, || {
                crate::commands::exec::docker::prepare_compose_policy_execution(
                    &context,
                    "check",
                    &argv,
                    env.clone(),
                )
            })
        };
        let error =
            compose(false).err().ok_or("locked Compose requires an interactive terminal")?;
        assert_eq!(error.exit_code(), LocketError::UnlockRequired.exit_code());
        assert!(error.to_string().contains("locket unlock --shared"));
        assert!(prompts.try_recv().is_err());
        let plan = compose(true)?;
        assert_eq!(plan.plan.injected_names, ["RPC_URL"]);
        let reason = prompts.try_recv()?.reason;
        assert!(reason.contains("app (dev), Global Vault (default)"), "{reason}");
        assert!(reason.contains("\"docker compose up\" on the local Docker daemon"), "{reason}");
        assert!(!reason.contains("private-service"), "{reason}");
        assert!(prompts.try_recv().is_err());
        Ok(())
    })();
    agent.stop()?;
    result
}

#[test]
#[allow(clippy::too_many_lines)] // Keep the cross-project sequence in one fixture.
fn rpc_url_multi_repo_dedup_promote_rotate_import_link_and_unlink_delete()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let store_path = workspace.path().join("store.db");
    let config_path = workspace.path().join("config.toml");
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> = Arc::new(ProjectKeys::default());
    let repo_a = workspace.path().join("foundry");
    let repo_b = workspace.path().join("frontend");
    let repo_c = workspace.path().join("indexer");
    fs::create_dir_all(&repo_a)?;
    fs::create_dir_all(&repo_b)?;
    fs::create_dir_all(&repo_c)?;

    let make_ctx = |cwd: &Path, secret_value: &str| RuntimeContext {
        cwd: cwd.to_path_buf(),
        store_path: store_path.clone(),
        config_path: config_path.clone(),
        key_store: Arc::clone(&key_store),
        secret_value_reader: Arc::new(StaticSecretValueReader::new(secret_value)),
        confirmation_reader: Arc::new(StaticConfirmationReader::new("n")),
        ..test_context(&workspace)
    };

    let rpc_v1 = "https://eth-mainnet.example.invalid/v2/rpc-v1-key";
    let rpc_v2 = "https://eth-mainnet.example.invalid/v2/rpc-v2-rotated";

    let ctx_a = make_ctx(&repo_a, rpc_v2);
    let ctx_b = make_ctx(&repo_b, rpc_v2);
    let ctx_c = make_ctx(&repo_c, rpc_v2);

    run_cli_args(&ctx_a, &["shared", "init"])?;
    run_cli_args(&ctx_a, &["init", "--name", "foundry"])?;
    run_cli_args(&ctx_b, &["init", "--name", "frontend"])?;
    run_cli_args(&ctx_c, &["init", "--name", "indexer"])?;
    add_check_policy(&repo_a)?;
    approve_test_policy(&ctx_a, "check")?;
    let policy = fs::read(repo_a.join(LOCKET_TOML))?;

    // 1. Import identical RPC URL under different env var names in Repo A and Repo B.
    fs::write(repo_a.join(".env"), format!("RPC_URL={rpc_v1}\n"))?;
    fs::write(repo_b.join(".env"), format!("MAINNET_RPC_URL={rpc_v1}\n"))?;
    run_cli_args(&ctx_a, &["import", ".env", "--keep"])?;
    run_cli_args(&ctx_b, &["import", ".env", "--keep"])?;

    // 2. `locket duplicates --json` detects the cross-project repeat across different names.
    let dup_json: serde_json::Value =
        serde_json::from_str(&run_cli_args(&ctx_a, &["duplicates", "--json"])?)?;
    assert_eq!(dup_json["group_count"], 1);
    assert_eq!(dup_json["groups"][0]["count"], 2);

    // 3. Promote RPC_URL -> @shared/ALCHEMY_MAINNET_RPC and consolidate duplicates.
    let promoted_json: serde_json::Value = serde_json::from_str(&run_cli_args(
        &ctx_a,
        &[
            "promote",
            "RPC_URL",
            "--as",
            "ALCHEMY_MAINNET_RPC",
            "--consolidate-duplicates",
            "--json",
        ],
    )?)?;
    assert_eq!(promoted_json["target_secret_name"], "ALCHEMY_MAINNET_RPC");
    assert_eq!(promoted_json["linked"], true);
    assert_eq!(promoted_json["consolidated_count"], 1);

    // Zero duplicate copies remain after consolidation.
    let dup_after: serde_json::Value =
        serde_json::from_str(&run_cli_args(&ctx_a, &["duplicates", "--json"])?)?;
    assert_eq!(dup_after["group_count"], 0);

    let resolved = crate::require_project(&ctx_a)?;
    let effective = crate::load_effective_command_policy(&resolved, "check", &ctx_a.cwd)?;
    let (_, _, docker_env) = crate::commands::exec::docker::resolve_policy_locket_env(
        &ctx_a,
        &crate::open_store(&ctx_a)?,
        &resolved,
        &effective,
        &effective.policy,
    )?;
    assert_eq!(docker_env.get("RPC_URL").map(|value| value.as_str()), Some(rpc_v1));
    assert!(!docker_env.contains_key("ALCHEMY_MAINNET_RPC"));

    // 4. Both Repo A (RPC_URL) and Repo B (MAINNET_RPC_URL) receive rpc_v1 via `locket get --reveal`.
    assert_eq!(run_cli_args(&ctx_a, &["get", "RPC_URL", "--reveal", "--force"])?.trim(), rpc_v1);
    assert_eq!(
        run_cli_args(&ctx_b, &["get", "MAINNET_RPC_URL", "--reveal", "--force"])?.trim(),
        rpc_v1
    );

    let received = repo_a.join("received-rpc");
    run_cli_args(&ctx_a, &["run", "check"])?;
    assert_eq!(fs::read_to_string(&received)?, rpc_v1);
    fs::remove_file(&received)?;

    // The same approved policy picks up the current Global Vault version.
    run_cli_args(&ctx_a, &["shared", "rotate", "ALCHEMY_MAINNET_RPC"])?;
    run_cli_args(&ctx_a, &["run", "check"])?;
    assert_eq!(fs::read_to_string(&received)?, rpc_v2);
    assert_eq!(fs::read(repo_a.join(LOCKET_TOML))?, policy);
    assert_eq!(run_cli_args(&ctx_a, &["get", "RPC_URL", "--reveal", "--force"])?.trim(), rpc_v2);
    assert_eq!(
        run_cli_args(&ctx_b, &["get", "MAINNET_RPC_URL", "--reveal", "--force"])?.trim(),
        rpc_v2
    );

    // 6. Import same URL into Repo C under ETH_RPC_URL with --link-shared -> links directly!
    fs::write(repo_c.join(".env"), format!("ETH_RPC_URL={rpc_v2}\n"))?;
    let mut dry =
        cli_json(&ctx_c, &["import", ".env", "--keep", "--link-shared", "--dry-run", "--json"], 0)?;
    assert_eq!(dry["dry_run"], true);
    let import_c = cli_json(&ctx_c, &["import", ".env", "--keep", "--link-shared", "--json"], 0)?;
    // Nothing was skipped, so the preview vouches for every value.
    assert_eq!(dry["values_compared"], true);
    dry["dry_run"] = json!(false);
    dry.as_object_mut().ok_or("dry run report")?.remove("values_compared");
    assert_eq!(dry, import_c);
    assert_eq!(import_c["linked_names"], json!(["ETH_RPC_URL"]));
    for (repo, name) in [(&repo_a, "RPC_URL"), (&repo_c, "ETH_RPC_URL")] {
        assert!(
            fs::read_to_string(repo.join(".env.example"))?
                .lines()
                .any(|line| line == format!("{name}="))
        );
    }
    assert_eq!(import_c["linked"], 1);
    assert_eq!(import_c["imported"], 0);
    assert_eq!(
        run_cli_args(&ctx_c, &["get", "ETH_RPC_URL", "--reveal", "--force"])?.trim(),
        rpc_v2
    );

    // 7. `locket shared usages` shows all 3 linked projects and their local var names.
    let usages: serde_json::Value = serde_json::from_str(&run_cli_args(
        &ctx_a,
        &["shared", "usages", "ALCHEMY_MAINNET_RPC", "--json"],
    )?)?;
    assert_eq!(usages["usage_count"], 3);

    // 8. `locket shared rm` warns and fails without --unlink-all.
    let Err(err) = run_cli_args(&ctx_a, &["shared", "rm", "ALCHEMY_MAINNET_RPC"]) else {
        return Err("rm without --unlink-all must warn and fail".into());
    };
    let msg = err.to_string();
    assert!(msg.contains("linked by 3 project(s)"), "{msg}");
    assert!(msg.contains("--unlink-all"), "{msg}");

    // 9. `locket shared rm --unlink-all` removes @shared entry and unlinks all 3 projects at once!
    let removed = run_cli_args(&ctx_a, &["shared", "rm", "ALCHEMY_MAINNET_RPC", "--unlink-all"])?;
    assert!(removed.contains("unlinked 3 project link(s)"), "{removed}");
    let store = crate::open_store(&ctx_a)?;
    for (ctx, alias) in [(&ctx_a, "RPC_URL"), (&ctx_b, "MAINNET_RPC_URL"), (&ctx_c, "ETH_RPC_URL")]
    {
        let project = crate::require_project(ctx)?.config.project_id.into_string();
        let key = crate::load_project_key(ctx, &store, &project, locket_crypto::KeyPurpose::Audit)?;
        assert!(store.verify_audit_chain_read_only(&project, key.as_ref())?.hmac_ok);
        let audits: Vec<_> = store
            .list_exportable_audit_rows(&project)?
            .into_iter()
            .filter(|row| row.action == "SECRET_UNLINK")
            .collect();
        assert_eq!(audits.len(), 1);
        assert_eq!(audits[0].secret_name.as_deref(), Some(alias));
    }
    assert!(run_cli_args(&ctx_a, &["get", "RPC_URL", "--reveal", "--force"]).is_err());
    assert!(run_cli_args(&ctx_b, &["get", "MAINNET_RPC_URL", "--reveal", "--force"]).is_err());
    assert!(run_cli_args(&ctx_c, &["get", "ETH_RPC_URL", "--reveal", "--force"]).is_err());
    Ok(())
}

#[test]
fn rotate_warns_about_other_projects_with_the_previous_value()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source");
    let peer = workspace.path().join("peer");
    fs::create_dir(&source)?;
    fs::create_dir(&peer)?;
    let prior = "rotation-previous-value-canary";
    let replacement = "rotation-replacement-value-canary";
    let context = RuntimeContext {
        cwd: source,
        key_store: Arc::new(ProjectKeys::default()),
        secret_value_reader: Arc::new(StaticSecretValueReader::new(prior)),
        ..test_context(&workspace)
    };
    let peer_context = RuntimeContext { cwd: peer, ..context.clone() };

    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["init", "--name", "rotation-source"])?;
    run_cli_args(&peer_context, &["init", "--name", "rotation-peer"])?;
    run_cli_args(&context, &["set", "TOKEN"])?;
    run_cli_args(&peer_context, &["set", "OTHER_TOKEN"])?;

    let replacement_context = RuntimeContext {
        secret_value_reader: Arc::new(StaticSecretValueReader::new(replacement)),
        ..context
    };
    let output = run_cli_args(&replacement_context, &["rotate", "TOKEN"])?;
    assert!(!output.contains(prior));
    assert!(!output.contains(replacement));
    assert!(output.contains("rotated TOKEN"));
    assert!(output.contains("warning:"));
    assert!(output.contains("rotation-peer (dev) -> OTHER_TOKEN"));
    assert!(output.contains("locket promote TOKEN --consolidate-duplicates"));
    let second_rotation = run_cli_args(&replacement_context, &["rotate", "TOKEN"])?;
    assert!(!second_rotation.contains("warning:"));
    assert_eq!(
        run_cli_args(&peer_context, &["get", "OTHER_TOKEN", "--reveal", "--force"])?.trim(),
        prior,
    );
    Ok(())
}

#[test]
fn mcp_shared_links_use_metadata_only_and_import_modes() -> Result<(), Box<dyn std::error::Error>> {
    use serde_json::json;

    let workspace = tempfile::tempdir()?;
    let source = workspace.path().join("source");
    let peer = workspace.path().join("peer");
    fs::create_dir(&source)?;
    fs::create_dir(&peer)?;
    let shared_value = "mcp-global-vault-canary";
    let repeat_value = "mcp-repeat-value-canary";
    let context = RuntimeContext {
        cwd: source,
        key_store: Arc::new(ProjectKeys::default()),
        secret_value_reader: Arc::new(StaticSecretValueReader::new(shared_value)),
        ..test_context(&workspace)
    };
    let peer_context = RuntimeContext { cwd: peer, ..context.clone() };
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "GLOBAL_RPC"])?;
    run_cli_args(&context, &["init", "--name", "mcp-source"])?;
    run_cli_args(&peer_context, &["init", "--name", "mcp-peer"])?;
    fs::write(context.cwd.join(".env"), format!("DUPLICATE={repeat_value}\n"))?;
    fs::write(
        peer_context.cwd.join(".env"),
        format!("RPC_URL={shared_value}\nPEER_DUPLICATE={repeat_value}\n"),
    )?;

    let call = |tool, args: serde_json::Value| -> Result<_, Box<dyn std::error::Error>> {
        let payload = super::cross_project::mcp_call(&peer_context, tool, &args, None)?;
        let serialized = payload.to_string();
        assert!(!serialized.contains(shared_value));
        assert!(!serialized.contains(repeat_value));
        assert!(payload.get("dedup_tag").is_none());
        assert_eq!(payload["metadata_only"], true);
        Ok(payload)
    };
    run_cli_args(&context, &["import", ".env", "--keep"])?;
    run_cli_args(&peer_context, &["import", ".env", "--keep", "--only", "PEER_DUPLICATE"])?;
    let duplicates = call("locket_find_duplicates", json!({}))?;
    assert_eq!(duplicates["group_count"], 1);
    assert_eq!(duplicates["groups"][0]["count"], 2);
    assert!(!duplicates.to_string().contains("dedup_tag"));

    let linked = call(
        "locket_link_secret",
        json!({"project":"mcp-peer", "local_name":"MANUAL_RPC", "target_secret_name":"@shared/GLOBAL_RPC"}),
    )?;
    let usages = || call("locket_list_shared_usages", json!({"name":"GLOBAL_RPC"}));
    assert_eq!(usages()?["usages"][0]["link_id"], linked["link_id"]);
    assert_eq!(usages()?["usages"][0]["local_name"], "MANUAL_RPC");
    let removed =
        call("locket_unlink_secret", json!({"project":"mcp-peer", "local_name":"MANUAL_RPC"}))?;
    assert_eq!(removed["unlinked"], true);
    assert_eq!(usages()?["usage_count"], 0);

    let imported = call(
        "locket_import_env",
        json!({"project":"mcp-peer", "path":".env", "only":["RPC_URL"], "link_shared":true}),
    )?;
    assert_eq!(imported["linked"], 1);
    assert_eq!(imported["imported"], 0);
    assert_eq!(usages()?["usages"][0]["local_name"], "RPC_URL");

    fs::write(peer_context.cwd.join("promote.env"), format!("PROMOTED={repeat_value}\n"))?;
    let promoted = call(
        "locket_import_env",
        json!({"project":"mcp-peer", "path":"promote.env", "promote_duplicates":true}),
    )?;
    assert_eq!(promoted["promoted"], 1);
    assert_eq!(promoted["imported"], 0);
    let usages = call("locket_list_shared_usages", json!({"name":"PROMOTED"}))?;
    assert_eq!(usages["usages"][0]["local_name"], "PROMOTED");
    Ok(())
}

#[cfg(unix)]
#[test]
fn linked_cli_value_access_checks_the_live_agent_even_with_both_keys_available()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::runtime::prompts::with_auto_unlock_gate;
    use std::os::unix::{fs::PermissionsExt as _, net::UnixListener};
    use std::time::Duration;

    let workspace = tempfile::tempdir()?;
    let socket_dir = tempfile::tempdir()?;
    fs::set_permissions(socket_dir.path(), fs::Permissions::from_mode(0o700))?;
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, "linked-fixture-value")
    };
    run_cli_args(&context, &["init", "--name", "linked-consumer"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "ALCHEMY_MAINNET_RPC"])?;
    run_cli_args(&context, &["link", "RPC_URL", "ALCHEMY_MAINNET_RPC"])?;
    add_check_policy(&context.cwd)?;
    approve_test_policy(&context, "check")?;

    let resolved = crate::require_project(&context)?;
    let store = crate::open_store(&context)?;
    let shared =
        crate::commands::discovery::global_vault_project(&store)?.ok_or("missing Global Vault")?;
    // A fixture key store supplies the same CLI key access interface as the OS keychain.
    let shared_key = context.key_store.load_master_key(&shared.id)?;
    let consumer = resolved.config.project_id.to_string();
    let consumer_key = context.key_store.load_master_key(&consumer)?;
    let context = RuntimeContext { agent_data_dir: Some(socket_dir.path().into()), ..context };
    let listener = UnixListener::bind(crate::agent_socket_path(&context))?;
    listener.set_nonblocking(true)?;
    let now = i128::from(crate::now_unix_nanos()?);
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async {
            let listener = tokio::net::UnixListener::from_std(listener)?;
            let state = locket_agent::AgentSocketState::locked(env!("CARGO_PKG_VERSION"));
            state.unlock_cache.lock().await.insert(
                consumer.clone(),
                locket_agent::UnlockEntry::new(
                    consumer_key.to_vec(),
                    now,
                    Duration::from_secs(60),
                    locket_agent::UnlockMethod::OsKeychain,
                ),
            );
            // `run check` probes the agent once before its Global Vault check.
            for request in 0..10 {
                if request == 7 {
                    let mut cache = state.unlock_cache.lock().await;
                    cache.evict(&consumer);
                    cache.insert(
                        shared.id.clone(),
                        locket_agent::UnlockEntry::new(
                            shared_key.to_vec(),
                            now,
                            Duration::from_secs(60),
                            locket_agent::UnlockMethod::OsKeychain,
                        ),
                    );
                }
                let (stream, _) =
                    tokio::time::timeout(Duration::from_secs(3), listener.accept()).await??;
                let _ = locket_agent::handle_connection(stream, state.clone()).await;
            }
            Ok(())
        })
    });

    let get = run_cli_args(&context, &["get", "RPC_URL", "--reveal", "--force"]);
    let explicit = run_cli_args(
        &context,
        &["get", "RPC_URL", "--project", "linked-consumer", "--reveal", "--force"],
    );
    let run = with_auto_unlock_gate(false, || run_cli_args(&context, &["run", "check"]));
    let effective = crate::load_effective_command_policy(&resolved, "check", &context.cwd)?;
    let docker = crate::commands::exec::docker::resolve_policy_locket_env(
        &context,
        &store,
        &resolved,
        &effective,
        &effective.policy,
    );
    let source = workspace.path().join(".env");
    fs::write(&source, "RPC_URL=linked-fixture-value\n")?;
    let archive_args = ["import", ".env", "--archive", "backups", "--archive-if-matching"];
    let preview = run_cli_args(&context, &[&archive_args[..], &["--dry-run"]].concat());
    let consumer_locked = run_cli_args(&context, &["get", "RPC_URL", "--reveal", "--force"]);
    let archive = run_cli_args(&context, &archive_args);
    server.join().map_err(|_| "agent socket fixture panicked")??;
    for error in [get.err(), explicit.err(), run.err(), docker.err(), preview.err()] {
        assert!(matches!(
            error,
            Some(CliError::Typed { kind: locket_core::LocketError::UnlockRequired, message })
                if message.contains("locket unlock --shared") && !message.contains("linked-fixture-value"),
        ));
    }
    for (result, hint) in [(consumer_locked, "consuming project"), (archive, "`locket unlock`")] {
        assert!(matches!(
            result,
            Err(CliError::Typed { kind: locket_core::LocketError::UnlockRequired, message })
                if message.contains(hint) && !message.contains("linked-fixture-value"),
        ));
    }
    assert!(source.is_file() && !workspace.path().join("backups").exists());
    Ok(())
}

#[test]
fn cli_promote_audits_created_reused_and_rotated_targets_in_both_projects()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let context =
        RuntimeContext { key_store: Arc::new(ProjectKeys::default()), ..test_context(&workspace) };
    run_cli_args(&context, &["init", "--name", "promotion-source"])?;
    run_cli_args(&context, &["shared", "init"])?;
    for (name, value, operation, version) in [
        ("FIRST", "first", "create", 1),
        ("SECOND", "first", "reuse", 1),
        ("THIRD", "changed", "rotate", 2),
    ] {
        let writer = RuntimeContext {
            secret_value_reader: Arc::new(StaticSecretValueReader::new(value)),
            ..context.clone()
        };
        run_cli_args(&writer, &["set", name])?;
        let mut args = vec!["promote", name, "--as", "GLOBAL_TOKEN", "--json"];
        if operation == "rotate" {
            args.push("--overwrite");
        }
        let result: serde_json::Value = serde_json::from_str(&run_cli_args(&context, &args)?)?;
        assert_eq!(result["action"], operation);
        assert_eq!(result["version"], version);
    }
    let store = crate::open_store(&context)?;
    let resolved = crate::require_project(&context)?;
    let source = crate::default_profile(&store, &resolved.config)?;
    let shared =
        crate::commands::discovery::global_vault_project(&store)?.ok_or("missing Global Vault")?;
    let target = store.get_profile_by_name(&shared.id, "default")?.ok_or("missing profile")?;
    for profile in [&source, &target] {
        let key = crate::load_project_key(
            &context,
            &store,
            &profile.project_id,
            locket_crypto::KeyPurpose::Audit,
        )?;
        assert!(store.verify_audit_chain_read_only(&profile.project_id, key.as_ref())?.hmac_ok);
        let rows: Vec<_> = store
            .list_exportable_audit_rows(&profile.project_id)?
            .into_iter()
            .filter(|row| row.action == "SECRET_PROMOTE")
            .collect();
        assert_eq!(rows.len(), 3);
        for (row, (operation, version)) in
            rows.iter().zip([("create", 1), ("reuse", 1), ("rotate", 2)])
        {
            assert_eq!(row.profile_id.as_deref(), Some(profile.id.as_str()));
            let metadata: serde_json::Value = serde_json::from_str(&row.metadata_json)?;
            assert_eq!(metadata["operation"], operation);
            assert_eq!(metadata["secret_name"], "GLOBAL_TOKEN");
            assert_eq!(metadata["target_version"], version);
            assert_eq!(metadata["from_project_id"], source.project_id);
            assert_eq!(metadata["from_profile_id"], source.id);
            assert_eq!(metadata["to_project_id"], target.project_id);
            assert_eq!(metadata["to_profile_id"], target.id);
        }
    }
    Ok(())
}

#[test]
fn import_shared_requires_an_available_vault_and_overwrite_for_collisions()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, "old-local-value")
    };
    let changed = RuntimeContext {
        secret_value_reader: Arc::new(StaticSecretValueReader::new("incoming-fixture-value")),
        ..context.clone()
    };
    run_cli_args(&context, &["init", "--name", "consumer"])?;
    fs::write(
        workspace.path().join(".env"),
        "SHADOW=incoming-fixture-value\nRETARGET=incoming-fixture-value\n",
    )?;
    for flag in ["--link-shared", "--promote-duplicates"] {
        let failure = cli_json(&context, &["import", ".env", flag, "--dry-run", "--json"], 64)?;
        assert_eq!(failure["error"]["code"], "SharedVaultNotInitialized");
        assert_eq!(
            failure["error"]["message"],
            "Global Vault (@shared) is not initialized; run `locket shared init` first"
        );
    }

    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "OLD_TARGET"])?;
    run_cli_args(&changed, &["shared", "set", "NEW_TARGET"])?;
    run_cli_args(&context, &["set", "SHADOW", "--source", "machine-local"])?;
    run_cli_args(&context, &["link", "RETARGET", "OLD_TARGET"])?;

    for args in [
        &["import", ".env", "--link-shared", "--dry-run", "--json"][..],
        &["import", ".env", "--link-shared", "--json"][..],
    ] {
        let outcome = cli_json(&context, args, 0)?;
        assert_eq!(outcome["skipped_names"], json!(["RETARGET", "SHADOW"]));
    }
    for name in ["SHADOW", "RETARGET"] {
        assert_eq!(
            run_cli_args(&context, &["get", name, "--reveal", "--force"])?.trim(),
            "old-local-value"
        );
    }
    let outcome =
        cli_json(&context, &["import", ".env", "--link-shared", "--overwrite", "--json"], 0)?;
    assert_eq!(outcome["linked_names"], json!(["RETARGET", "SHADOW"]));
    for name in ["SHADOW", "RETARGET"] {
        assert_eq!(
            run_cli_args(&context, &["get", name, "--reveal", "--force"])?.trim(),
            "incoming-fixture-value"
        );
    }

    let (shared, _) =
        crate::commands::secrets::links::shared_vault_target(&crate::open_store(&context)?)?;
    context.key_store.delete_master_key(&shared.id)?;
    context.master_key_cache.clear();
    for flag in ["--link-shared", "--promote-duplicates"] {
        let failure = cli_json(
            &context,
            &["import", ".env", flag, "--json"],
            LocketError::UnlockRequired.exit_code(),
        )?;
        assert_eq!(failure["error"]["code"], "UnlockRequired");
    }
    Ok(())
}

#[test]
fn import_with_only_shared_links_can_delete_the_source() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let input = "shared-link-delete-fixture";
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        secret_value_reader: Arc::new(StaticSecretValueReader::new(input)),
        ..test_context_with_confirmation(&workspace, "delete .env\n")
    };
    run_cli_args(&context, &["init", "--no-device", "--no-passkey"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "TOKEN"])?;
    let source = workspace.path().join(".env");
    fs::write(&source, format!("LINKED_TOKEN={input}\n"))?;

    let output = run_cli_args(&context, &["import", ".env", "--link-shared"])?;
    assert!(output.contains("imported: 0"));
    assert!(output.contains("linked: 1"));
    assert!(output.contains("delete_env: deleted"));
    assert!(!output.contains(input));
    assert!(!source.exists());
    Ok(())
}

#[test]
fn import_archive_if_matching_verifies_existing_shared_aliases()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    let value = "shared-link-archive-fixture";
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, value)
    };
    run_cli_args(&context, &["init", "--no-device", "--no-passkey"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "TOKEN"])?;
    run_cli_args(&context, &["link", "ALIAS", "TOKEN"])?;
    let source = workspace.path().join(".env");
    let contents = format!("ALIAS={value}\n");
    fs::write(&source, &contents)?;
    let backup = outside.path().join("backups");
    let directory = backup.to_str().ok_or("archive path must be UTF-8")?;
    let args = ["import", ".env", "--archive", directory, "--archive-if-matching", "--json"];
    for link_shared in [false, true] {
        let mut preview = args.to_vec();
        preview.push("--dry-run");
        if link_shared {
            preview.push("--link-shared");
        }
        let (code, output) = run_cli_result(&context, &preview)?;
        assert_eq!(code, 0);
        assert!(!output.contains(value));
        let report: Value = serde_json::from_str(&output)?;
        assert_eq!(report["skipped_names"], json!(["ALIAS"]));
        assert_eq!(report["verified_matching_names"], json!(["ALIAS"]));
        assert_eq!(report["verified_matching"], 1);
        assert_eq!(report["delete_env"], "would-archive");
        assert!(report.get("linked").is_none());
        assert!(fs::read(&source)?.as_slice().eq(contents.as_bytes()), "source changed");
        assert!(!backup.exists());
    }
    let (code, output) = run_cli_result(&context, &args)?;
    assert_eq!(code, 0);
    assert!(!output.contains(value));
    let report: Value = serde_json::from_str(&output)?;
    assert_eq!(report["verified_matching_names"], json!(["ALIAS"]));
    assert_eq!(report["delete_env"], "archived");
    assert_eq!(report["imported"], 0);
    let destination = report["archived_to"].as_str().ok_or("missing archive path")?;
    assert!(fs::read(destination)?.as_slice().eq(contents.as_bytes()), "backup bytes changed");
    assert!(!source.exists());
    Ok(())
}

#[test]
fn link_shared_archive_keeps_the_file_when_the_linked_value_differs()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    let file_value = "link-archive-file-fixture";
    let vault_value = "link-archive-vault-fixture";
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, vault_value)
    };
    run_cli_args(&context, &["init", "--no-device", "--no-passkey"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "TOKEN"])?;
    // A stale fingerprint row claims @shared/TOKEN holds the file's value; it does not.
    let store = crate::open_store(&context)?;
    let (_, shared) = crate::commands::secrets::links::shared_vault_target(&store)?;
    let target = store
        .get_active_secret(&shared.project_id, &shared.id, "TOKEN", "user-local")?
        .ok_or("missing shared secret")?;
    let key = crate::commands::secrets::links::try_load_shared_fingerprint_key_non_interactive(
        &context, &store,
    )
    .ok_or("missing fingerprint key")?;
    let tag = locket_crypto::local_dedup_tag_v1(&key, file_value)?;
    store.upsert_local_value_fingerprint(&target.id, target.current_version, &tag, 1)?;
    let source = workspace.path().join(".env");
    let contents = format!("LINKED={file_value}\n");
    fs::write(&source, &contents)?;
    let backup = outside.path().join("backups");
    let directory = backup.to_str().ok_or("archive path must be UTF-8")?;

    for dry_run in [true, false] {
        let mut args = vec!["import", ".env", "--link-shared", "--archive", directory, "--json"];
        if dry_run {
            args.push("--dry-run");
        }
        let (code, output) = run_cli_result(&context, &args)?;
        assert_eq!(code, 0, "{output}");
        assert!(!output.contains(file_value) && !output.contains(vault_value));
        let report: Value = serde_json::from_str(&output)?;
        assert_eq!(report["linked_names"], json!(["LINKED"]), "{report}");
        assert_eq!(report["unserved_names"], json!(["LINKED"]), "{report}");
        assert_eq!(report["mismatched_names"], json!(["LINKED"]), "{report}");
        assert_eq!(report["delete_env"], "kept", "{report}");
        let reason = report["archive_blocked_reason"].as_str().ok_or("missing reason")?;
        assert!(reason.ends_with(": LINKED"), "{reason}");
        assert!(fs::read(&source)?.as_slice().eq(contents.as_bytes()), "source changed");
        assert!(!backup.exists());
    }
    Ok(())
}

#[test]
fn link_shared_skips_a_team_managed_value_without_overwrite()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let value = "team-link-fixture";
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, value)
    };
    run_cli_args(&context, &["init", "--no-device", "--no-passkey"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "TOKEN"])?;
    run_cli_args(&context, &["set", "TEAM", "--source", "team-managed"])?;
    fs::write(workspace.path().join(".env"), format!("TEAM={value}\n"))?;
    let store = crate::open_store(&context)?;
    let project_id = crate::require_project(&context)?.config.project_id.as_str().to_owned();
    let profile = store.list_profiles(&project_id)?.into_iter().next().ok_or("missing profile")?;

    for dry_run in [true, false] {
        let mut args = vec!["import", ".env", "--link-shared", "--keep", "--json"];
        if dry_run {
            args.push("--dry-run");
        }
        let report = cli_json(&context, &args, 0)?;
        assert_eq!(report["skipped_names"], json!(["TEAM"]), "{report}");
        assert!(report.get("linked_names").is_none(), "{report}");
        assert!(store.get_secret_link(&project_id, &profile.id, "TEAM")?.is_none());
    }
    assert_eq!(run_cli_args(&context, &["get", "TEAM", "--reveal", "--force"])?.trim(), value);
    let report =
        cli_json(&context, &["import", ".env", "--link-shared", "--overwrite", "--json"], 0)?;
    assert_eq!(report["linked_names"], json!(["TEAM"]), "{report}");
    assert!(store.get_secret_link(&project_id, &profile.id, "TEAM")?.is_some());
    assert!(store.get_active_secret(&project_id, &profile.id, "TEAM", "team-managed")?.is_some());
    Ok(())
}

#[test]
fn promoted_duplicates_are_verified_for_an_archive() -> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let outside = tempfile::tempdir()?;
    let value = "promote-archive-fixture";
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, value)
    };
    run_cli_args(&context, &["init", "--name", "prior-match"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["set", "SOURCE_TOKEN"])?;
    let consumer_root = tempfile::tempdir()?;
    let consumer = RuntimeContext { cwd: consumer_root.path().into(), ..context };
    run_cli_args(&consumer, &["init", "--name", "consumer"])?;
    let source = consumer_root.path().join(".env");
    fs::write(&source, format!("NEW_TOKEN={value}\n"))?;
    let backup = outside.path().join("backups");
    let directory = backup.to_str().ok_or("archive path must be UTF-8")?;
    let args = ["import", ".env", "--promote-duplicates", "--archive", directory, "--json"];

    let mut preview = args.to_vec();
    preview.push("--dry-run");
    let report = cli_json(&consumer, &preview, 0)?;
    assert_eq!(report["promoted_names"], json!(["NEW_TOKEN"]), "{report}");
    assert!(report.get("unserved_names").is_none(), "{report}");
    assert_eq!(report["delete_env"], "would-archive", "{report}");
    let report = cli_json(&consumer, &args, 0)?;
    assert_eq!(report["promoted_names"], json!(["NEW_TOKEN"]), "{report}");
    assert!(report.get("unserved_names").is_none(), "{report}");
    assert_eq!(report["delete_env"], "archived", "{report}");
    assert!(!source.exists());
    assert_eq!(
        run_cli_args(&consumer, &["get", "NEW_TOKEN", "--reveal", "--force"])?.trim(),
        value
    );
    Ok(())
}

#[test]
fn import_promotes_with_matching_preview_and_audits_both_vaults()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempfile::tempdir()?;
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, "promotion-fixture-value")
    };
    run_cli_args(&context, &["init", "--name", "prior-match"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["set", "SOURCE_TOKEN"])?;
    let consumer_root = tempfile::tempdir()?;
    let consumer = RuntimeContext { cwd: consumer_root.path().into(), ..context };
    run_cli_args(&consumer, &["init", "--name", "consumer"])?;
    let store = crate::open_store(&consumer)?;
    let (shared, _) = crate::commands::secrets::links::shared_vault_target(&store)?;
    assert!(store.set_profile_dangerous(&shared.id, "default", true)?);
    let local = crate::require_project(&consumer)?.config.project_id;
    fs::write(consumer_root.path().join(".env"), "NEW_TOKEN=promotion-fixture-value\n")?;
    let mut preview =
        cli_json(&consumer, &["import", ".env", "--promote-duplicates", "--dry-run", "--json"], 0)?;
    assert_eq!(preview["promoted_names"], json!(["NEW_TOKEN"]));
    let denial = cli_json(
        &consumer,
        &["import", ".env", "--promote-duplicates", "--json"],
        LocketError::DangerousProfileConfirmationRequired.exit_code(),
    )?;
    assert_eq!(denial["error"]["code"], "DangerousProfileConfirmationRequired");

    let imported = cli_json(
        &consumer,
        &["import", ".env", "--promote-duplicates", "--confirm-dangerous", "default", "--json"],
        0,
    )?;
    assert_eq!(preview["values_compared"], true);
    preview["dry_run"] = json!(false);
    preview.as_object_mut().ok_or("preview report")?.remove("values_compared");
    assert_eq!(preview, imported);
    assert_eq!(
        run_cli_args(&consumer, &["get", "NEW_TOKEN", "--reveal", "--force"])?.trim(),
        "promotion-fixture-value"
    );
    for project_id in [local.as_str(), shared.id.as_str()] {
        let rows = store.list_exportable_audit_rows(project_id)?;
        let promoted = rows.iter().filter(|row| row.action == "SECRET_PROMOTE").collect::<Vec<_>>();
        assert_eq!(promoted.len(), 1);
        assert!(!promoted[0].metadata_json.contains("promotion-fixture-value"));
        let key = crate::load_project_key(
            &consumer,
            &store,
            project_id,
            locket_crypto::KeyPurpose::Audit,
        )?;
        assert!(store.verify_audit_chain_read_only(project_id, key.as_ref())?.hmac_ok);
    }
    Ok(())
}

#[cfg(unix)]
#[test]
#[allow(clippy::too_many_lines, reason = "Keep unlock transitions on one live agent fixture")]
fn agent_unlocks_each_vault_and_exec_delivers_the_local_alias()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::net::UnixListener;
    use std::time::Duration;

    let workspace = tempfile::tempdir()?;
    let socket = tempfile::tempdir()?;
    let context = RuntimeContext {
        key_store: Arc::new(ProjectKeys::default()),
        ..test_context_with_secret_value(&workspace, "linked-fixture-value")
    };
    run_cli_args(&context, &["init", "--name", "consumer", "--no-device", "--no-passkey"])?;
    run_cli_args(&context, &["shared", "init"])?;
    run_cli_args(&context, &["shared", "set", "UPSTREAM_TOKEN"])?;
    run_cli_args(&context, &["link", "RPC_URL", "UPSTREAM_TOKEN"])?;
    let local = crate::require_project(&context)?.config.project_id.to_string();
    let store = crate::open_store(&context)?;
    let (shared, _) = crate::commands::secrets::links::shared_vault_target(&store)?;
    let context = RuntimeContext { agent_data_dir: Some(socket.path().into()), ..context };
    let endpoint = crate::agent_socket_path(&context);
    let listener = UnixListener::bind(&endpoint)?;
    listener.set_nonblocking(true)?;
    let state = locket_agent::AgentSocketState::with_stores(
        env!("CARGO_PKG_VERSION"),
        locket_agent::current_process_uid(),
        Arc::clone(&context.key_store),
        Arc::new(context.passphrase_store.clone()),
    )
    .with_canonical_store_path(context.store_path.clone());

    let (shutdown, mut stop) = tokio::sync::oneshot::channel::<()>();
    let server = std::thread::spawn(move || -> std::io::Result<()> {
        let runtime = tokio::runtime::Builder::new_current_thread().enable_all().build()?;
        runtime.block_on(async {
            let listener = tokio::net::UnixListener::from_std(listener)?;
            loop {
                tokio::select! {
                    _ = &mut stop => return Ok(()),
                    accepted = listener.accept() => {
                        let (stream, _) = accepted?;
                        let _ = tokio::time::timeout(Duration::from_secs(5), locket_agent::handle_connection(stream, state.clone())).await?;
                    }
                }
            }
        })
    });

    let verify = || -> Result<(), Box<dyn std::error::Error>> {
        let status = |project: &str| {
            crate::commands::agent::request_project_status_snapshot(&endpoint, project)
        };
        let source = workspace.path().join(".env");
        fs::write(&source, "RPC_URL=linked-fixture-value\n")?;
        let archive = [
            "import",
            ".env",
            "--archive",
            "backup",
            "--archive-if-matching",
            "--dry-run",
            "--json",
        ];
        let locked = LocketError::UnlockRequired.exit_code();
        let report = cli_json(&context, &archive, locked)?;
        assert_eq!(report["error"]["code"], "UnlockRequired");
        assert!(report["error"]["message"].as_str().is_some_and(|s| s.contains("project vault")));

        let unlocked = run_cli_args(&context, &["unlock", "--ttl", "90"])?;
        assert!(unlocked.contains("agent: unlocked\ncached_keys: yes\nttl_seconds: 90"));
        assert_eq!(status(&local)?["lock_state"], "unlocked");
        assert_eq!(status(&shared.id)?["lock_state"], "locked");
        let report = cli_json(&context, &archive, locked)?;
        assert_eq!(report["error"]["code"], "UnlockRequired");
        assert!(report["error"]["message"].as_str().is_some_and(|s| s.contains("Global Vault")));

        let exec = &[
            "exec",
            "--secret",
            "RPC_URL",
            "--",
            "/bin/sh",
            "-c",
            r#"test -z "$UPSTREAM_TOKEN" && printf %s "$RPC_URL" > received"#,
        ];
        let denial = run_cli_args(&context, exec);
        assert!(matches!(
            denial,
            Err(CliError::Typed { kind: LocketError::UnlockRequired, message })
            if message.contains("Global Vault") && message.contains("locket unlock --shared")
        ));
        assert!(!workspace.path().join("received").exists());

        let unlocked = run_cli_args(&context, &["unlock", "--shared", "--ttl", "120"])?;
        assert_eq!(unlocked.matches("cached_keys: yes").count(), 2);
        assert_eq!(unlocked.matches("ttl_seconds: 120").count(), 2);
        let report = cli_json(&context, &archive, 0)?;
        assert_eq!(report["verified_matching_names"], json!(["RPC_URL"]));
        assert_eq!(report["delete_env"], "would-archive");
        assert!(source.is_file());
        assert!(!workspace.path().join("backup").exists());
        run_cli_args(&context, exec)?;
        assert_eq!(fs::read_to_string(workspace.path().join("received"))?, "linked-fixture-value");

        let other = tempfile::tempdir()?;
        let outside = RuntimeContext { cwd: other.path().into(), ..context.clone() };
        for args in [
            &["unlock", "--shared", "--ttl", "121"][..],
            &["shared", "unlock", "--ttl", "121"][..],
            &["unlock", "--project", "@shared", "--ttl", "121"][..],
        ] {
            let unlocked = run_cli_args(&outside, args)?;
            assert_eq!(unlocked.matches("cached_keys: yes").count(), 1);
            assert!(unlocked.contains(&shared.id));
        }
        let unlocked = run_cli_args(&outside, &["unlock", "--project", "consumer"])?;
        assert!(unlocked.contains(&local));
        Ok(())
    };
    let checked = verify();
    drop(shutdown);
    server.join().map_err(|_| "agent socket fixture panicked")??;
    checked?;
    for project in [local, shared.id] {
        let rows = store.list_exportable_audit_rows(&project)?;
        assert!(
            rows.iter()
                .any(|row| row.action == "UNLOCK"
                    && row.metadata_json.contains("\"ttl_seconds\":120"))
        );
    }
    Ok(())
}
