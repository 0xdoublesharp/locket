#[allow(unused_imports)]
use super::*;

#[test]
fn policy_detect_reports_metadata_across_manifests_without_initializing()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let context = test_context(&directory);
    std::fs::write(
        root.join("package.json"),
        r#"{
      "scripts": {
        "dev": "touch should-not-run", "start": "start", "build": "build", "test": "test",
        "lint": "lint", "typecheck": "typecheck", "migrate": "migrate",
        "db:migrate": "touch should-not-run", "ignored": "ignored"
      }
    }"#,
    )?;
    std::fs::write(root.join("pnpm-lock.yaml"), "")?;
    std::fs::write(root.join("Cargo.toml"), "[[bin]]\nname='sample'\npath='bin.rs'\n")?;
    std::fs::write(
        root.join("Makefile"),
        "dev: prepare\n\ttouch should-not-run\n# lint:\n\tlint:\n test:\nbuild:=variable\nrun::\n",
    )?;
    std::fs::write(root.join("pyproject.toml"), "[project]\nname='sample'\n")?;
    std::fs::write(root.join("uv.lock"), "")?;
    std::fs::write(root.join("foundry.toml"), "")?;

    let mut output = Vec::new();
    let cli = Cli::try_parse_from(["locket", "policy", "detect", "--json"])?;
    run_with_context(cli, &context, &mut output)?;
    let detected: Vec<serde_json::Value> = serde_json::from_slice(&output)?;
    let expected = [
        ("dev", vec!["pnpm", "run", "dev"], "package.json"),
        ("start", vec!["pnpm", "run", "start"], "package.json"),
        ("build", vec!["pnpm", "run", "build"], "package.json"),
        ("test", vec!["pnpm", "run", "test"], "package.json"),
        ("lint", vec!["pnpm", "run", "lint"], "package.json"),
        ("typecheck", vec!["pnpm", "run", "typecheck"], "package.json"),
        ("migrate", vec!["pnpm", "run", "migrate"], "package.json"),
        ("db:migrate", vec!["pnpm", "run", "db:migrate"], "package.json"),
        ("cargo-test", vec!["cargo", "test"], "Cargo.toml"),
        ("run", vec!["cargo", "run"], "Cargo.toml"),
        ("make-dev", vec!["make", "dev"], "Makefile"),
        ("make-run", vec!["make", "run"], "Makefile"),
        ("pytest", vec!["uv", "run", "pytest"], "pyproject.toml"),
        ("forge-build", vec!["forge", "build"], "foundry.toml"),
        ("forge-test", vec!["forge", "test"], "foundry.toml"),
    ];
    assert_eq!(detected.len(), expected.len());
    for (name, argv, source_file) in expected {
        assert!(detected.contains(&json!({
            "name": name, "argv": argv, "command_preview": argv.join(" "),
            "suggested_command": format!("locket policy add {name} -- {}", argv.join(" ")),
            "source_file": source_file, "already_configured": false,
        })));
    }
    assert!(!root.join("should-not-run").exists());
    assert!(!root.join("locket.toml").exists());
    assert!(!context.store_path.exists());
    assert!(!String::from_utf8(output)?.contains("should-not-run"));
    Ok(())
}

#[test]
fn policy_detect_uses_lockfile_runners_and_marks_existing_commands_from_subdirectories()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let config = "schema_version=1\n[commands.dev]\nargv=['existing']\n";
    std::fs::write(root.join("locket.toml"), config)?;
    std::fs::write(root.join("package.json"), r#"{"scripts":{"dev":"run","test":false}}"#)?;
    std::fs::write(root.join("Cargo.toml"), "[package]\nname='sample'\n")?;
    std::fs::create_dir(root.join("src"))?;
    std::fs::write(root.join("src/main.rs"), "")?;
    std::fs::write(root.join("pyproject.toml"), "")?;
    let mut context = test_context(&directory);
    context.cwd = root.join("src");
    for (lockfile, runner) in [
        (None, "npm"),
        (Some("yarn.lock"), "yarn"),
        (Some("bun.lock"), "bun"),
        (Some("bun.lockb"), "bun"),
    ] {
        if let Some(name) = lockfile {
            std::fs::write(root.join(name), "")?;
        }
        let mut output = Vec::new();
        run_with_context(
            Cli::try_parse_from(["locket", "policy", "detect", "--json"])?,
            &context,
            &mut output,
        )?;
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&output)?;
        assert_eq!(rows.len(), 4);
        assert!(
            rows.iter().any(|row| row["argv"] == json!([runner, "run", "dev"])
                && row["already_configured"] == true)
        );
        assert!(rows.iter().any(|row| row["argv"] == json!(["cargo", "run"])));
        assert!(rows.iter().any(|row| row["argv"] == json!(["pytest"])));
        if let Some(name) = lockfile {
            std::fs::remove_file(root.join(name))?;
        }
    }
    let mut output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "policy", "detect"])?, &context, &mut output)?;
    let output = String::from_utf8(output)?;
    assert!(
        output.contains("dev: npm run dev (source_file=package.json, already_configured=true)")
    );
    assert!(!output.contains("  add: locket policy add dev"));
    assert!(output.contains(
        "run: cargo run (source_file=Cargo.toml, already_configured=false)\n  add: locket policy add run -- cargo run\n"
    ));
    assert_eq!(std::fs::read_to_string(root.join("locket.toml"))?, config);
    Ok(())
}

#[test]
fn noninteractive_policy_mutations_require_explicit_refresh_approval()
-> Result<(), Box<dyn std::error::Error>> {
    struct NonInteractiveReader;
    impl crate::ConfirmationReader for NonInteractiveReader {
        fn read_confirmation(&self, prompt: &str) -> Result<String, crate::CliError> {
            Err(crate::runtime::error::tty_required_error(format!(
                "{prompt} requires interactive confirmation"
            )))
        }

        fn is_interactive(&self) -> bool {
            false
        }
    }

    let directory = tempdir()?;
    let mut interactive = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &interactive,
        &mut Vec::new(),
    )?;
    let noninteractive = RuntimeContext {
        confirmation_reader: Arc::new(NonInteractiveReader),
        ..interactive.clone()
    };

    // Non-interactive `policy add` and `policy require` must leave the policy unapproved.
    let mut add_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "check", "--", "echo", "ok"])?,
        &noninteractive,
        &mut add_out,
    )?;
    let add_out = String::from_utf8(add_out)?;
    assert!(add_out.contains("approval: pending"), "{add_out}");
    assert!(add_out.contains("locket policy refresh check"), "{add_out}");

    let mut req_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "require", "check", "API_KEY"])?,
        &noninteractive,
        &mut req_out,
    )?;
    let req_out = String::from_utf8(req_out)?;
    assert!(req_out.contains("approval: pending"), "{req_out}");

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let resolved = crate::require_project(&noninteractive)?;
    assert!(
        store.get_command_policy_index(resolved.config.project_id.as_str(), "check")?.is_none(),
        "non-interactive policy add/require must not create an approval index"
    );

    // Interactive `policy refresh` approves the policy.
    interactive.confirmation_reader =
        test_context_with_confirmation(&directory, "check\n").confirmation_reader;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "refresh", "check"])?,
        &interactive,
        &mut Vec::new(),
    )?;
    let approved = store
        .get_command_policy_index(resolved.config.project_id.as_str(), "check")?
        .ok_or("policy should be indexed after interactive refresh")?;
    let before_normalized = approved.normalized_json;

    // Subsequent non-interactive `policy allow` changes locket.toml without updating SQLite digest,
    // invalidating the prior approval until another interactive refresh runs.
    let mut allow_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "allow", "check", "EXTRA_SECRET"])?,
        &noninteractive,
        &mut allow_out,
    )?;
    let allow_out = String::from_utf8(allow_out)?;
    assert!(allow_out.contains("approval: pending"), "{allow_out}");
    let after = store
        .get_command_policy_index(resolved.config.project_id.as_str(), "check")?
        .ok_or("prior index remains for stale-approval detection")?;
    assert_eq!(after.normalized_json, before_normalized);

    // Dry-run import with `--verify-policy check` must now report the policy blocked.
    std::fs::write(directory.path().join(".env"), "API_KEY=fixture-secret\n")?;
    let backup = directory.path().join("backups");
    let mut dry_out = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "import",
            ".env",
            "--archive",
            backup.to_str().ok_or("non-utf8 path")?,
            "--verify-policy",
            "check",
            "--dry-run",
            "--json",
        ])?,
        &noninteractive,
        &mut dry_out,
    )?;
    let report: serde_json::Value = serde_json::from_slice(&dry_out)?;
    assert_eq!(report["verify_policy"], "check");
    assert_eq!(report["verify_policy_status"], "blocked");
    assert_eq!(report["delete_env"], "kept");
    Ok(())
}

#[test]
fn policy_detect_prints_next_steps_only_for_unconfigured_commands()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let context = test_context(&directory);
    std::fs::write(root.join("package.json"), r#"{"scripts":{"dev":"serve","test":"check"}}"#)?;
    let config_path = root.join("locket.toml");
    let configured_dev = "schema_version=1\n[commands.dev]\nargv=['npm','run','dev']\n";
    std::fs::write(&config_path, configured_dev)?;

    let detect = || -> Result<String, Box<dyn std::error::Error>> {
        let mut output = Vec::new();
        run_with_context(
            Cli::try_parse_from(["locket", "policy", "detect"])?,
            &context,
            &mut output,
        )?;
        Ok(String::from_utf8(output)?)
    };
    let next =
        "next: grant required secrets explicitly with `locket policy require <name> <KEY>...`";
    let tip = "tip: use finite, offline check commands that do not install packages (such as test, typecheck, build, or `pnpm --offline ...`) with `locket import --verify-policy <name>`";
    let output = detect()?;
    assert!(
        output.contains("test: npm run test (source_file=package.json, already_configured=false)")
    );
    assert!(output.ends_with(&format!("{next}\n{tip}\n")), "{output}");

    std::fs::write(
        &config_path,
        format!("{configured_dev}[commands.test]\nargv=['npm','run','test']\n"),
    )?;
    let output = detect()?;
    assert!(
        output.contains("test: npm run test (source_file=package.json, already_configured=true)")
    );
    assert!(!output.contains(next), "{output}");
    assert!(!output.contains(tip), "{output}");
    Ok(())
}

#[test]
fn policy_detect_resolves_package_managers_within_the_worktree()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let outside = directory.path();
    let worktree = outside.join("repo");
    let parent = worktree.join("packages");
    let package = parent.join("app");
    std::fs::create_dir_all(&package)?;
    std::fs::write(outside.join("pnpm-lock.yaml"), "")?;
    let mut context = test_context(&directory);
    context.cwd = package.clone();

    let assert_runner = |package_manager, runner| -> Result<(), Box<dyn std::error::Error>> {
        std::fs::write(
            package.join("package.json"),
            json!({"packageManager": package_manager, "scripts": {"dev": "local-dev"}}).to_string(),
        )?;
        let mut output = Vec::new();
        run_with_context(
            Cli::try_parse_from(["locket", "policy", "detect", "--json"])?,
            &context,
            &mut output,
        )?;
        let rows: Vec<serde_json::Value> = serde_json::from_slice(&output)?;
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0]["argv"], json!([runner, "run", "dev"]));
        Ok(())
    };

    assert_runner(None, "npm")?;
    run_git(&worktree, &["init", "-q"])?;
    assert_runner(None, "npm")?;
    std::fs::write(worktree.join("pnpm-lock.yaml"), "")?;
    assert_runner(None, "pnpm")?;
    std::fs::remove_file(worktree.join("pnpm-lock.yaml"))?;
    std::fs::write(worktree.join("pnpm-workspace.yaml"), "")?;
    assert_runner(None, "pnpm")?;
    assert_runner(Some("yarn@4.0.0"), "yarn")?;
    assert_runner(Some("bun"), "bun")?;
    std::fs::write(parent.join("bun.lock"), "")?;
    assert_runner(Some("unknown@1.0.0"), "bun")?;
    std::fs::write(package.join("package-lock.json"), "")?;
    assert_runner(None, "npm")?;
    std::fs::write(package.join("yarn.lock"), "")?;
    assert_runner(None, "yarn")?;
    Ok(())
}

#[test]
fn policy_detect_respects_git_file_boundaries_and_the_marker_depth_limit()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let worktree = root.join("repo");
    let package = worktree.join("one/two/three/four/five/six/seven/eight");
    fs::create_dir_all(&package)?;
    run_git(&worktree, &["init", "-q", "--separate-git-dir", "../git-metadata"])?;
    assert!(worktree.join(".git").is_file());
    fs::write(root.join("yarn.lock"), "")?;
    fs::write(worktree.join("pnpm-lock.yaml"), "")?;
    for path in [&worktree, &package] {
        fs::write(path.join("package.json"), r#"{"scripts":{"dev":"local-dev"}}"#)?;
    }
    let detect = crate::commands::project::detect::detect_policy_commands;
    assert_eq!(detect(&package, false)?[0].argv, ["npm", "run", "dev"]);
    fs::write(worktree.join("one/two/bun.lock"), "")?;
    assert_eq!(detect(&package, false)?[0].argv, ["bun", "run", "dev"]);
    fs::remove_file(worktree.join("pnpm-lock.yaml"))?;
    assert_eq!(detect(&worktree, false)?[0].argv, ["npm", "run", "dev"]);
    Ok(())
}

#[cfg(unix)]
#[test]
fn policy_detect_respects_manifest_symlink_settings() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let worktree = directory.path();
    let package = worktree.join("app");
    fs::create_dir(&package)?;
    run_git(worktree, &["init", "-q"])?;
    fs::write(worktree.join("marker"), "")?;
    fs::write(package.join("package.json"), r#"{"scripts":{"dev":"local-dev"}}"#)?;
    std::os::unix::fs::symlink("marker", worktree.join("pnpm-workspace.yaml"))?;
    std::os::unix::fs::symlink("../marker", package.join("foundry.toml"))?;

    let detect = crate::commands::project::detect::detect_policy_commands;
    let no_follow = detect(&package, false)?;
    assert_eq!(no_follow.len(), 1);
    assert_eq!(no_follow[0].argv, ["npm", "run", "dev"]);
    let follow = detect(&package, true)?;
    assert_eq!(follow.len(), 3);
    assert_eq!(follow[0].argv, ["pnpm", "run", "dev"]);
    assert_eq!(follow[1].argv, ["forge", "build"]);
    assert_eq!(follow[2].argv, ["forge", "test"]);
    Ok(())
}

#[test]
fn policy_doctor_reports_legacy_index_without_approving_it()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "pnpm", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    let store = locket_store::Store::open(&context.store_path)?;
    store.connection().execute("UPDATE command_policies SET normalized_json = '{}'", [])?;
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "policy", "doctor"])?,
        &context,
        &mut output,
    );
    assert_error_contains(result, "refresh");
    let output = String::from_utf8(output)?;
    assert!(output.contains("policy_doctor: incomplete"), "{output}");
    assert!(output.contains("locket policy refresh dev"), "{output}");
    let resolved = crate::require_project(&context)?;
    assert_eq!(
        store
            .get_command_policy_index(resolved.config.project_id.as_str(), "dev")?
            .ok_or("missing policy")?
            .normalized_json,
        json!({})
    );
    Ok(())
}

#[test]
fn policy_refresh_requires_confirmation_and_rebinds_current_source()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut output,
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "pnpm", "dev"])?,
        &context,
        &mut output,
    )?;
    let store = locket_store::Store::open(&context.store_path)?;
    store.connection().execute("UPDATE command_policies SET normalized_json = '{}'", [])?;
    let path = directory.path().join("locket.toml");
    let original = std::fs::read_to_string(&path)?;
    assert_error_contains(
        run_with_context(
            Cli::try_parse_from(["locket", "policy", "refresh", "dev"])?,
            &context,
            &mut output,
        ),
        "confirmation did not match policy name",
    );
    let resolved = crate::require_project(&context)?;
    let unapproved = store
        .get_command_policy_index(resolved.config.project_id.as_str(), "dev")?
        .ok_or("missing policy")?;
    assert_eq!(unapproved.normalized_json, json!({}));
    let approved_context = context_with_confirmation(&context, "dev\n");
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "refresh", "dev"])?,
        &approved_context,
        &mut output,
    )?;
    let approved = store
        .get_command_policy_index(resolved.config.project_id.as_str(), "dev")?
        .ok_or("missing policy")?;
    assert_eq!(approved.normalized_json["source_path"], json!(path.canonicalize()?));
    let document: toml::Value = toml::from_str(&original)?;
    assert_eq!(
        approved.normalized_json["source_digest"],
        json!(locket_core::policy::policy_source_digest(&document, "dev")?)
    );
    assert_eq!(std::fs::read_to_string(path)?, original);
    assert!(String::from_utf8(output)?.contains("operation: refresh"));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn policy_commands_update_locket_toml_without_duplicates_and_audit_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();

    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut output,
    )?;
    output.clear();

    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "pnpm", "dev"])?,
        &context,
        &mut output,
    )?;
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "policy",
            "allow",
            "dev",
            "DATABASE_URL",
            "DATABASE_URL",
            "API_KEY",
        ])?,
        &context,
        &mut output,
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "require", "dev", "API_KEY", "API_KEY"])?,
        &context,
        &mut output,
    )?;

    let output = String::from_utf8(output)?;
    assert!(output.contains("metadata_only: yes"));
    assert!(!output.contains("pnpm"));

    let policy_text = std::fs::read_to_string(directory.path().join("locket.toml"))?;
    let document = locket_core::PolicyDocument::from_toml_str(&policy_text)?;
    let policy = document.commands.get("dev").ok_or("missing dev policy")?;
    assert_eq!(
        policy.optional_secrets.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["DATABASE_URL"]
    );
    assert_eq!(
        policy.required_secrets.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["API_KEY"]
    );
    assert_eq!(
        policy.allowed_secrets.iter().map(ToString::to_string).collect::<Vec<_>>(),
        ["API_KEY", "DATABASE_URL"]
    );

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let mut statement = store.connection().prepare(
        "SELECT metadata_json FROM audit_log WHERE action = 'POLICY_UPDATE' ORDER BY sequence",
    )?;
    let rows =
        statement.query_map([], |row| row.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    assert_eq!(rows.len(), 3);
    assert!(rows.iter().any(|row| row.contains("\"operation\":\"add\"")));
    assert!(rows.iter().any(|row| row.contains("\"operation\":\"allow\"")));
    assert!(rows.iter().any(|row| row.contains("\"operation\":\"require\"")));
    assert!(rows.iter().all(|row| !row.contains("pnpm")));

    let project_id: String =
        store.connection().query_row("SELECT id FROM projects LIMIT 1", [], |row| row.get(0))?;
    let indexed_policy: (String, String, i64, i64) = store.connection().query_row(
        "SELECT policy_json, normalized_json, created_at, updated_at
         FROM command_policies
         WHERE project_id = ?1 AND name = 'dev'",
        [project_id],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    let policy_json = serde_json::from_str::<serde_json::Value>(&indexed_policy.0)?;
    let normalized_json = serde_json::from_str::<serde_json::Value>(&indexed_policy.1)?;
    assert_eq!(policy_json["required_secrets"], json!(["API_KEY"]));
    assert_eq!(policy_json["optional_secrets"], json!(["DATABASE_URL"]));
    assert_eq!(normalized_json["required_secrets"], json!(["API_KEY"]));
    assert_eq!(normalized_json["optional_secrets"], json!(["DATABASE_URL"]));
    assert_eq!(normalized_json["ttl_seconds"], json!(900));
    assert!(indexed_policy.3 >= indexed_policy.2);

    let mut doctor_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "doctor"])?,
        &context,
        &mut doctor_output,
    )?;
    let doctor_output = String::from_utf8(doctor_output)?;
    assert!(doctor_output.contains("policy_doctor: ok"));
    assert!(doctor_output.contains("metadata_only: yes"));
    assert!(
        doctor_output
            .contains("minimal_env_allowlist: PATH HOME USER SHELL TMPDIR LANG LC_* TERM CI")
    );
    assert!(
        doctor_output
            .contains("warning: policy dev uses implicit override=locket; set override explicitly")
    );

    let mut rejected_delete_output = Vec::new();
    assert_error_contains(
        run_with_context(
            Cli::try_parse_from(["locket", "policy", "delete", "dev"])?,
            &context,
            &mut rejected_delete_output,
        ),
        "confirmation did not match policy name",
    );
    let rejected_delete_output = String::from_utf8(rejected_delete_output)?;
    assert!(rejected_delete_output.contains("metadata_only: yes"));
    assert!(rejected_delete_output.contains("type 'dev' to confirm policy delete"));
    let policy_text = std::fs::read_to_string(directory.path().join("locket.toml"))?;
    let document = locket_core::PolicyDocument::from_toml_str(&policy_text)?;
    assert!(document.commands.contains_key("dev"));

    let confirm_context = context_with_confirmation(&context, "dev\n");
    let mut delete_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "delete", "dev"])?,
        &confirm_context,
        &mut delete_output,
    )?;
    let delete_output = String::from_utf8(delete_output)?;
    assert!(delete_output.contains("policy_delete: dev"));
    assert!(delete_output.contains("affected_tray_actions:"));
    assert!(delete_output.contains("affected_vscode_tasks:"));
    assert!(!delete_output.contains("pnpm"));
    let policy_text = std::fs::read_to_string(directory.path().join("locket.toml"))?;
    let document = locket_core::PolicyDocument::from_toml_str(&policy_text)?;
    assert!(!document.commands.contains_key("dev"));
    let delete_metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log
         WHERE action = 'POLICY_UPDATE' AND command = 'policy'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert!(delete_metadata.contains("\"operation\":\"delete\""));
    assert!(delete_metadata.contains("\"metadata_only\":true"));
    assert!(!delete_metadata.contains("pnpm"));
    let indexed_rows_after_delete: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM command_policies WHERE name = 'dev'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(indexed_rows_after_delete, 0);
    let policy_update_rows_after_delete: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'POLICY_UPDATE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(policy_update_rows_after_delete, 4);
    Ok(())
}

#[cfg(unix)]
#[test]
fn policy_edit_uses_configured_editor_validates_and_audits()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "pnpm", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let editor = directory.path().join("policy-editor.sh");
    let policy_path = directory.path().join("locket.toml");
    let original = std::fs::read_to_string(&policy_path)?;
    std::fs::write(&policy_path, format!("# Keep project notes\n{original}"))?;
    std::fs::write(
        &editor,
        r#"#!/bin/sh
set -eu
input="$1"
next="${input}.next"
while IFS= read -r line; do
  printf '%s\n' "$line"
  if [ "$line" = "[commands.dev]" ]; then
    printf '%s\n' "confirm = true"
  fi
done < "$input" > "$next"
mv "$next" "$input"
"#,
    )?;
    let mut permissions = std::fs::metadata(&editor)?.permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&editor, permissions)?;
    std::fs::create_dir_all(context.config_path.parent().ok_or("missing config parent")?)?;
    std::fs::write(
        &context.config_path,
        format!("[editor]\ndefault = \"{}\"\n", editor.display()),
    )?;

    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "edit", "dev"])?,
        &context,
        &mut output,
    )?;
    let output = String::from_utf8(output)?;
    assert!(output.contains("policy: dev"));
    assert!(output.contains("operation: edit"));
    assert!(output.contains("metadata_only: yes"));
    assert!(!output.contains("pnpm"));

    let policy_text = std::fs::read_to_string(&policy_path)?;
    assert!(policy_text.contains("# Keep project notes"));
    let document = locket_core::PolicyDocument::from_toml_str(&policy_text)?;
    let policy = document.commands.get("dev").ok_or("missing dev policy")?;
    assert!(policy.confirm);

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'POLICY_UPDATE'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert!(metadata.contains("\"operation\":\"edit\""));
    assert!(metadata.contains("\"policy\":\"dev\""));
    assert!(!metadata.contains("pnpm"));

    // The editor receives a temporary file. Simulate a separate writer
    // updating the live source while that copy is open.
    std::fs::write(
        &editor,
        r#"#!/bin/sh
set -eu
printf '\n# Concurrent update\n' >> "$(dirname "$1")/locket.toml"
"#,
    )?;
    let result = run_with_context(
        Cli::try_parse_from(["locket", "policy", "edit", "dev"])?,
        &context,
        &mut Vec::new(),
    );
    let Err(error) = result else {
        return Err("policy edit should reject a stale snapshot".into());
    };
    assert!(error.to_string().contains("project configuration changed"));
    assert!(std::fs::read_to_string(&policy_path)?.contains("# Concurrent update"));
    let edit_rows: u32 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'POLICY_UPDATE'
         AND metadata_json LIKE '%\"operation\":\"edit\"%'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(edit_rows, 1);
    Ok(())
}

#[cfg(unix)]
#[test]
fn policy_edit_rejects_editor_failure_without_writing_audit()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "pnpm", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let editor = directory.path().join("failing-editor.sh");
    std::fs::write(&editor, "#!/bin/sh\nexit 7\n")?;
    let mut permissions = std::fs::metadata(&editor)?.permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&editor, permissions)?;
    std::fs::create_dir_all(context.config_path.parent().ok_or("missing config parent")?)?;
    std::fs::write(
        &context.config_path,
        format!("[editor]\ndefault = \"{}\"\n", editor.display()),
    )?;

    let result = run_with_context(
        Cli::try_parse_from(["locket", "policy", "edit", "dev"])?,
        &context,
        &mut Vec::new(),
    );
    let Err(error) = result else {
        return Err("failing policy editor should fail".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::InvalidPolicy.exit_code());
    assert!(error.to_string().contains("policy editor exited unsuccessfully"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let edit_rows: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'POLICY_UPDATE'
         AND metadata_json LIKE '%\"operation\":\"edit\"%'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(edit_rows, 0);
    Ok(())
}

#[cfg(unix)]
#[test]
fn policy_edit_rejects_invalid_saved_toml_without_writing_audit()
-> Result<(), Box<dyn std::error::Error>> {
    use std::os::unix::fs::PermissionsExt;

    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "pnpm", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let editor = directory.path().join("invalid-policy-editor.sh");
    std::fs::write(&editor, "#!/bin/sh\nprintf '%s\\n' '[commands.dev' > \"$1\"\n")?;
    let mut permissions = std::fs::metadata(&editor)?.permissions();
    permissions.set_mode(0o700);
    std::fs::set_permissions(&editor, permissions)?;
    std::fs::create_dir_all(context.config_path.parent().ok_or("missing config parent")?)?;
    std::fs::write(
        &context.config_path,
        format!("[editor]\ndefault = \"{}\"\n", editor.display()),
    )?;

    let result = run_with_context(
        Cli::try_parse_from(["locket", "policy", "edit", "dev"])?,
        &context,
        &mut Vec::new(),
    );
    let Err(error) = result else {
        return Err("invalid edited policy should fail".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::InvalidPolicy.exit_code());
    assert!(error.to_string().contains("invalid edited policy TOML"));

    let policy_text = std::fs::read_to_string(directory.path().join("locket.toml"))?;
    let document = locket_core::PolicyDocument::from_toml_str(&policy_text)?;
    assert!(document.commands.contains_key("dev"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let edit_rows: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'POLICY_UPDATE'
         AND metadata_json LIKE '%\"operation\":\"edit\"%'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(edit_rows, 0);
    Ok(())
}

#[test]
fn policy_doctor_reports_non_default_scanner_thresholds() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    std::fs::OpenOptions::new()
        .append(true)
        .open(directory.path().join("locket.toml"))?
        .write_all(
            br#"
[scan.high_entropy]
min_length = 24
entropy_threshold = 4.8

[scan.severity]
provider_token = "blocking"

[scan.env]
severity = "blocking"
"#,
        )?;

    let mut doctor_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "doctor"])?,
        &context,
        &mut doctor_output,
    )?;

    let doctor_output = String::from_utf8(doctor_output)?;
    assert!(doctor_output.contains(
        "warning: non-default scanner thresholds high_entropy min_length=24 entropy_threshold=4.8"
    ));
    assert!(doctor_output.contains(
        "warning: non-default scanner severity provider_token=blocking env_file=blocking"
    ));
    assert!(doctor_output.contains("metadata_only: yes"));
    Ok(())
}

#[test]
fn policy_doctor_rejects_invalid_policy_document() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);

    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    std::fs::write(
        directory.path().join("locket.toml"),
        r#"
schema_version = 1
project_id = "lk_proj_0123456789abcdef"
name = "app"
default_profile = "dev"

[commands.dev]
argv = []
"#,
    )?;

    assert_error_contains(
        run_with_context(
            Cli::try_parse_from(["locket", "policy", "doctor"])?,
            &context,
            &mut Vec::new(),
        ),
        "argv",
    );
    Ok(())
}

#[test]
fn policy_doctor_returns_agent_unavailable_for_unvalidated_lk_references()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);

    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    std::fs::OpenOptions::new()
        .append(true)
        .open(directory.path().join("locket.toml"))?
        .write_all(
            br#"
[commands.uses_reference]
argv = ["echo", "lk://dev/DATABASE_URL"]
override = "preserve"
"#,
        )?;
    approve_test_policy(&context, "uses_reference")?;

    let mut doctor_output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "policy", "doctor"])?,
        &context,
        &mut doctor_output,
    );
    let Err(error) = result else {
        return Err("policy doctor should be incomplete without agent validation".into());
    };

    assert_eq!(error.exit_code(), locket_core::LocketError::AgentUnavailable.exit_code());
    assert!(error.to_string().contains("AgentUnavailable"));
    let doctor_output = String::from_utf8(doctor_output)?;
    assert!(doctor_output.contains("policy_doctor: incomplete"));
    assert!(
        doctor_output.contains("warning: lk:// validation skipped because agent is unavailable")
    );
    assert!(doctor_output.contains("unvalidated_lk_references: present"));
    Ok(())
}

#[test]
fn missing_policy_commands_exit_with_policy_not_found() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let allow_result = run_with_context(
        Cli::try_parse_from(["locket", "policy", "allow", "missing", "DATABASE_URL"])?,
        &context,
        &mut Vec::new(),
    );
    let Err(error) = allow_result else {
        return Err("missing policy allow should fail".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::PolicyNotFound.exit_code());
    assert!(error.to_string().contains("command policy not found: missing"));

    let delete_result = run_with_context(
        Cli::try_parse_from(["locket", "policy", "delete", "missing"])?,
        &context,
        &mut Vec::new(),
    );
    let Err(error) = delete_result else {
        return Err("missing policy delete should fail".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::PolicyNotFound.exit_code());
    assert!(error.to_string().contains("command policy not found: missing"));
    Ok(())
}

#[test]
fn profile_create_writes_metadata_only_audit_row() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "staging"])?,
        &context,
        &mut output,
    )?;
    assert!(String::from_utf8(output)?.contains("created profile staging"));

    let store = crate::open_store(&context)?;
    let (profile_id, metadata): (String, String) = store.connection().query_row(
        "SELECT profile_id, metadata_json FROM audit_log WHERE action = 'PROFILE_CREATE'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert!(profile_id.starts_with("lk_prof_"));
    assert!(metadata.contains("\"action\":\"PROFILE_CREATE\""));
    assert!(metadata.contains("\"status\":\"SUCCESS\""));
    assert!(metadata.contains("\"profile_name\":\"staging\""));
    assert!(metadata.contains("\"dangerous\":false"));
    assert!(
        metadata
            .contains("\"key_purposes_initialized\":[\"profile-secret\",\"profile-fingerprint\"]")
    );
    Ok(())
}

#[test]
fn profile_create_existing_profile_errors_without_audit_row()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let result = run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "dev"])?,
        &context,
        &mut Vec::new(),
    );
    let Err(error) = result else {
        return Err("duplicate profile create should fail".into());
    };
    assert_eq!(error.exit_code(), 67);
    assert!(error.to_string().contains("profile already exists"));

    let store = crate::open_store(&context)?;
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROFILE_CREATE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn profile_create_rejects_reserved_default_name_without_audit_row()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let result = run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "_default"])?,
        &context,
        &mut Vec::new(),
    );
    let Err(error) = result else {
        return Err("creating the _default profile must fail".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::InvalidProfileName.exit_code());

    let store = crate::open_store(&context)?;
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROFILE_CREATE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn use_profile_writes_profile_change_audit_row() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "staging"])?,
        &context,
        &mut Vec::new(),
    )?;

    let mut output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "use", "staging"])?, &context, &mut output)?;
    assert!(String::from_utf8(output)?.contains("active profile: staging"));

    let config = crate::read_project_config(&directory.path().join("locket.toml"))?;
    assert_eq!(config.default_profile.as_str(), "staging");

    let store = crate::open_store(&context)?;
    let (profile_id, command, secret_name, metadata): (
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = store.connection().query_row(
        "SELECT profile_id, command, secret_name, metadata_json
         FROM audit_log
         WHERE action = 'PROFILE_CHANGE' AND command = 'use'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(command.as_deref(), Some("use"));
    assert_eq!(secret_name, None);
    assert_eq!(metadata["action"], json!("PROFILE_CHANGE"));
    assert_eq!(metadata["status"], json!("SUCCESS"));
    assert_eq!(metadata["operation"], json!("use"));
    assert_eq!(metadata["command"], json!("use"));
    assert_eq!(metadata["project_id"].as_str(), Some(config.project_id.as_str()));
    assert_eq!(metadata["prior_profile_name"], json!("dev"));
    assert_eq!(metadata["new_profile_name"], json!("staging"));
    assert_eq!(metadata["new_profile_id"].as_str(), profile_id.as_deref());
    assert_eq!(metadata["root_hash"].as_str().map(str::len), Some(64));
    assert!(metadata.get("secret_name").is_none());
    Ok(())
}

#[test]
fn use_profile_same_default_writes_no_audit_row() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let mut output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "use", "dev"])?, &context, &mut output)?;
    assert!(String::from_utf8(output)?.contains("unchanged"));

    let store = crate::open_store(&context)?;
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROFILE_CHANGE' AND command = 'use'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn use_profile_missing_profile_writes_no_audit_row() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let result = run_with_context(
        Cli::try_parse_from(["locket", "use", "staging"])?,
        &context,
        &mut Vec::new(),
    );
    assert_error_contains(result, "profile not found");
    let config = crate::read_project_config(&directory.path().join("locket.toml"))?;
    assert_eq!(config.default_profile.as_str(), "dev");

    let store = crate::open_store(&context)?;
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROFILE_CHANGE' AND command = 'use'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn profile_mark_dangerous_writes_profile_change_audit_with_prior_flags()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    let mark_context =
        test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "dev\n");
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "dev"])?,
        &mark_context,
        &mut Vec::new(),
    )?;

    let store = crate::open_store(&mark_context)?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'PROFILE_CHANGE'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert!(metadata.contains("\"operation\":\"set_dangerous\""));
    assert!(metadata.contains("\"prior_dangerous\":false"));
    assert!(metadata.contains("\"new_dangerous\":true"));
    assert!(metadata.contains("\"profile_name\":\"dev\""));
    Ok(())
}

#[test]
fn profile_mark_dangerous_rejects_wrong_typed_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    let bad_context =
        test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "wrong\n");
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "dev"])?,
        &bad_context,
        &mut output,
    );
    assert_error_contains(result, "confirmation did not match");
    let store = crate::open_store(&bad_context)?;
    let project_id: String =
        store.connection().query_row("SELECT id FROM projects LIMIT 1", [], |row| row.get(0))?;
    let profile = store.get_profile_by_name(&project_id, "dev")?.ok_or("profile missing")?;
    assert!(!profile.dangerous, "rejected confirmation must not flip flag");
    Ok(())
}

#[test]
fn profile_mark_dangerous_honors_configured_user_verification()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    let context = test_context_with_key_store(&directory, Arc::clone(&key_store));
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "config",
            "set",
            "user_verification_required_for.dangerous_profile_switch",
            "true",
        ])?,
        &context,
        &mut Vec::new(),
    )?;

    let denied_context = context_with_user_verifier(
        &test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "dev\n"),
        Arc::new(MemoryLocalUserVerifier::denying()),
    );
    let result = run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "dev"])?,
        &denied_context,
        &mut Vec::new(),
    );
    let Err(error) = result else {
        return Err("denied user verification must reject dangerous flag change".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::UserVerificationFailed.exit_code());
    let store = crate::open_store(&denied_context)?;
    let project_id: String =
        store.connection().query_row("SELECT id FROM projects LIMIT 1", [], |row| row.get(0))?;
    let profile = store.get_profile_by_name(&project_id, "dev")?.ok_or("profile missing")?;
    assert!(!profile.dangerous);

    let verified_context =
        test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "dev\n");
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "dev"])?,
        &verified_context,
        &mut Vec::new(),
    )?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'PROFILE_CHANGE'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata["user_verification"]["required"], json!(true));
    assert_eq!(metadata["user_verification"]["satisfied"], json!(true));
    assert_eq!(metadata["user_verification"]["method"], json!("test"));
    Ok(())
}

#[test]
fn profile_clear_dangerous_requires_clear_prefix_in_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "dev"])?,
        &test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "dev\n"),
        &mut Vec::new(),
    )?;

    let bare_name_context =
        test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "dev\n");
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "profile", "clear-dangerous", "dev"])?,
        &bare_name_context,
        &mut output,
    );
    assert_error_contains(result, "confirmation did not match");

    let prefix_context = test_context_with_key_store_and_confirmation(
        &directory,
        Arc::clone(&key_store),
        "clear dev\n",
    );
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "clear-dangerous", "dev"])?,
        &prefix_context,
        &mut output,
    )?;
    assert!(String::from_utf8(output)?.contains("dangerous=not-dangerous"));
    Ok(())
}

#[test]
fn profile_mark_dangerous_is_no_op_when_already_dangerous() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "dev"])?,
        &test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "dev\n"),
        &mut Vec::new(),
    )?;
    let no_confirmation_context = test_context_with_key_store_and_confirmation(
        &directory,
        Arc::clone(&key_store),
        "should-not-be-read\n",
    );
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "dev"])?,
        &no_confirmation_context,
        &mut output,
    )?;
    let output = String::from_utf8(output)?;
    assert!(output.contains("dangerous=dangerous unchanged"));
    let store = crate::open_store(&no_confirmation_context)?;
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROFILE_CHANGE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 1, "no-op mark must not append a new audit row");
    Ok(())
}

#[test]
fn profile_mark_dangerous_unknown_profile_errors_without_audit()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    let context = test_context_with_key_store_and_confirmation(
        &directory,
        Arc::clone(&key_store),
        "missing\n",
    );
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "missing"])?,
        &context,
        &mut output,
    );
    assert_error_contains(result, "profile not found");
    let store = crate::open_store(&context)?;
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROFILE_CHANGE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn profile_dangerous_marking_updates_metadata_only() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    let init_context = test_context_with_key_store(&directory, Arc::clone(&key_store));
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &init_context,
        &mut output,
    )?;

    let mark_context =
        test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "dev\n");
    let mut mark_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "dev"])?,
        &mark_context,
        &mut mark_output,
    )?;
    let mark_output = String::from_utf8(mark_output)?;
    assert!(mark_output.contains("dangerous=dangerous"));
    assert!(mark_output.contains("metadata_only: yes"));
    assert!(mark_output.contains("active_secrets: 0"));
    assert!(mark_output.contains("directory_grants: 0"));
    assert!(mark_output.contains("prior=not-dangerous"));

    let mut list_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "list"])?,
        &mark_context,
        &mut list_output,
    )?;
    let list_output = String::from_utf8(list_output)?;
    assert!(list_output.contains("* dev"));
    assert!(list_output.contains("dangerous"));

    let clear_context = test_context_with_key_store_and_confirmation(
        &directory,
        Arc::clone(&key_store),
        "clear dev\n",
    );
    let mut clear_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "clear-dangerous", "dev"])?,
        &clear_context,
        &mut clear_output,
    )?;
    let clear_output = String::from_utf8(clear_output)?;
    assert!(clear_output.contains("dangerous=not-dangerous"));
    assert!(clear_output.contains("prior=dangerous"));
    let mut list_after_clear = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "list"])?,
        &clear_context,
        &mut list_after_clear,
    )?;
    assert!(!String::from_utf8(list_after_clear)?.contains("dangerous"));
    Ok(())
}

#[test]
fn dangerous_profile_cli_rejects_a_non_owner_team_member_before_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--no-device", "--no-passkey"])?,
        &context,
        &mut Vec::new(),
    )?;
    let project_id = crate::require_project(&context)?.config.project_id;
    let store = crate::open_store(&context)?;
    store.insert_team(&locket_store::TeamRecord {
        id: "lk_team_test".to_owned(),
        project_id: project_id.to_string(),
        name: "Fixture team".to_owned(),
        created_at: 1,
        updated_at: 1,
    })?;
    store.connection().execute(
        "INSERT INTO devices(id, project_id, name, signing_public_key, sealing_public_key,
                             fingerprint, local, created_at)
         VALUES ('lk_dev_test', ?1, 'fixture-device', zeroblob(32), zeroblob(32),
                 'fixture-fingerprint', 1, 1)",
        [project_id.as_str()],
    )?;
    store.insert_team_member(
        "lk_member_test",
        "lk_team_test",
        Some("lk_dev_test"),
        "Fixture developer",
        "developer",
        1,
    )?;

    for (command, original) in [("mark-dangerous", false), ("clear-dangerous", true)] {
        store.set_profile_dangerous(project_id.as_str(), "dev", original)?;
        let mut output = Vec::new();
        let result = run_with_context(
            Cli::try_parse_from(["locket", "profile", command, "dev"])?,
            &context,
            &mut output,
        );
        assert!(matches!(
            result,
            Err(crate::CliError::Typed { kind: locket_core::LocketError::TeamRoleDenied, .. })
        ));
        assert_eq!(output, Vec::<u8>::new());
        assert_eq!(
            store.get_profile_by_name(project_id.as_str(), "dev")?.ok_or("missing dev")?.dangerous,
            original
        );
    }
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action='PROFILE_CHANGE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[test]
fn profile_changes_leave_the_vault_and_config_intact_when_auditing_fails()
-> Result<(), Box<dyn std::error::Error>> {
    for failure in [
        "CREATE TRIGGER reject_profile_change BEFORE INSERT ON audit_log
         WHEN NEW.action='PROFILE_CHANGE' BEGIN SELECT RAISE(ABORT, 'fixture audit failure'); END;",
        "CREATE TABLE deferred_profile_change
         (project_id TEXT REFERENCES projects(id) DEFERRABLE INITIALLY DEFERRED);
         CREATE TRIGGER reject_profile_commit AFTER INSERT ON audit_log
         WHEN NEW.action='PROFILE_CHANGE'
         BEGIN INSERT INTO deferred_profile_change VALUES ('fixture missing project'); END;",
    ] {
        let directory = tempdir()?;
        let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
            Arc::new(MemoryMasterKeyStore::default());
        let context =
            test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "dev");
        for args in
            [vec!["locket", "init", "--name", "app"], vec!["locket", "profile", "create", "qa"]]
        {
            run_with_context(Cli::try_parse_from(args)?, &context, &mut Vec::new())?;
        }
        let config = directory.path().join(crate::LOCKET_TOML);
        let previous = std::fs::read_to_string(&config)? + "\n# fixture comment\n";
        std::fs::write(&config, &previous)?;
        let project = crate::require_project(&context)?.config.project_id;
        let store = crate::open_store(&context)?;
        store.connection().execute_batch(failure)?;

        let mark = Cli::try_parse_from(["locket", "profile", "mark-dangerous", "dev"])?;
        assert!(run_with_context(mark, &context, &mut Vec::new()).is_err());
        assert!(
            !store.get_profile_by_name(project.as_str(), "dev")?.ok_or("missing dev")?.dangerous
        );
        let switch = Cli::try_parse_from(["locket", "use", "qa"])?;
        assert!(run_with_context(switch, &context, &mut Vec::new()).is_err());
        assert_eq!(std::fs::read_to_string(&config)?, previous);
        let count: i64 = store.connection().query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action='PROFILE_CHANGE'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(count, 0);
    }
    Ok(())
}

#[test]
fn project_root_commands_manage_trusted_roots() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut output,
    )?;

    let mut list_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "project", "list-roots"])?,
        &context,
        &mut list_output,
    )?;
    let list_output = String::from_utf8(list_output)?;
    assert!(list_output.contains("display_path:"));
    let root_hash = list_output
        .lines()
        .find_map(|line| line.strip_prefix("root_hash: "))
        .ok_or("root hash should be listed")?
        .to_owned();
    assert_eq!(root_hash.len(), 64);

    let mut trust_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "project", "trust-root"])?,
        &context,
        &mut trust_output,
    )?;
    let trust_output = String::from_utf8(trust_output)?;
    assert!(trust_output.contains("canonical_path:"));
    assert!(trust_output.contains("trusted root already present"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let trusted_row_count: u32 =
        store.connection().query_row("SELECT COUNT(*) FROM project_roots", [], |row| row.get(0))?;
    assert_eq!(trusted_row_count, 1);

    let mut failed_trust_output = Vec::new();
    let failed_trust_context = context_with_confirmation(&context, "wrong\n");
    let failed_trust = run_with_context(
        Cli::try_parse_from(["locket", "project", "trust-root"])?,
        &failed_trust_context,
        &mut failed_trust_output,
    );
    assert_error_contains(failed_trust, "confirmation did not match project name");
    let trusted_row_count_after_failed_confirm: u32 =
        store.connection().query_row("SELECT COUNT(*) FROM project_roots", [], |row| row.get(0))?;
    assert_eq!(trusted_row_count_after_failed_confirm, 1);

    let mut untrust_output = Vec::new();
    let untrust_context = context_with_confirmation(&context, &format!("{root_hash}\n"));
    run_with_context(
        Cli::try_parse_from(["locket", "project", "untrust-root", root_hash.as_str()])?,
        &untrust_context,
        &mut untrust_output,
    )?;
    let untrust_output = String::from_utf8(untrust_output)?;
    assert!(untrust_output.contains("trusted root removed"));
    assert!(untrust_output.contains("directory_grants_revoked: 0"));

    let mut status_output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "status"])?, &context, &mut status_output)?;
    assert!(String::from_utf8(status_output)?.contains("trusted_root: no"));

    let mut relist_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "project", "list-roots"])?,
        &context,
        &mut relist_output,
    )?;
    assert!(String::from_utf8(relist_output)?.contains("no trusted roots"));

    let mut retrust_output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "project", "trust-root"])?,
        &context,
        &mut retrust_output,
    )?;
    assert!(String::from_utf8(retrust_output)?.contains("trusted root added"));

    let audit_actions: Vec<String> = {
        let mut statement = store
            .connection()
            .prepare("SELECT metadata_json FROM audit_log WHERE action = 'TRUST_ROOT'")?;
        statement.query_map([], |row| row.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?
    };
    assert_eq!(audit_actions.len(), 3);
    assert!(audit_actions.iter().any(|metadata| metadata.contains("\"operation\":\"refresh\"")));
    assert!(audit_actions.iter().any(|metadata| metadata.contains("\"operation\":\"untrust\"")));
    assert!(audit_actions.iter().any(|metadata| metadata.contains("\"operation\":\"trust\"")));
    Ok(())
}

#[test]
fn team_init_writes_team_init_audit_row_and_team_record() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "team", "init", "platform-team"])?,
        &context,
        &mut output,
    )?;
    let output = String::from_utf8(output)?;
    assert!(output.contains("team initialized: platform-team"));
    assert!(output.contains("metadata_only: yes"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let project_id: String =
        store.connection().query_row("SELECT id FROM projects LIMIT 1", [], |row| row.get(0))?;
    let team = store.get_team_by_project(&project_id)?.ok_or("team row should exist")?;
    assert_eq!(team.name, "platform-team");
    assert!(team.id.starts_with("lk_team_"));

    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'TEAM_INIT'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    let metadata_json: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata_json["status"], "SUCCESS");
    assert_eq!(metadata_json["command"], "team init");
    assert_eq!(metadata_json["team_name"], "platform-team");
    assert_eq!(metadata_json["team_id"], team.id);
    assert_eq!(metadata_json["project_id"], project_id);
    Ok(())
}

#[test]
fn team_init_rejects_already_initialized_project() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "team", "init", "platform-team"])?,
        &context,
        &mut Vec::new(),
    )?;

    let result = run_with_context(
        Cli::try_parse_from(["locket", "team", "init", "another-team"])?,
        &context,
        &mut Vec::new(),
    );
    let Err(error) = result else {
        return Err("re-init must reject the second team".into());
    };
    assert_eq!(error.exit_code(), 67);
    assert!(error.to_string().contains("team already initialized"));

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let team_init_count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'TEAM_INIT'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(team_init_count, 1, "rejected re-init must not write a second TEAM_INIT row");
    Ok(())
}

#[test]
fn use_dangerous_profile_requires_typed_confirmation() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod"])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "prod"])?,
        &test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "prod\n"),
        &mut Vec::new(),
    )?;

    // Wrong confirmation is rejected
    let result = run_with_context(
        Cli::try_parse_from(["locket", "use", "prod"])?,
        &test_context_with_key_store_and_confirmation(
            &directory,
            Arc::clone(&key_store),
            "wrong\n",
        ),
        &mut Vec::new(),
    );
    let Err(error) = result else {
        return Err("use dangerous profile with wrong confirmation must fail".into());
    };
    assert_eq!(error.exit_code(), 68, "ConfirmationFailed is exit 68");
    assert!(error.to_string().contains("confirmation did not match"));

    // Config must not have changed
    let config = crate::read_project_config(&directory.path().join("locket.toml"))?;
    assert_eq!(config.default_profile.as_str(), "dev", "failed use must not switch profile");

    // No PROFILE_CHANGE with command=use written for the failed attempt
    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let use_count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROFILE_CHANGE' AND command = 'use'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(use_count, 0, "rejected dangerous switch must not write a PROFILE_CHANGE audit row");

    Ok(())
}

#[test]
fn use_dangerous_profile_succeeds_with_correct_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod"])?,
        &test_context_with_key_store(&directory, Arc::clone(&key_store)),
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "prod"])?,
        &test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "prod\n"),
        &mut Vec::new(),
    )?;

    let mut output = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "use", "prod"])?,
        &test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "prod\n"),
        &mut output,
    )?;
    let output = String::from_utf8(output)?;
    assert!(output.contains("dangerous_profile: prod"));
    assert!(output.contains("active profile: prod"));

    let config = crate::read_project_config(&directory.path().join("locket.toml"))?;
    assert_eq!(config.default_profile.as_str(), "prod");

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'PROFILE_CHANGE' AND command = 'use'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    assert!(metadata.contains("\"new_profile_dangerous\":true"));
    assert!(metadata.contains("\"new_profile_name\":\"prod\""));
    assert!(metadata.contains("\"prior_profile_name\":\"dev\""));
    Ok(())
}

#[test]
fn use_dangerous_profile_honors_configured_user_verification()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    let context = test_context_with_key_store(&directory, Arc::clone(&key_store));
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "mark-dangerous", "prod"])?,
        &test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "prod\n"),
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "config",
            "set",
            "user_verification_required_for.dangerous_profile_switch",
            "true",
        ])?,
        &context,
        &mut Vec::new(),
    )?;

    let denied_context = context_with_user_verifier(
        &test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "prod\n"),
        Arc::new(MemoryLocalUserVerifier::denying()),
    );
    let result = run_with_context(
        Cli::try_parse_from(["locket", "use", "prod"])?,
        &denied_context,
        &mut Vec::new(),
    );
    let Err(error) = result else {
        return Err("denied user verification must reject dangerous profile switch".into());
    };
    assert_eq!(error.exit_code(), locket_core::LocketError::UserVerificationFailed.exit_code());
    let config = crate::read_project_config(&directory.path().join("locket.toml"))?;
    assert_eq!(config.default_profile.as_str(), "dev");

    let verified_context =
        test_context_with_key_store_and_confirmation(&directory, Arc::clone(&key_store), "prod\n");
    run_with_context(
        Cli::try_parse_from(["locket", "use", "prod"])?,
        &verified_context,
        &mut Vec::new(),
    )?;
    let store = crate::open_store(&verified_context)?;
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'PROFILE_CHANGE' AND command = 'use'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata["user_verification"]["required"], json!(true));
    assert_eq!(metadata["user_verification"]["satisfied"], json!(true));
    assert_eq!(metadata["user_verification"]["method"], json!("test"));
    Ok(())
}

#[test]
fn use_non_dangerous_profile_requires_no_confirmation() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "staging"])?,
        &context,
        &mut Vec::new(),
    )?;

    let mut output = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "use", "staging"])?, &context, &mut output)?;
    let output = String::from_utf8(output)?;
    assert!(
        !output.contains("dangerous_profile"),
        "non-dangerous switch must not show dangerous prompt"
    );
    assert!(output.contains("active profile: staging"));
    Ok(())
}

#[test]
fn policy_refresh_refuses_changed_source_even_after_correct_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    struct ChangeWhileConfirming {
        path: PathBuf,
        replacement: String,
    }

    impl crate::ConfirmationReader for ChangeWhileConfirming {
        fn read_confirmation(&self, prompt: &str) -> Result<String, crate::CliError> {
            assert_eq!(prompt, "policy refresh");
            fs::write(&self.path, &self.replacement)?;
            Ok("dev\n".to_owned())
        }
    }

    let directory = tempdir()?;
    let context = test_context(&directory);
    let path = context.cwd.join("locket.toml");
    for args in [
        vec!["locket", "init", "--name", "app", "--no-device", "--no-passkey"],
        vec!["locket", "policy", "add", "dev", "--", test_true()],
    ] {
        run_with_context(Cli::try_parse_from(args)?, &context, &mut Vec::new())?;
    }
    let original = fs::read_to_string(&path)?;
    let store = crate::open_store(&context)?;
    let before: String = store.connection().query_row(
        "SELECT normalized_json FROM command_policies WHERE name='dev'",
        [],
        |row| row.get(0),
    )?;
    let proposed = format!("{original}\nshared_secrets=['NEW_ACCESS']\n");
    fs::write(&path, &proposed)?;
    let replacement = proposed.replace("NEW_ACCESS", "UNREVIEWED_ACCESS");
    let approving = RuntimeContext {
        confirmation_reader: Arc::new(ChangeWhileConfirming {
            path: path.clone(),
            replacement: replacement.clone(),
        }),
        ..context
    };

    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(["locket", "policy", "refresh", "dev"])?,
        &approving,
        &mut output,
    );
    assert!(matches!(result, Err(crate::CliError::Typed {
        kind: locket_core::LocketError::MetadataInvalid, ref message
    }) if message == "command configuration changed during approval; retry policy refresh"));
    let review = String::from_utf8(output)?;
    assert!(review.contains("shared_secret_names: NEW_ACCESS"));
    assert!(!review.contains("UNREVIEWED_ACCESS"));
    let after: String = store.connection().query_row(
        "SELECT normalized_json FROM command_policies WHERE name='dev'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(before, after);
    assert_eq!(fs::read_to_string(path)?, replacement);
    Ok(())
}

#[test]
fn policy_doctor_warns_when_root_policy_overlaps_nested_locket_project_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let nested = root.join("apps/api");
    fs::create_dir_all(&nested)?;

    let root_ctx = test_context(&directory);
    let nested_ctx = RuntimeContext { cwd: nested, ..root_ctx.clone() };
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "api-app", "--profile", "dev"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "api-dev", "--", "/usr/bin/true"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "policy",
            "require",
            "api-dev",
            "DATABASE_URL",
            "REDIS_URL",
        ])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;

    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "root-app", "--profile", "dev"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;

    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "/usr/bin/true"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;
    let mut require_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "require", "dev", "DATABASE_URL", "ROOT_ONLY"])?,
        &root_ctx,
        &mut require_out,
    )?;
    let require_text = String::from_utf8(require_out)?;
    assert!(
        require_text.contains("warning: policy dev grants keys overlapping nested Locket project")
            && require_text.contains("DATABASE_URL"),
        "{require_text}"
    );

    let mut doctor_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "doctor"])?,
        &root_ctx,
        &mut doctor_out,
    )?;
    let doctor_text = String::from_utf8(doctor_out)?;
    assert!(
        doctor_text.contains("warning: policy dev grants keys overlapping nested Locket project")
            && doctor_text.contains("DATABASE_URL"),
        "{doctor_text}"
    );
    Ok(())
}

#[test]
fn import_dry_run_hints_setup_when_uninitialized_and_shows_consumer_warnings_without_archive()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let context = test_context(&directory);
    fs::write(root.join(".env"), "API_KEY=fixture\n")?;
    fs::write(root.join("package.json"), r#"{"dependencies":{"dotenv":"^16.0.0"}}"#)?;

    let Err(err) = run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--dry-run"])?,
        &context,
        &mut Vec::new(),
    ) else {
        return Err("uninitialized import should fail".into());
    };
    assert_eq!(err.exit_code(), locket_core::LocketError::ProjectNotFound.exit_code());
    assert!(err.to_string().contains("locket setup"), "{err}");

    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "preview-app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    let mut out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--dry-run", "--json"])?,
        &context,
        &mut out,
    )?;
    let report: serde_json::Value = serde_json::from_slice(&out)?;
    // A dependency-only note is advisory.
    assert!(report.get("archive_consumer_warnings").is_none(), "{report}");
    let warnings = report["archive_advisory_warnings"].as_array().ok_or("missing warnings")?;
    assert!(
        warnings
            .iter()
            .any(|w| w.as_str().is_some_and(|s| s.contains("package.json depends on dotenv"))),
        "{report}"
    );
    Ok(())
}

#[derive(Default)]
pub(super) struct MultiProjectTestKeyStore {
    keys: std::sync::Mutex<
        std::collections::BTreeMap<String, zeroize::Zeroizing<locket_crypto::KeyBytes>>,
    >,
}

impl locket_platform::MasterKeyStore for MultiProjectTestKeyStore {
    fn store_master_key(
        &self,
        project_id: &str,
        master_key: &locket_crypto::KeyBytes,
    ) -> Result<(), locket_platform::PlatformError> {
        self.keys
            .lock()
            .map_err(|_| locket_platform::PlatformError::MemoryPoisoned)?
            .insert(project_id.to_owned(), zeroize::Zeroizing::new(*master_key));
        Ok(())
    }

    fn load_master_key(
        &self,
        project_id: &str,
    ) -> Result<zeroize::Zeroizing<locket_crypto::KeyBytes>, locket_platform::PlatformError> {
        let guard = self.keys.lock().map_err(|_| locket_platform::PlatformError::MemoryPoisoned)?;
        guard.get(project_id).cloned().ok_or(locket_platform::PlatformError::MasterKeyNotFound)
    }

    fn delete_master_key(&self, project_id: &str) -> Result<(), locket_platform::PlatformError> {
        self.keys
            .lock()
            .map_err(|_| locket_platform::PlatformError::MemoryPoisoned)?
            .remove(project_id);
        Ok(())
    }
}

#[test]
fn policy_doctor_marks_differing_vs_matching_nested_project_overlap_values()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let nested = root.join("apps/api");
    fs::create_dir_all(&nested)?;

    let root_ctx =
        test_context_with_key_store(&directory, Arc::new(MultiProjectTestKeyStore::default()));
    let nested_ctx = RuntimeContext { cwd: nested, ..root_ctx.clone() };
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "api-app", "--profile", "dev"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "root-app", "--profile", "dev"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;

    // Import distinct DATABASE_URL values and identical SHARED_KEY values.
    fs::write(
        root.join("apps/api/.env"),
        "DATABASE_URL=postgres://nested-secret-value\nSHARED_KEY=same-secret-value\n",
    )?;
    fs::write(
        root.join(".env"),
        "DATABASE_URL=postgres://root-secret-value\nSHARED_KEY=same-secret-value\n",
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--keep"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--keep"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;

    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "/usr/bin/true"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "require", "dev", "DATABASE_URL", "SHARED_KEY"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;

    let mut doctor_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "doctor"])?,
        &root_ctx,
        &mut doctor_out,
    )?;
    let doctor_text = String::from_utf8(doctor_out)?;
    assert!(doctor_text.contains("1 differ: DATABASE_URL; 1 match"), "{doctor_text}");
    assert!(!doctor_text.contains("root-secret-value"), "{doctor_text}");
    assert!(!doctor_text.contains("nested-secret-value"), "{doctor_text}");
    assert!(!doctor_text.contains("same-secret-value"), "{doctor_text}");
    Ok(())
}

fn echo_prefix() -> Vec<String> {
    #[cfg(windows)]
    {
        vec![
            std::env::var("COMSPEC").unwrap_or_else(|_| "cmd.exe".to_owned()),
            "/D".to_owned(),
            "/C".to_owned(),
            "echo".to_owned(),
        ]
    }
    #[cfg(not(windows))]
    {
        vec!["/bin/echo".to_owned()]
    }
}

#[test]
fn policy_allow_extra_args_supports_named_policies_and_enforces_secret_acls()
-> Result<(), Box<dyn std::error::Error>> {
    use std::fmt::Write as _;

    let directory = tempdir()?;
    let root = directory.path();
    let context = test_context(&directory);
    let echo = echo_prefix();
    let argv = || echo.iter().map(String::as_str);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "hh-app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    fs::write(root.join(".env"), "RPC_URL=https://rpc.example\n")?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--keep"])?,
        &context,
        &mut Vec::new(),
    )?;

    // Policy with allow_extra_args enabled.
    run_with_context(
        Cli::try_parse_from(
            ["locket", "policy", "add", "hh", "--allow-extra-args", "--"]
                .into_iter()
                .chain(argv())
                .chain(["run"]),
        )?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "require", "hh", "RPC_URL"])?,
        &context,
        &mut Vec::new(),
    )?;

    // Policy without allow_extra_args.
    run_with_context(
        Cli::try_parse_from(
            ["locket", "policy", "add", "strict", "--"].into_iter().chain(argv()).chain(["fixed"]),
        )?,
        &context,
        &mut Vec::new(),
    )?;
    let Err(strict_err) = run_with_context(
        Cli::try_parse_from(["locket", "run", "strict", "--", "extra"])?,
        &context,
        &mut Vec::new(),
    ) else {
        return Err("strict policy should reject extra arguments".into());
    };
    assert!(strict_err.to_string().contains("does not allow extra arguments"), "{strict_err}");

    // Named policy + trailing extra arguments.
    let code = run_with_context(
        Cli::try_parse_from([
            "locket",
            "run",
            "hh",
            "--",
            "scripts/deploy.ts",
            "--network",
            "sepolia",
        ])?,
        &context,
        &mut Vec::new(),
    )?;
    assert_eq!(code, 0);

    // Secret ACL allow_argv is enforced against the FULL argv including extra args.
    let mut toml_text = fs::read_to_string(root.join(crate::LOCKET_TOML))?;
    let allowed = argv().chain(["run", "scripts/*", "--network", "sepolia"]).collect::<Vec<_>>();
    writeln!(
        toml_text,
        "\n[secrets.RPC_URL]\nallow_argv = [{}]",
        serde_json::to_string(&allowed)?
    )?;
    fs::write(root.join(crate::LOCKET_TOML), toml_text)?;
    let refresh_ctx = context_with_confirmation(&context, "hh\n");
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "refresh", "hh"])?,
        &refresh_ctx,
        &mut Vec::new(),
    )?;
    let code = run_with_context(
        Cli::try_parse_from([
            "locket",
            "run",
            "hh",
            "--",
            "scripts/deploy.ts",
            "--network",
            "sepolia",
        ])?,
        &context,
        &mut Vec::new(),
    )?;
    assert_eq!(code, 0);
    let Err(acl_err) = run_with_context(
        Cli::try_parse_from([
            "locket",
            "run",
            "hh",
            "--",
            "scripts/deploy.ts",
            "--network",
            "mainnet",
        ])?,
        &context,
        &mut Vec::new(),
    ) else {
        return Err("secret ACL should block disallowed extra args".into());
    };
    assert_eq!(acl_err.exit_code(), locket_core::LocketError::InvalidPolicy.exit_code());
    assert!(acl_err.to_string().contains("secret ACL denied"), "{acl_err}");
    Ok(())
}

#[test]
fn init_here_creates_nested_project_and_policy_remove_trims_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let nested = root.join("packages/db");
    fs::create_dir_all(&nested)?;

    let root_ctx =
        test_context_with_key_store(&directory, Arc::new(MultiProjectTestKeyStore::default()));
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "root-repo", "--profile", "dev"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;

    let nested_ctx = RuntimeContext { cwd: nested.clone(), ..root_ctx };
    let mut reuse_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "db-pkg", "--profile", "dev"])?,
        &nested_ctx,
        &mut reuse_out,
    )?;
    let reuse_text = String::from_utf8(reuse_out)?;
    assert!(
        reuse_text.contains("parent directory") && reuse_text.contains("locket setup --here"),
        "{reuse_text}"
    );
    assert!(!nested.join(crate::LOCKET_TOML).exists());

    run_with_context(
        Cli::try_parse_from(["locket", "init", "--here", "--name", "db-pkg", "--profile", "dev"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    assert!(nested.join(crate::LOCKET_TOML).is_file());

    // `policy remove` / `policy revoke` removes keys from required/optional lists.
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "test", "--", "/usr/bin/true"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "require", "test", "KEEP_KEY", "MNEMONIC"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "allow", "test", "PRIVATE_KEY"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "remove", "test", "MNEMONIC", "PRIVATE_KEY"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    let doc = locket_core::PolicyDocument::from_toml_str(&fs::read_to_string(
        nested.join(crate::LOCKET_TOML),
    )?)?;
    let policy = &doc.commands["test"];
    assert_eq!(policy.required_secrets.len(), 1);
    assert_eq!(policy.required_secrets[0].as_str(), "KEEP_KEY");
    assert_eq!(policy.optional_secrets, [] as [locket_core::SecretName; 0]);
    Ok(())
}

#[test]
fn profile_create_fails_closed_without_leaving_orphan_profile_when_master_key_unavailable()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "orphan-check", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;

    // Swap in an empty key store to simulate an inaccessible/locked keychain.
    let locked_ctx = test_context_with_key_store(
        &directory,
        Arc::new(locket_platform::MemoryMasterKeyStore::default()),
    );
    let Err(_) = run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod"])?,
        &locked_ctx,
        &mut Vec::new(),
    ) else {
        return Err("profile create should fail when master key is unavailable".into());
    };

    // Confirm `prod` was NOT left behind as a broken orphan in SQLite.
    let mut list_out = Vec::new();
    run_with_context(Cli::try_parse_from(["locket", "profile", "list"])?, &context, &mut list_out)?;
    let list_text = String::from_utf8(list_out)?;
    assert!(!list_text.contains("prod"), "orphan profile left in store: {list_text}");

    // Now create `prod` with the real key store and confirm it succeeds cleanly.
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod"])?,
        &context,
        &mut Vec::new(),
    )?;
    let mut list_out2 = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "list"])?,
        &context,
        &mut list_out2,
    )?;
    assert!(String::from_utf8(list_out2)?.contains("prod"));
    Ok(())
}

#[test]
fn profile_create_repairs_legacy_keyless_orphan_profile() -> Result<(), Box<dyn std::error::Error>>
{
    let directory = tempdir()?;
    let context = test_context(&directory);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "repair-app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    let (project_id, _) = test_project_id_and_master_key(&context)?;

    // Simulate a legacy keyless orphan row left by 0.3.13.
    {
        let store = crate::open_store(&context)?;
        assert!(store.insert_profile_if_absent("lk_prof_orphan", &project_id, "prod", false, 1)?);
    }

    // Re-running `profile create prod` heals the missing keys instead of failing forever.
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod"])?,
        &context,
        &mut Vec::new(),
    )?;
    fs::write(directory.path().join(".env.prod"), "PROD_TOKEN=fixture\n")?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env.prod", "--profile", "prod", "--keep"])?,
        &context,
        &mut Vec::new(),
    )?;

    // A second create once keys exist must fail with SecretAlreadyExists.
    let Err(dup) = run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod"])?,
        &context,
        &mut Vec::new(),
    ) else {
        return Err("complete profile should reject duplicate create".into());
    };
    assert_eq!(dup.exit_code(), locket_core::LocketError::SecretAlreadyExists.exit_code());
    Ok(())
}

#[test]
fn preferred_unlock_selector_uses_unique_name_and_falls_back_on_ambiguity()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("lk_proj_unique", "unique-app", 1)?;
    store.insert_project_if_absent("lk_proj_dup_a", "shared-name", 1)?;
    store.insert_project_if_absent("lk_proj_dup_b", "shared-name", 1)?;
    store.insert_project_if_absent("lk_shared_0001", "@shared", 1)?;

    // Unique name -> human-readable name.
    let s_unique =
        crate::commands::discovery::preferred_unlock_selector(Some(&store), "lk_proj_unique", None);
    assert_eq!(s_unique, "unique-app");

    // Ambiguous duplicate names -> falls back to unambiguous project_id.
    for id in ["lk_proj_dup_a", "lk_proj_dup_b"] {
        let sel = crate::commands::discovery::preferred_unlock_selector(Some(&store), id, None);
        assert_eq!(sel, id);
        let resolved = crate::commands::discovery::select_project(&store, directory.path(), &sel)?;
        assert_eq!(resolved.id, id);
    }

    // Global Vault -> @shared.
    let s_shared =
        crate::commands::discovery::preferred_unlock_selector(Some(&store), "lk_shared_0001", None);
    assert_eq!(s_shared, "@shared");
    Ok(())
}

#[test]
fn policy_allow_extra_args_blocks_lk_reference() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let context = test_context(&directory);
    let echo = echo_prefix();
    let argv = || echo.iter().map(String::as_str);
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "prefix-app", "--profile", "dev"])?,
        &context,
        &mut Vec::new(),
    )?;
    fs::write(root.join(".env"), "TOKEN_A=val-a\nTOKEN_B=val-b\n")?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--keep"])?,
        &context,
        &mut Vec::new(),
    )?;

    // Short prefix gets TOKEN_A; longer more-specific prefix gets TOKEN_B.
    run_with_context(
        Cli::try_parse_from(
            ["locket", "policy", "add", "short", "--allow-extra-args", "--"]
                .into_iter()
                .chain(argv()),
        )?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "require", "short", "TOKEN_A"])?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(
            ["locket", "policy", "add", "longer", "--allow-extra-args", "--"]
                .into_iter()
                .chain(argv())
                .chain(["subcmd"]),
        )?,
        &context,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "require", "longer", "TOKEN_B"])?,
        &context,
        &mut Vec::new(),
    )?;

    // Injecting lk:// in extra args must fail unless --allow-insecure-argv is passed.
    let Err(lk_err) = run_with_context(
        Cli::try_parse_from(["locket", "run", "longer", "--", "lk://dev/TOKEN_B"])?,
        &context,
        &mut Vec::new(),
    ) else {
        return Err("lk:// in extra args must be blocked by default".into());
    };
    assert!(lk_err.to_string().contains("--allow-insecure-argv"), "{lk_err}");

    // The named policy still accepts additional arguments after `--`.
    let code = run_with_context(
        Cli::try_parse_from(["locket", "run", "longer", "--", "arg1"])?,
        &context,
        &mut Vec::new(),
    )?;
    assert_eq!(code, 0);
    Ok(())
}

#[test]
fn policy_doctor_reports_all_matching_nested_overlap_without_false_diff()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let nested = root.join("apps/api");
    fs::create_dir_all(&nested)?;

    let root_ctx =
        test_context_with_key_store(&directory, Arc::new(MultiProjectTestKeyStore::default()));
    let nested_ctx = RuntimeContext { cwd: nested, ..root_ctx.clone() };
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "api-same", "--profile", "dev"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "root-same", "--profile", "dev"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;

    fs::write(root.join("apps/api/.env"), "K1=identical-secret-1\nK2=identical-secret-2\n")?;
    fs::write(root.join(".env"), "K1=identical-secret-1\nK2=identical-secret-2\n")?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--keep"])?,
        &nested_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--keep"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "/usr/bin/true"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "require", "dev", "K1", "K2"])?,
        &root_ctx,
        &mut Vec::new(),
    )?;

    let mut doctor_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "doctor"])?,
        &root_ctx,
        &mut doctor_out,
    )?;
    let text = String::from_utf8(doctor_out)?;
    assert!(text.contains("all 2 values currently match"), "{text}");
    assert!(!text.contains("identical-secret-1"), "{text}");
    assert!(!text.contains("identical-secret-2"), "{text}");
    Ok(())
}

#[test]
fn policy_remove_help_says_secret_names_to_remove() -> Result<(), Box<dyn std::error::Error>> {
    use clap::CommandFactory;
    let mut cmd = Cli::command();
    let policy = cmd.find_subcommand_mut("policy").ok_or("policy subcommand missing")?;
    let remove = policy.find_subcommand_mut("remove").ok_or("remove subcommand missing")?;
    let mut help = Vec::new();
    remove.write_long_help(&mut help)?;
    let text = String::from_utf8(help)?;
    assert!(text.contains("Secret names to remove"), "{text}");
    assert!(!text.contains("Secret names to add"), "{text}");
    Ok(())
}

#[test]
fn error_json_surfaces_unlock_required_for_keyring_interaction() {
    let err = crate::CliError::Platform(locket_platform::PlatformError::KeyringInteractionRequired);
    assert_eq!(err.exit_code(), locket_core::LocketError::UnlockRequired.exit_code());
    let json = crate::commands::discovery::error_json(&err);
    assert_eq!(json["error"]["code"], serde_json::json!("UnlockRequired"));
    assert_eq!(
        json["error"]["exit_code"],
        serde_json::json!(locket_core::LocketError::UnlockRequired.exit_code())
    );
    let msg = json["error"]["message"].as_str().unwrap_or("");
    assert!(msg.contains("locket unlock"), "{msg}");
    assert!(!msg.contains("vault operation failed"), "{msg}");
}

#[test]
fn error_json_keeps_the_recovery_hint_for_a_missing_root_wrapping_key() {
    let err = crate::CliError::Platform(locket_platform::PlatformError::RootWrappingKeyMissing);
    let json = crate::commands::discovery::error_json(&err);
    assert_eq!(json["error"]["code"], serde_json::json!("KeychainUnavailable"));
    assert_eq!(
        json["error"]["exit_code"],
        serde_json::json!(locket_core::LocketError::KeychainUnavailable.exit_code())
    );
    let msg = json["error"]["message"].as_str().unwrap_or("");
    assert!(
        msg.contains("root:local-v1")
            && msg.contains("move master-keys.v1.json aside")
            && msg.contains("locket recover"),
        "{msg}"
    );
}

#[test]
fn profile_list_flags_keyless_orphan_and_create_project_repairs_remotely()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempdir()?;
    let proj_dir = workspace.path().join("shipkeeper");
    let other_dir = workspace.path().join("elsewhere");
    fs::create_dir_all(&proj_dir)?;
    fs::create_dir_all(&other_dir)?;

    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MultiProjectTestKeyStore::default());
    let base_ctx = test_context_with_key_store(&workspace, Arc::clone(&key_store));
    let proj_ctx = RuntimeContext { cwd: proj_dir, ..base_ctx.clone() };
    let other_ctx = RuntimeContext { cwd: other_dir, ..base_ctx };

    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "shipkeeper", "--profile", "dev"])?,
        &proj_ctx,
        &mut Vec::new(),
    )?;

    // Simulate a legacy keyless orphan profile created by pre-0.3.14 `profile create`.
    let resolved = crate::require_project(&proj_ctx)?;
    let store = crate::open_store(&proj_ctx)?;
    store.insert_profile_if_absent(
        "lk_prof_orphan_prod",
        resolved.config.project_id.as_str(),
        "prod",
        false,
        1,
    )?;
    drop(store);

    // Listing from another directory flags the orphan with the exact repair command.
    let mut list_before = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "list", "--project", "shipkeeper"])?,
        &other_ctx,
        &mut list_before,
    )?;
    let before_text = String::from_utf8(list_before)?;
    assert!(
        before_text.contains(
            "[missing keys; run `locket profile create prod --project shipkeeper` to repair]"
        ),
        "{before_text}"
    );

    // Repairing remotely via `--project shipkeeper` installs both profile keys.
    let mut repair_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod", "--project", "shipkeeper"])?,
        &other_ctx,
        &mut repair_out,
    )?;
    let repair_text = String::from_utf8(repair_out)?;
    assert!(repair_text.contains("repaired profile keys for prod"), "{repair_text}");

    // Subsequent listing shows healthy profile with no missing-key flag.
    let mut list_after = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "list", "--project", "shipkeeper"])?,
        &other_ctx,
        &mut list_after,
    )?;
    let after_text = String::from_utf8(list_after)?;
    assert!(after_text.contains("prod (lk_prof_orphan_prod)"), "{after_text}");
    assert!(!after_text.contains("missing keys"), "{after_text}");
    Ok(())
}

struct NonInteractiveTestReader;

impl crate::ConfirmationReader for NonInteractiveTestReader {
    fn read_confirmation(&self, _prompt: &str) -> Result<String, crate::CliError> {
        Ok("approve 2 policies\n".to_owned())
    }
    fn is_interactive(&self) -> bool {
        false
    }
}

#[test]
fn policy_refresh_all_approves_multiple_projects_in_one_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempdir()?;
    let alpha_dir = workspace.path().join("alpha");
    let beta_dir = workspace.path().join("beta");
    let outside_dir = workspace.path().join("outside");
    fs::create_dir_all(&alpha_dir)?;
    fs::create_dir_all(&beta_dir)?;
    fs::create_dir_all(&outside_dir)?;

    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MultiProjectTestKeyStore::default());
    let base_ctx = test_context_with_key_store(&workspace, Arc::clone(&key_store));
    for (dir, proj, policy) in [(&alpha_dir, "alpha", "dev"), (&beta_dir, "beta", "build")] {
        let ctx = RuntimeContext { cwd: dir.clone(), ..base_ctx.clone() };
        run_with_context(
            Cli::try_parse_from(["locket", "init", "--name", proj, "--profile", "dev"])?,
            &ctx,
            &mut Vec::new(),
        )?;
        let toml_path = dir.join("locket.toml");
        let existing = fs::read_to_string(&toml_path)?;
        fs::write(
            &toml_path,
            format!(
                "{existing}\n[commands.{policy}]\nargv = [\"/usr/bin/true\"]\noverride = \"locket\"\n"
            ),
        )?;
    }

    let refresh_args =
        ["locket", "policy", "refresh", "--all", "--project", "alpha", "--project", "beta"];
    let bad_ctx = RuntimeContext {
        cwd: outside_dir.clone(),
        ..context_with_confirmation(&base_ctx, "approve 1 policy\n")
    };
    assert_error_contains(
        run_with_context(Cli::try_parse_from(refresh_args)?, &bad_ctx, &mut Vec::new()),
        "confirmation did not match",
    );

    let non_tty_ctx = RuntimeContext {
        cwd: outside_dir.clone(),
        confirmation_reader: Arc::new(NonInteractiveTestReader),
        ..base_ctx.clone()
    };
    assert_error_contains(
        run_with_context(Cli::try_parse_from(refresh_args)?, &non_tty_ctx, &mut Vec::new()),
        "requires interactive confirmation",
    );

    let ok_ctx = RuntimeContext {
        cwd: outside_dir,
        ..context_with_confirmation(&base_ctx, "approve 2 policies\n")
    };
    let mut out = Vec::new();
    run_with_context(Cli::try_parse_from(refresh_args)?, &ok_ctx, &mut out)?;
    let out_text = String::from_utf8(out)?;
    assert!(out_text.contains("policy_refresh_all: 2 pending across 2 project(s)"), "{out_text}");
    assert!(out_text.contains("approved_policies: 2"), "{out_text}");

    let mut again = Vec::new();
    run_with_context(Cli::try_parse_from(refresh_args)?, &ok_ctx, &mut again)?;
    let again_text = String::from_utf8(again)?;
    assert!(again_text.contains("policy_refresh_all: up_to_date"), "{again_text}");
    assert!(again_text.contains("pending: 0"), "{again_text}");
    Ok(())
}

#[test]
fn policy_detect_suggest_keys_intersects_source_and_vault_without_values()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let context = test_context(&directory);
    fs::write(root.join("package.json"), r#"{"scripts":{"dev":"next dev"}}"#)?;
    fs::write(
        root.join(".env"),
        "DATABASE_URL=super-secret-db-pass\nSTRIPE_KEY=sk_live_secret_123\nUNUSED_LEGACY_VAR=unused-secret-val\n",
    )?;
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/server.ts"),
        "const db = process.env.DATABASE_URL;\nconst { STRIPE_KEY } = process.env;\nconst extra = process.env.MISSING_FROM_ENV;\n",
    )?;
    // Test files should not cause UNUSED_LEGACY_VAR to be suggested.
    fs::write(root.join("src/server.test.ts"), "const x = process.env.UNUSED_LEGACY_VAR;\n")?;

    let mut text_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "detect", "--suggest-keys"])?,
        &context,
        &mut text_out,
    )?;
    let text = String::from_utf8(text_out)?;
    assert!(text.contains("referenced_keys (2): DATABASE_URL STRIPE_KEY"), "{text}");
    assert!(text.contains("unreferenced_keys (1): UNUSED_LEGACY_VAR"), "{text}");
    assert!(text.contains("code_only_keys (1): MISSING_FROM_ENV"), "{text}");
    assert!(text.contains("locket policy allow dev DATABASE_URL STRIPE_KEY"), "{text}");
    assert!(!text.contains("super-secret-db-pass"), "{text}");
    assert!(!text.contains("sk_live_secret_123"), "{text}");
    assert!(!text.contains("unused-secret-val"), "{text}");

    let mut json_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "detect", "--suggest-keys", "--json"])?,
        &context,
        &mut json_out,
    )?;
    let json_text = String::from_utf8(json_out)?;
    let parsed: serde_json::Value = serde_json::from_str(&json_text)?;
    assert_eq!(
        parsed["key_suggestions"]["referenced_keys"],
        serde_json::json!(["DATABASE_URL", "STRIPE_KEY"])
    );
    assert_eq!(
        parsed["key_suggestions"]["unreferenced_keys"],
        serde_json::json!(["UNUSED_LEGACY_VAR"])
    );
    assert_eq!(
        parsed["key_suggestions"]["code_only_keys"],
        serde_json::json!(["MISSING_FROM_ENV"])
    );
    assert_eq!(
        parsed["key_suggestions"]["suggested_allow_commands"],
        serde_json::json!(["locket policy allow dev DATABASE_URL STRIPE_KEY"])
    );
    assert!(!json_text.contains("super-secret-db-pass"), "{json_text}");
    Ok(())
}

#[test]
fn policy_detect_suggest_keys_scopes_compose_excludes_hardcoded_nested_and_sensitive()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let context = test_context(&directory);
    fs::write(
        root.join("Makefile"),
        "COMPOSE = docker compose -f docker-compose.yml\ndev:\n\t$(COMPOSE) up\ntest:\n\tpytest\n",
    )?;
    fs::write(
        root.join(".env"),
        "JWT_SECRET=s1\nRESEND_API_KEY=s2\nDATABASE_URL=s3\nPRIVATE_KEY=s4\nNESTED_API_SECRET=s5\n",
    )?;
    fs::write(
        root.join("docker-compose.yml"),
        "services:\n  api:\n    environment:\n      - RESEND_API_KEY\n      - DATABASE_URL=postgres://hardcoded/db\n      - JWT_SECRET=${JWT_SECRET}\n",
    )?;
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/app.py"),
        "import os\nx = os.getenv('PRIVATE_KEY')\ny = os.getenv('JWT_SECRET')\n",
    )?;
    // Nested Locket subproject must NOT bleed into root policy suggestions.
    fs::create_dir_all(root.join("apps/api/src"))?;
    fs::write(root.join("apps/api/locket.toml"), "schema_version = 1\n")?;
    fs::write(
        root.join("apps/api/src/index.ts"),
        "export const k = process.env.NESTED_API_SECRET;\n",
    )?;

    let mut json_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "detect", "--suggest-keys", "--json"])?,
        &context,
        &mut json_out,
    )?;
    let parsed: serde_json::Value = serde_json::from_str(&String::from_utf8(json_out)?)?;
    let policies = parsed["key_suggestions"]["policies"].as_array().ok_or("policies array")?;
    let dev = policies.iter().find(|p| p["policy"] == "dev").ok_or("dev policy")?;
    // Compose scope gets JWT_SECRET + bare pass-through RESEND_API_KEY, NOT hardcoded DATABASE_URL or NESTED_API_SECRET!
    assert_eq!(dev["referenced_keys"], serde_json::json!(["JWT_SECRET", "RESEND_API_KEY"]));
    assert_eq!(
        dev["suggested_allow_command"],
        serde_json::json!("locket policy allow dev JWT_SECRET RESEND_API_KEY")
    );
    let test_pol = policies.iter().find(|p| p["policy"] == "test").ok_or("test policy")?;
    // Non-runtime `test` policy excludes JWT_SECRET and PRIVATE_KEY into excluded_sensitive_keys and ignores nested apps/api.
    assert_eq!(test_pol["referenced_keys"], serde_json::json!(["RESEND_API_KEY"]));
    assert_eq!(
        test_pol["excluded_sensitive_keys"],
        serde_json::json!(["JWT_SECRET", "PRIVATE_KEY"])
    );
    assert_eq!(parsed["key_suggestions"]["scan_truncated"], serde_json::json!(false));
    Ok(())
}

#[test]
fn import_into_keyless_orphan_profile_reports_repair_before_keychain_unlock()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let mock_store = Arc::new(locket_platform::MockMasterKeyStore::default());
    let key_store: Arc<dyn MasterKeyStore + Send + Sync> = mock_store.clone();
    let ctx = test_context_with_key_store(&directory, key_store);

    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "rhypurr", "--profile", "dev"])?,
        &ctx,
        &mut Vec::new(),
    )?;
    let resolved = crate::require_project(&ctx)?;
    let store = crate::open_store(&ctx)?;
    store.insert_profile_if_absent(
        "lk_prof_orphan_staging",
        resolved.config.project_id.as_str(),
        "staging",
        false,
        1,
    )?;
    drop(store);

    // Simulate locked Keychain where reading the master key would fail.
    mock_store
        .set_load_failure(Some(locket_platform::MockMasterKeyStoreFailure::MasterKeyNotFound))?;
    fs::write(root.join(".env.staging"), "API_KEY=staging-val\n")?;

    let mut out = Vec::new();
    let code = run_with_context(
        Cli::try_parse_from([
            "locket",
            "import",
            ".env.staging",
            "--profile",
            "staging",
            "--keep",
            "--json",
        ])?,
        &ctx,
        &mut out,
    )?;
    assert_ne!(code, 0);
    let text = String::from_utf8(out)?;
    assert!(text.contains("missing its vault keys"), "{text}");
    assert!(text.contains("locket profile create staging --project rhypurr"), "{text}");
    Ok(())
}

#[test]
fn policy_detect_suggest_keys_handles_cli_env_file_unsourced_wrapper_dynamic_prefix_and_no_example_bloat()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempdir()?;
    let root = directory.path();
    let context = test_context(&directory);
    fs::write(
        root.join("package.json"),
        r#"{"scripts":{"dev":"node --env-file-if-exists=.env scripts/dev.mjs","start":"./scripts/up.sh","build":"node src/index.js"}}"#,
    )?;
    fs::write(
        root.join(".env"),
        "JWT_SECRET=v1\nDB_URL=v2\nETH_NODE_URI_MAINNET=v3\nETH_NODE_URI_AVAX=v4\n",
    )?;
    // .env.example has extra key not in .env/vault -> must NOT bloat suggestions!
    fs::write(root.join(".env.example"), "EXAMPLE_ONLY_KEY=\n")?;
    fs::create_dir_all(root.join("scripts"))?;
    fs::write(root.join("scripts/dev.mjs"), "console.log('starts child processes');\n")?;
    fs::write(
        root.join("scripts/up.sh"),
        "#!/bin/sh\nDB=\"${DB_URL:-postgres://local}\"\ndocker compose -f docker-compose.yml up\n",
    )?;
    fs::write(
        root.join("docker-compose.yml"),
        "services:\n  app:\n    environment:\n      JWT_SECRET: ${JWT_SECRET}\n",
    )?;
    fs::create_dir_all(root.join("src"))?;
    fs::write(
        root.join("src/index.js"),
        "const uri = process.env['ETH_NODE_URI_' + net.toUpperCase()];\n",
    )?;

    let mut json_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "detect", "--suggest-keys", "--json"])?,
        &context,
        &mut json_out,
    )?;
    let parsed: serde_json::Value = serde_json::from_str(&String::from_utf8(json_out)?)?;
    let policies = parsed["key_suggestions"]["policies"].as_array().ok_or("policies")?;

    // 1. CLI `--env-file-if-exists=.env` delivers all 4 keys from `.env` (and excludes EXAMPLE_ONLY_KEY).
    let dev = policies.iter().find(|p| p["policy"] == "dev").ok_or("dev")?;
    assert_eq!(
        dev["referenced_keys"],
        serde_json::json!(["DB_URL", "ETH_NODE_URI_AVAX", "ETH_NODE_URI_MAINNET", "JWT_SECRET"])
    );

    // 2. Compose + un-sourced wrapper script suggests ONLY Compose's JWT_SECRET, putting DB_URL in could_also_read_keys.
    let start = policies.iter().find(|p| p["policy"] == "start").ok_or("start")?;
    assert_eq!(start["referenced_keys"], serde_json::json!(["JWT_SECRET"]));
    assert_eq!(start["could_also_read_keys"], serde_json::json!(["DB_URL"]));

    // 3. Dynamic prefix `process.env['ETH_NODE_URI_' + ...]` matches both ETH_NODE_URI_* keys.
    let build = policies.iter().find(|p| p["policy"] == "build").ok_or("build")?;
    assert_eq!(
        build["referenced_keys"],
        serde_json::json!(["ETH_NODE_URI_AVAX", "ETH_NODE_URI_MAINNET"])
    );
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn status_fleet_and_import_ignore_warnings_preserve_policy_approval()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempdir()?;
    let alpha_dir = workspace.path().join("alpha");
    let beta_dir = workspace.path().join("beta");
    let gamma_dir = workspace.path().join("gamma");
    let delta_dir = workspace.path().join("delta");
    for d in [&alpha_dir, &beta_dir, &gamma_dir, &delta_dir] {
        fs::create_dir_all(d)?;
    }

    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MultiProjectTestKeyStore::default());
    let base_ctx = test_context_with_key_store(&workspace, key_store);

    for (dir, name) in
        [(&alpha_dir, "alpha"), (&beta_dir, "beta"), (&gamma_dir, "gamma"), (&delta_dir, "delta")]
    {
        let ctx = RuntimeContext { cwd: dir.clone(), ..base_ctx.clone() };
        run_with_context(
            Cli::try_parse_from(["locket", "init", "--name", name, "--profile", "dev"])?,
            &ctx,
            &mut Vec::new(),
        )?;
    }

    // alpha: approved policy + no .env -> archived. Also verify adding [import] ignore_warnings keeps it approved!
    let alpha_ctx = RuntimeContext { cwd: alpha_dir.clone(), ..base_ctx.clone() };
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "/usr/bin/true"])?,
        &alpha_ctx,
        &mut Vec::new(),
    )?;
    let alpha_toml = alpha_dir.join("locket.toml");
    let existing_alpha = fs::read_to_string(&alpha_toml)?;
    fs::write(
        &alpha_toml,
        format!("{existing_alpha}\n[import]\nignore_warnings = [\"compose.yaml\"]\n"),
    )?;

    // beta: approved policy + .env on disk -> ready_to_archive.
    let beta_ctx = RuntimeContext { cwd: beta_dir.clone(), ..base_ctx.clone() };
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "/usr/bin/true"])?,
        &beta_ctx,
        &mut Vec::new(),
    )?;
    fs::write(beta_dir.join(".env"), "KEY=val\n")?;

    // gamma: unapproved policy in locket.toml -> pending_approval.
    let gamma_toml = gamma_dir.join("locket.toml");
    let existing_gamma = fs::read_to_string(&gamma_toml)?;
    fs::write(
        &gamma_toml,
        format!(
            "{existing_gamma}\n[commands.dev]\nargv = [\"/usr/bin/true\"]\noverride = \"locket\"\n"
        ),
    )?;

    // delta: keyless orphan prod profile -> broken_profiles.
    let delta_ctx = RuntimeContext { cwd: delta_dir, ..base_ctx.clone() };
    let delta_proj = crate::require_project(&delta_ctx)?;
    let store = crate::open_store(&base_ctx)?;
    store.insert_profile_if_absent(
        "lk_prof_orphan_delta",
        delta_proj.config.project_id.as_str(),
        "prod",
        false,
        1,
    )?;
    drop(store);

    let mut text_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "status", "--fleet"])?,
        &base_ctx,
        &mut text_out,
    )?;
    let text = String::from_utf8(text_out)?;
    assert!(
        text.contains("fleet: 4 projects — 1 archived, 0 ready to archive, 1 staged, 1 waiting on approval, 1 broken profiles, 0 need policy"),
        "{text}"
    );
    assert!(text.contains("next_repair: locket profile create prod --project delta"), "{text}");
    assert!(text.contains("next_refresh: locket policy refresh --all --project gamma"), "{text}");

    let mut json_out = Vec::new();
    run_with_context(
        Cli::try_parse_from(["locket", "status", "--fleet", "--json"])?,
        &base_ctx,
        &mut json_out,
    )?;
    let parsed: serde_json::Value = serde_json::from_str(&String::from_utf8(json_out)?)?;
    assert_eq!(parsed["summary"]["archived"], serde_json::json!(1));
    assert_eq!(parsed["summary"]["staged"], serde_json::json!(1));
    assert_eq!(parsed["summary"]["pending_approval"], serde_json::json!(1));
    assert_eq!(parsed["summary"]["broken_profiles"], serde_json::json!(1));

    // Nested .env.production under alpha/infrastructure/docker/ must move alpha out of `archived`!
    fs::create_dir_all(alpha_dir.join("infrastructure/docker"))?;
    fs::write(alpha_dir.join("infrastructure/docker/.env.production"), "PROD_KEY=val\n")?;
    // Unmanaged folder outside registered projects must appear under --scan-unmanaged.
    let unmanaged_dir = workspace.path().join("unmanaged-repo");
    fs::create_dir_all(&unmanaged_dir)?;
    fs::write(unmanaged_dir.join(".env"), "RAW_KEY=val\n")?;

    let mut nested_out = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "status",
            "--fleet",
            "--scan-unmanaged",
            &workspace.path().display().to_string(),
            "--json",
        ])?,
        &base_ctx,
        &mut nested_out,
    )?;
    let nested_json: serde_json::Value = serde_json::from_str(&String::from_utf8(nested_out)?)?;
    assert_eq!(nested_json["summary"]["archived"], serde_json::json!(0));
    assert_eq!(nested_json["summary"]["staged"], serde_json::json!(2));
    assert_eq!(nested_json["summary"]["unmanaged_dirs"], serde_json::json!(1));
    assert_eq!(nested_json["env_comparison"], serde_json::json!("names_only"));
    Ok(())
}

#[test]
#[allow(clippy::too_many_lines)]
fn import_refuses_env_profile_mismatch_and_fleet_checks_per_profile_and_non_dotenv()
-> Result<(), Box<dyn std::error::Error>> {
    let workspace = tempdir()?;
    let proj_dir = workspace.path().join("app");
    let unmanaged_deep = workspace.path().join("group/sub/raw-repo");
    fs::create_dir_all(&proj_dir)?;
    fs::create_dir_all(&unmanaged_deep)?;

    let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
        Arc::new(MultiProjectTestKeyStore::default());
    let base_ctx = test_context_with_key_store(&workspace, key_store);
    let ctx = RuntimeContext { cwd: proj_dir.clone(), ..base_ctx.clone() };

    run_with_context(
        Cli::try_parse_from(["locket", "init", "--name", "app", "--profile", "dev"])?,
        &ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "prod"])?,
        &ctx,
        &mut Vec::new(),
    )?;
    run_with_context(
        Cli::try_parse_from(["locket", "policy", "add", "dev", "--", "/usr/bin/true"])?,
        &ctx,
        &mut Vec::new(),
    )?;
    fs::write(proj_dir.join(".env"), "DEV_ONLY=1\nSHARED_KEY=dev\n")?;
    run_with_context(
        Cli::try_parse_from(["locket", "import", ".env", "--keep"])?,
        &ctx,
        &mut Vec::new(),
    )?;
    fs::remove_file(proj_dir.join(".env"))?;

    // .env.production has 1 key that exists in `dev` (`SHARED_KEY`) + 1 new key (`PROD_ONLY`).
    fs::write(proj_dir.join(".env.production"), "SHARED_KEY=prod\nPROD_ONLY=2\n")?;

    // 1. Importing `.env.production` without `--profile` MUST refuse instead of silently writing to `dev`.
    let Err(err) = run_with_context(
        Cli::try_parse_from(["locket", "import", ".env.production", "--keep"])?,
        &ctx,
        &mut Vec::new(),
    ) else {
        return Err("expected .env.production without --profile to fail".into());
    };
    let msg = err.to_string();
    assert!(msg.contains("refusing to import .env.production into default profile 'dev'"), "{msg}");
    assert!(msg.contains("--profile prod"), "{msg}");

    // 2. Fleet status MUST compare `.env.production` against `prod` (empty -> 2 missing), NOT `dev`!
    // And even if `dev` has a verified EXEC run, `.env.production` MUST remain `staged`!
    let proj = crate::require_project(&ctx)?;
    let dev_profile = crate::open_store(&ctx)?
        .get_profile_by_name(proj.config.project_id.as_str(), "dev")?
        .ok_or("dev profile")?;
    let mut store = crate::open_store(&ctx)?;
    let audit_key = crate::load_project_key(
        &ctx,
        &store,
        proj.config.project_id.as_str(),
        locket_crypto::KeyPurpose::Audit,
    )?;
    let meta = serde_json::json!({"schema_version": 1, "action": "EXEC", "status": "SUCCESS", "command": "exec"});
    store.append_audit(
        audit_key.as_ref(),
        &locket_store::AuditWrite {
            project_id: proj.config.project_id.as_str(),
            profile_id: Some(&dev_profile.id),
            action: "EXEC",
            status: "SUCCESS",
            secret_name: None,
            command: Some("exec"),
            metadata_json: &meta,
            timestamp: 100,
        },
    )?;
    drop(store);

    // Also add unmanaged deep dir with `.env` + `.env.scratch.json` to test BFS & non-dotenv labeling.
    fs::write(unmanaged_deep.join(".env"), "RAW=1\n")?;
    fs::write(unmanaged_deep.join(".env.scratch.json"), "{}\n")?;

    let mut fleet_out = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "status",
            "--fleet",
            "--scan-unmanaged",
            &workspace.path().display().to_string(),
            "--json",
        ])?,
        &base_ctx,
        &mut fleet_out,
    )?;
    let fleet: serde_json::Value = serde_json::from_str(&String::from_utf8(fleet_out)?)?;
    let app_row = &fleet["projects"][0];
    assert_eq!(app_row["state"], serde_json::json!("staged"));
    assert_eq!(app_row["env_files_on_disk"][0]["target_profile"], serde_json::json!("prod"));
    assert_eq!(app_row["env_files_on_disk"][0]["missing_keys_in_profile"], serde_json::json!(2));
    assert_eq!(app_row["env_files_on_disk"][0]["comparison"], serde_json::json!("names_only"));
    let unmanaged = fleet["unmanaged"]["needs_decision"].as_array().ok_or("unmanaged")?;
    assert_eq!(unmanaged.len(), 1);
    let files = unmanaged[0]["files"].as_array().ok_or("files")?;
    assert!(files.iter().any(|f| f["name"] == ".env.scratch.json" && f["format"] == "non_dotenv"));

    // 3. Explicit `--profile prod --archive <dir> --archive-without-verify` succeeds & records ENV_ARCHIVE audit!
    let archive_dir = workspace.path().join("archive");
    let mut arch_out = Vec::new();
    let code = run_with_context(
        Cli::try_parse_from([
            "locket",
            "import",
            ".env.production",
            "--profile",
            "prod",
            "--archive",
            &archive_dir.display().to_string(),
            "--archive-without-verify",
        ])?,
        &ctx,
        &mut arch_out,
    )?;
    assert_eq!(code, 0);
    let arch_text = String::from_utf8(arch_out)?;
    assert!(arch_text.contains("archive_without_verify: yes"), "{arch_text}");
    assert!(!proj_dir.join(".env.production").exists());
    let actions =
        crate::open_store(&ctx)?.list_recent_audit_actions(proj.config.project_id.as_str(), 10)?;
    assert!(actions.iter().any(|a| a == "ENV_ARCHIVE"), "{actions:?}");

    // 4. Custom suffix `.env.local-admin` matches existing `admin` profile, and `[import] ignore_files` hides `.env.docker`.
    run_with_context(
        Cli::try_parse_from(["locket", "profile", "create", "admin"])?,
        &ctx,
        &mut Vec::new(),
    )?;
    fs::write(proj_dir.join(".env.local-admin"), "ADMIN_KEY=1\n")?;
    let Err(custom_err) = run_with_context(
        Cli::try_parse_from(["locket", "import", ".env.local-admin", "--keep"])?,
        &ctx,
        &mut Vec::new(),
    ) else {
        return Err("expected .env.local-admin without --profile to fail".into());
    };
    assert!(custom_err.to_string().contains("--profile admin"), "{custom_err}");

    fs::write(proj_dir.join(".env.docker"), "DOCKER_ONLY=1\n")?;
    let toml_path = proj_dir.join("locket.toml");
    let current_toml = fs::read_to_string(&toml_path)?;
    fs::write(&toml_path, format!("{current_toml}\n[import]\nignore_files = [\".env.docker\"]\n"))?;
    fs::write(unmanaged_deep.join(".env.example.txt"), "EXAMPLE=1\n")?;

    let mut custom_out = Vec::new();
    run_with_context(
        Cli::try_parse_from([
            "locket",
            "status",
            "--fleet",
            "--scan-unmanaged",
            &workspace.path().display().to_string(),
            "--json",
        ])?,
        &base_ctx,
        &mut custom_out,
    )?;
    let custom_fleet: serde_json::Value = serde_json::from_str(&String::from_utf8(custom_out)?)?;
    let app_files = custom_fleet["projects"][0]["env_files_on_disk"].as_array().ok_or("files")?;
    assert_eq!(app_files.len(), 1);
    assert_eq!(app_files[0]["path"], serde_json::json!(".env.local-admin"));
    assert_eq!(app_files[0]["target_profile"], serde_json::json!("admin"));
    let unmanaged_files = custom_fleet["unmanaged"]["needs_decision"][0]["env_files"]
        .as_array()
        .ok_or("unmanaged")?;
    assert!(!unmanaged_files.iter().any(|f| f == ".env.example.txt"));
    Ok(())
}
