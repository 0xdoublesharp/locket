//! `locket status --fleet` readiness, state order, and unmanaged-scan tests.

use super::policy_profile_project::MultiProjectTestKeyStore;
#[allow(unused_imports)]
use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

struct Fleet {
    workspace: tempfile::TempDir,
    base: RuntimeContext,
}

impl Fleet {
    fn new() -> TestResult<Self> {
        let workspace = tempdir()?;
        let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
            Arc::new(MultiProjectTestKeyStore::default());
        let base = test_context_with_key_store(&workspace, key_store);
        Ok(Self { workspace, base })
    }

    fn root(&self) -> PathBuf {
        self.workspace.path().to_path_buf()
    }

    fn project(&self, name: &str) -> TestResult<RuntimeContext> {
        let dir = self.root().join(name);
        fs::create_dir_all(&dir)?;
        let ctx = RuntimeContext { cwd: dir, ..self.base.clone() };
        cli(&ctx, &["init", "--name", name, "--profile", "dev"])?;
        Ok(ctx)
    }

    fn json(&self, extra: &[&str]) -> TestResult<serde_json::Value> {
        let mut args = vec!["status", "--fleet", "--json"];
        args.extend_from_slice(extra);
        let (_, out) = cli(&self.base, &args)?;
        Ok(serde_json::from_str(&out)?)
    }

    fn text(&self, extra: &[&str]) -> TestResult<String> {
        let mut args = vec!["status", "--fleet"];
        args.extend_from_slice(extra);
        Ok(cli(&self.base, &args)?.1)
    }
}

fn cli(ctx: &RuntimeContext, args: &[&str]) -> TestResult<(u8, String)> {
    let mut output = Vec::new();
    let code = run_with_context(
        Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?,
        ctx,
        &mut output,
    )?;
    Ok((code, String::from_utf8(output)?))
}

fn project_row<'a>(fleet: &'a serde_json::Value, name: &str) -> TestResult<&'a serde_json::Value> {
    fleet["projects"]
        .as_array()
        .ok_or("projects")?
        .iter()
        .find(|row| row["name"] == name)
        .ok_or_else(|| format!("project {name} missing from {fleet}").into())
}

fn env_file<'a>(row: &'a serde_json::Value, path: &str) -> TestResult<&'a serde_json::Value> {
    row["env_files_on_disk"]
        .as_array()
        .ok_or("env_files_on_disk")?
        .iter()
        .find(|file| file["path"].as_str().is_some_and(|file| Path::new(file) == Path::new(path)))
        .ok_or_else(|| format!("{path} missing from {row}").into())
}

fn seed_audit(ctx: &RuntimeContext, profile: &str, action: &str, status: &str) -> TestResult {
    seed_audit_with(ctx, profile, action, status, &json!({}))
}

/// Seeds a row like [`seed_audit`] with `extra` metadata fields merged in.
fn seed_audit_with(
    ctx: &RuntimeContext,
    profile: &str,
    action: &str,
    status: &str,
    extra: &serde_json::Value,
) -> TestResult {
    let project = crate::require_project(ctx)?;
    let project_id = project.config.project_id.as_str();
    let mut store = crate::open_store(ctx)?;
    let profile = store.get_profile_by_name(project_id, profile)?.ok_or("profile")?;
    let audit_key =
        crate::load_project_key(ctx, &store, project_id, locket_crypto::KeyPurpose::Audit)?;
    let mut meta =
        json!({"schema_version": 1, "action": action, "status": status, "command": "run"});
    // A seeded run is a run of the currently approved `dev` policy revision.
    if action == "RUN_POLICY"
        && let Some(index) = store.get_command_policy_index(project_id, "dev")?
    {
        meta["policy"] = json!("dev");
        meta["policy_digest"] = index.normalized_json["source_digest"].clone();
    }
    for (name, value) in extra.as_object().into_iter().flatten() {
        meta[name] = value.clone();
    }
    store.append_audit(
        audit_key.as_ref(),
        &locket_store::AuditWrite {
            project_id,
            profile_id: Some(&profile.id),
            action,
            status,
            secret_name: None,
            command: Some("run"),
            metadata_json: &meta,
            timestamp: crate::now_unix_nanos()?,
        },
    )?;
    Ok(())
}

/// A project with an approved `dev` policy and an imported `.env` kept on disk.
fn staged_dev_project(fleet: &Fleet, name: &str, argv: &[&str]) -> TestResult<RuntimeContext> {
    let ctx = fleet.project(name)?;
    let mut add = vec!["policy", "add", "dev", "--"];
    add.extend_from_slice(argv);
    cli(&ctx, &add)?;
    fs::write(ctx.cwd.join(".env"), "API_KEY=value\n")?;
    cli(&ctx, &["import", ".env", "--keep"])?;
    Ok(ctx)
}

#[cfg(unix)]
#[test]
fn fleet_successful_locket_run_moves_project_to_ready_to_archive() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = staged_dev_project(&fleet, "app", &["/usr/bin/true"])?;

    let before = fleet.json(&[])?;
    let row = project_row(&before, "app")?;
    assert_eq!(row["state"], "staged", "{row}");
    assert_eq!(row["verified_runs"], 0, "{row}");
    assert!(row.get("policy_runs").is_none(), "{row}");

    let (code, _) = cli(&ctx, &["run", "dev"])?;
    assert_eq!(code, 0);

    let after = fleet.json(&[])?;
    let row = project_row(&after, "app")?;
    assert_eq!(row["state"], "ready_to_archive", "{row}");
    assert_eq!(row["verified_runs"], 1, "{row}");
    let file = env_file(row, ".env")?;
    assert_eq!(file["target_profile_verified_runs"], 1, "{file}");
    assert_eq!(file["ready"], true, "{file}");
    assert_eq!(file["ready_by"], "verified_run", "{file}");

    let text = fleet.text(&[])?;
    assert!(text.contains("1 ready to archive"), "{text}");
    assert!(text.contains("1 verified runs"), "{text}");
    assert!(text.contains(".env [ready_by verified_run"), "{text}");
    Ok(())
}

#[cfg(unix)]
#[test]
fn fleet_failed_locket_run_does_not_count() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = staged_dev_project(&fleet, "app", &["/usr/bin/false"])?;

    let result = cli(&ctx, &["run", "dev"]);
    assert!(!matches!(result, Ok((0, _))), "the child must fail");
    let failed_rows: i64 = crate::open_store(&ctx)?.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'RUN_POLICY' AND status = 'FAILED'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(failed_rows, 1, "the failed run must still be audited");

    let after = fleet.json(&[])?;
    let row = project_row(&after, "app")?;
    assert_eq!(row["state"], "staged", "{row}");
    assert_eq!(row["verified_runs"], 0, "{row}");
    let file = env_file(row, ".env")?;
    assert_eq!(file["ready"], false, "{file}");
    assert_eq!(file["ready_by"], serde_json::Value::Null, "{file}");
    let text = fleet.text(&[])?;
    assert!(text.contains("profile 'dev': 0 verified runs"), "{text}");
    Ok(())
}

#[test]
fn fleet_prepare_exec_alone_does_not_count() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = staged_dev_project(&fleet, "app", &["/usr/bin/true"])?;
    // PREPARE_EXEC is written when a grant is issued, before the child runs.
    seed_audit(&ctx, "dev", "PREPARE_EXEC", "SUCCESS")?;

    let after = fleet.json(&[])?;
    let row = project_row(&after, "app")?;
    assert_eq!(row["state"], "staged", "{row}");
    assert_eq!(row["verified_runs"], 0, "{row}");
    Ok(())
}

#[test]
fn fleet_counts_an_uptime_success_only_when_the_agent_observed_the_child() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = staged_dev_project(&fleet, "app", &["/usr/bin/true"])?;
    let uptime = |observed: bool| {
        let mut extra = json!({
            "ended_by": "deadline", "uptime_ms": 20_000, "ready_after_ms": 20_000,
            "observed_by_agent": observed,
        });
        if observed {
            extra["observed_uptime_ms"] = json!(19_800);
        }
        extra
    };
    // A launcher-reported deadline success, which the agent never observed.
    seed_audit_with(&ctx, "dev", "RUN_POLICY", "SUCCESS", &uptime(false))?;
    let row = fleet.json(&[])?;
    let row = project_row(&row, "app")?;
    assert_eq!(row["verified_runs"], 0, "{row}");
    assert_eq!(row["state"], "staged", "{row}");
    // An interrupt success with no observation at all, as a delayed row has.
    seed_audit_with(
        &ctx,
        "dev",
        "RUN_POLICY",
        "SUCCESS",
        &json!({"ended_by": "interrupt", "uptime_ms": 16_000, "ready_after_ms": 15_000}),
    )?;
    assert_eq!(project_row(&fleet.json(&[])?, "app")?["verified_runs"], 0);
    // The agent observed this one.
    seed_audit_with(&ctx, "dev", "RUN_POLICY", "SUCCESS", &uptime(true))?;
    let after = fleet.json(&[])?;
    let row = project_row(&after, "app")?;
    assert_eq!(row["verified_runs"], 1, "{row}");
    assert_eq!(env_file(row, ".env")?["ready_by"], "verified_run", "{row}");
    // A finite check's exit-0 success is launcher-reported and still counts.
    seed_audit_with(&ctx, "dev", "RUN_POLICY", "SUCCESS", &json!({"ended_by": "exit"}))?;
    assert_eq!(project_row(&fleet.json(&[])?, "app")?["verified_runs"], 2);
    // A delayed row comes from the user-writable pending spool, so even an
    // exit-0 success recorded that way never counts.
    seed_audit_with(
        &ctx,
        "dev",
        "RUN_POLICY",
        "SUCCESS",
        &json!({"ended_by": "exit", "delayed": true}),
    )?;
    assert_eq!(project_row(&fleet.json(&[])?, "app")?["verified_runs"], 2);
    Ok(())
}

#[test]
fn fleet_dev_run_never_makes_another_profile_ready() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = staged_dev_project(&fleet, "app", &["/usr/bin/true"])?;
    cli(&ctx, &["profile", "create", "admin"])?;
    fs::write(ctx.cwd.join(".env.admin"), "ADMIN_KEY=value\n")?;
    cli(&ctx, &["import", ".env.admin", "--profile", "admin", "--keep"])?;
    // `admin` has been run before (and failed), so it is runnable and needs its own verified run.
    seed_audit(&ctx, "admin", "RUN_POLICY", "FAILED")?;
    seed_audit(&ctx, "dev", "RUN_POLICY", "SUCCESS")?;

    let after = fleet.json(&[])?;
    let row = project_row(&after, "app")?;
    assert_eq!(row["state"], "staged", "{row}");
    assert_eq!(env_file(row, ".env")?["ready_by"], "verified_run", "{row}");
    let admin = env_file(row, ".env.admin")?;
    assert_eq!(admin["runnable_locally"], true, "{admin}");
    assert_eq!(admin["ready"], false, "{admin}");
    assert_eq!(admin["target_profile_verified_runs"], 0, "{admin}");
    Ok(())
}

#[test]
fn fleet_project_without_env_files_is_archived_even_without_policy() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = fleet.project("finished")?;
    fs::write(ctx.cwd.join(".env"), "API_KEY=value\n")?;
    cli(&ctx, &["import", ".env", "--keep"])?;
    fs::remove_file(ctx.cwd.join(".env"))?;

    let after = fleet.json(&[])?;
    let row = project_row(&after, "finished")?;
    assert_eq!(row["policies_total"], 0, "{row}");
    assert_eq!(row["active_secrets"], 1, "{row}");
    assert_eq!(row["state"], "archived", "{row}");
    assert_eq!(after["summary"]["needs_policy"], 0);
    assert_eq!(after["summary"]["archived"], 1);
    let text = fleet.text(&[])?;
    assert!(text.contains("finished (1 secrets) — no policies, 0 .env on disk"), "{text}");

    // pending_approval stays ahead of archived.
    let toml = ctx.cwd.join("locket.toml");
    let existing = fs::read_to_string(&toml)?;
    fs::write(&toml, format!("{existing}\n[commands.dev]\nargv = [\"/usr/bin/true\"]\n"))?;
    let pending = fleet.json(&[])?;
    assert_eq!(project_row(&pending, "finished")?["state"], "pending_approval");
    Ok(())
}

#[test]
fn fleet_prod_file_is_ready_when_names_match_without_a_run() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = fleet.project("app")?;
    cli(&ctx, &["policy", "add", "dev", "--", "/usr/bin/true"])?;
    cli(&ctx, &["profile", "create", "prod"])?;
    fs::write(ctx.cwd.join(".env.production"), "PROD_KEY=value\nOTHER=1\n")?;
    cli(&ctx, &["import", ".env.production", "--profile", "prod", "--keep"])?;

    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    assert_eq!(row["verified_runs"], 0, "{row}");
    assert_eq!(row["state"], "ready_to_archive", "{row}");
    let file = env_file(row, ".env.production")?;
    assert_eq!(file["runnable_locally"], false, "{file}");
    assert_eq!(file["ready"], true, "{file}");
    assert_eq!(file["ready_by"], "names_match", "{file}");
    let text = fleet.text(&[])?;
    assert!(text.contains(".env.production [ready_by names_match"), "{text}");

    // A key the prod profile lacks keeps the file staged.
    fs::write(ctx.cwd.join(".env.production"), "PROD_KEY=value\nOTHER=1\nNEW_KEY=2\n")?;
    let missing = fleet.json(&[])?;
    let row = project_row(&missing, "app")?;
    assert_eq!(row["state"], "staged", "{row}");
    assert_eq!(env_file(row, ".env.production")?["ready"], false, "{row}");
    Ok(())
}

#[test]
fn fleet_dev_file_without_a_run_stays_staged_beside_a_ready_prod_file() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = staged_dev_project(&fleet, "app", &["/usr/bin/true"])?;
    cli(&ctx, &["profile", "create", "staging"])?;
    fs::write(ctx.cwd.join(".env.staging"), "STAGE_KEY=value\n")?;
    cli(&ctx, &["import", ".env.staging", "--profile", "staging", "--keep"])?;

    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    assert_eq!(row["state"], "staged", "{row}");
    let dev = env_file(row, ".env")?;
    assert_eq!(dev["runnable_locally"], true, "{dev}");
    assert_eq!(dev["ready"], false, "{dev}");
    assert_eq!(env_file(row, ".env.staging")?["ready_by"], "names_match", "{row}");
    Ok(())
}

#[test]
fn fleet_non_default_profile_without_run_history_is_ready_by_names() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = fleet.project("app")?;
    cli(&ctx, &["policy", "add", "dev", "--", "/usr/bin/true"])?;
    cli(&ctx, &["profile", "create", "admin"])?;
    fs::write(ctx.cwd.join(".env.admin"), "ADMIN_KEY=value\n")?;
    cli(&ctx, &["import", ".env.admin", "--profile", "admin", "--keep"])?;

    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    let admin = env_file(row, ".env.admin")?;
    assert_eq!(admin["runnable_locally"], false, "{admin}");
    assert_eq!(admin["ready_by"], "names_match", "{admin}");
    assert_eq!(row["state"], "ready_to_archive", "{row}");
    Ok(())
}

#[test]
fn fleet_unreadable_file_is_not_ready_by_names() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = fleet.project("app")?;
    cli(&ctx, &["policy", "add", "dev", "--", "/usr/bin/true"])?;
    cli(&ctx, &["profile", "create", "prod"])?;
    // Too large to inspect: key names cannot be compared, so the file is not ready.
    let mut big = String::from("PROD_KEY=value\n");
    big.push_str(&"# padding\n".repeat(30_000));
    fs::write(ctx.cwd.join(".env.prod"), big)?;

    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    let file = env_file(row, ".env.prod")?;
    assert_eq!(file["names_checked"], false, "{file}");
    assert_eq!(file["ready"], false, "{file}");
    assert_eq!(row["state"], "staged", "{row}");
    let text = fleet.text(&[])?;
    assert!(text.contains("key names not checked"), "{text}");
    Ok(())
}

fn git(dir: &Path, args: &[&str]) -> TestResult {
    let status = TestCommand::new("git")
        .current_dir(dir)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_COMMON_DIR")
        .env_remove("GIT_INDEX_FILE")
        .args(args)
        .status()?;
    if !status.success() {
        return Err(format!("git {args:?} failed").into());
    }
    Ok(())
}

#[test]
fn fleet_scan_unmanaged_splits_tracked_template_only_folders() -> TestResult {
    let fleet = Fleet::new()?;
    let raw = fleet.root().join("raw-repo");
    let templates = fleet.root().join("templates-repo");
    fs::create_dir_all(&raw)?;
    fs::create_dir_all(&templates)?;
    fs::write(raw.join(".env"), "RAW=1\n")?;
    fs::write(templates.join(".env.dev"), "PLACEHOLDER=\n")?;
    git(&templates, &["init", "-q"])?;
    git(&templates, &["add", ".env.dev"])?;

    let scan_root = fleet.root().canonicalize()?.display().to_string();
    let fleet_json = fleet.json(&["--scan-unmanaged", &scan_root])?;
    assert_eq!(fleet_json["summary"]["unmanaged_dirs"], 1, "{fleet_json}");
    assert_eq!(fleet_json["summary"]["unmanaged_tracked_templates_only"], 1, "{fleet_json}");
    let needs = fleet_json["unmanaged"]["needs_decision"].as_array().ok_or("needs_decision")?;
    assert_eq!(needs.len(), 1);
    assert!(needs[0]["path"].as_str().is_some_and(|p| p.ends_with("raw-repo")), "{needs:?}");
    let tracked = fleet_json["unmanaged"]["tracked_templates_only"]
        .as_array()
        .ok_or("tracked_templates_only")?;
    assert_eq!(tracked.len(), 1);
    assert!(tracked[0]["path"].as_str().is_some_and(|p| p.ends_with("templates-repo")));
    assert_eq!(tracked[0]["files"][0]["git_tracked"], true);

    let text = fleet.text(&["--scan-unmanaged", &scan_root])?;
    assert!(text.contains("unmanaged plaintext (1 directories):"), "{text}");
    assert!(text.contains("raw-repo — .env"), "{text}");
    assert!(!text.contains("templates-repo"), "{text}");
    assert!(
        text.contains("tracked templates only: 1 directories hold only git-tracked .env files"),
        "{text}"
    );
    Ok(())
}

#[test]
fn fleet_ignore_paths_skip_matching_folders_in_unmanaged_scan() -> TestResult {
    let fleet = Fleet::new()?;
    let root = fleet.root().canonicalize()?;
    for dir in ["worktrees/coolify/one", "worktrees/coolify/two/nested", "bitgem copy", "keep"] {
        fs::create_dir_all(root.join(dir))?;
        fs::write(root.join(dir).join(".env"), "RAW=1\n")?;
    }
    let pattern = |rel: &str| toml::Value::String(root.join(rel).display().to_string()).to_string();
    fs::write(
        &fleet.base.config_path,
        format!(
            "[agent]\nunlock_ttl = \"15m\"\n\n[fleet]\nignore_paths = [{}, {}]\n",
            pattern("worktrees/coolify/*"),
            pattern("bitgem copy")
        ),
    )?;

    let scan_root = root.display().to_string();
    let fleet_json = fleet.json(&["--scan-unmanaged", &scan_root])?;
    let needs = fleet_json["unmanaged"]["needs_decision"].as_array().ok_or("needs_decision")?;
    let paths: Vec<&str> = needs.iter().filter_map(|d| d["path"].as_str()).collect();
    assert_eq!(paths, [root.join("keep").display().to_string()], "{fleet_json}");
    assert_eq!(fleet_json["summary"]["unmanaged_dirs"], 1);

    // Bad entries fail loudly, naming the key and the entry.
    for (bad, needle) in [
        ("ignore_paths = [\"relative/dir\"]", "relative/dir"),
        ("ignore_paths = \"/not/a/list\"", "array"),
        ("ignore_paths = [42]", "string"),
        ("ignore_paths = [\"/a/../b\"]", ".."),
        ("ignore_paths = [\"/a/[bc]\"]", "["),
    ] {
        fs::write(&fleet.base.config_path, format!("[fleet]\n{bad}\n"))?;
        let Err(error) = cli(&fleet.base, &["status", "--fleet", "--scan-unmanaged", &scan_root])
        else {
            return Err(format!("expected {bad} to be rejected").into());
        };
        let message = error.to_string();
        assert!(message.contains("fleet.ignore_paths"), "{message}");
        assert!(message.contains(needle), "{bad}: {message}");
    }
    // Without --scan-unmanaged the setting is not consulted.
    let plain = fleet.json(&[])?;
    assert_eq!(plain["summary"]["total"], 0);
    Ok(())
}

#[test]
fn fleet_template_file_with_missing_profile_prints_ignore_line() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = staged_dev_project(&fleet, "app", &["/usr/bin/true"])?;
    seed_audit(&ctx, "dev", "RUN_POLICY", "SUCCESS")?;
    fs::write(ctx.cwd.join(".env.docker"), "COMPOSE_PROJECT=1\n")?;
    let before = fleet.json(&[])?;
    let root = project_row(&before, "app")?["root"].as_str().ok_or("root")?.to_owned();
    let toml_path = Path::new(&root).join("locket.toml");

    let text = fleet.text(&[])?;
    let expected_ignore = format!(
        "next_ignore: add to {}: [import] ignore_files = [\".env.docker\"]",
        toml_path.display()
    );
    assert!(text.contains(&expected_ignore), "{text}");
    assert!(text.contains("next_profile: locket profile create docker --project app"), "{text}");
    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    assert_eq!(row["state"], "staged");
    assert_eq!(env_file(row, ".env.docker")?["template_like"], true);
    let ignores = fleet_json["next_commands"]["ignore_files"].as_array().ok_or("ignore_files")?;
    assert_eq!(ignores[0]["line"], "[import] ignore_files = [\".env.docker\"]");
    assert_eq!(
        fleet_json["next_commands"]["create_profiles"],
        json!(["locket profile create docker --project app"])
    );

    // An existing [import] table gets a note so the header is not duplicated.
    let original = fs::read_to_string(&toml_path)?;
    fs::write(&toml_path, format!("{original}\n[import]\nignore_warnings = [\"compose.yaml\"]\n"))?;
    let text = fleet.text(&[])?;
    assert!(text.contains("(put ignore_files in the existing [import] table)"), "{text}");

    // Round trip: pasting the printed line clears the file and keeps the policy approved.
    fs::write(&toml_path, format!("{original}\n[import]\nignore_files = [\".env.docker\"]\n"))?;
    let after = fleet.json(&[])?;
    let row = project_row(&after, "app")?;
    assert_eq!(row["state"], "ready_to_archive", "{row}");
    assert!(after["next_commands"]["ignore_files"].as_array().is_some_and(Vec::is_empty));

    // With an existing ignore list, the hint prints the merged list to replace it with.
    fs::write(ctx.cwd.join(".env.ci"), "CI_ONLY=1\n")?;
    let text = fleet.text(&[])?;
    assert!(
        text.contains("[import] ignore_files = [\".env.docker\", \".env.ci\"] (replaces the existing ignore_files)"),
        "{text}"
    );
    Ok(())
}

/// Env files on disk for one state-order project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum OnDisk {
    None,
    /// `.env.staging` whose names all exist in `staging`: ready by names.
    Ready,
    /// `.env` with a name the default profile lacks: not ready.
    NotReady,
}

/// Policies in `locket.toml` for one state-order project.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Policies {
    None,
    Approved,
    PendingOnly,
    ApprovedAndPending,
}

impl Policies {
    const fn approved(self) -> bool {
        matches!(self, Self::Approved | Self::ApprovedAndPending)
    }

    const fn pending(self) -> bool {
        matches!(self, Self::PendingOnly | Self::ApprovedAndPending)
    }

    const fn total(self) -> usize {
        match self {
            Self::None => 0,
            Self::Approved | Self::PendingOnly => 1,
            Self::ApprovedAndPending => 2,
        }
    }
}

/// The documented state order: broken profiles, then pending approval, then
/// archived (no files), then needs policy, then staged or ready to archive.
fn expected_fleet_state(broken: bool, policies: Policies, on_disk: OnDisk) -> &'static str {
    if broken {
        "broken_profiles"
    } else if policies.pending() {
        "pending_approval"
    } else if on_disk == OnDisk::None {
        "archived"
    } else if policies.total() == 0 {
        "needs_policy"
    } else if on_disk == OnDisk::NotReady {
        "staged"
    } else {
        "ready_to_archive"
    }
}

#[test]
fn fleet_state_order_holds_for_every_combination_of_conditions() -> TestResult {
    let fleet = Fleet::new()?;
    let mut cases = Vec::new();
    for broken in [false, true] {
        for policies in [
            Policies::None,
            Policies::Approved,
            Policies::PendingOnly,
            Policies::ApprovedAndPending,
        ] {
            for on_disk in [OnDisk::None, OnDisk::Ready, OnDisk::NotReady] {
                cases.push((broken, policies, on_disk));
            }
        }
    }
    assert_eq!(cases.len(), 24);

    for (index, &(broken, policies, on_disk)) in cases.iter().enumerate() {
        let name = format!("order-{index:02}");
        let ctx = fleet.project(&name)?;
        if policies.approved() {
            cli(&ctx, &["policy", "add", "dev", "--", "/usr/bin/true"])?;
        }
        match on_disk {
            OnDisk::None => {}
            OnDisk::Ready => {
                cli(&ctx, &["profile", "create", "staging"])?;
                fs::write(ctx.cwd.join(".env.staging"), "STAGE_KEY=value\n")?;
                cli(&ctx, &["import", ".env.staging", "--profile", "staging", "--keep"])?;
            }
            OnDisk::NotReady => {
                fs::write(ctx.cwd.join(".env"), "NOT_IN_VAULT=value\n")?;
            }
        }
        if policies.pending() {
            // A new table name: a duplicate `[commands.dev]` would make the
            // TOML unparseable and hide every policy instead.
            let toml = ctx.cwd.join("locket.toml");
            let existing = fs::read_to_string(&toml)?;
            fs::write(
                &toml,
                format!("{existing}\n[commands.pending_check]\nargv = [\"/usr/bin/true\"]\n"),
            )?;
        }
        if broken {
            // Last, so no setup command trips over the keyless profile.
            let project_id = crate::require_project(&ctx)?.config.project_id;
            let store = crate::open_store(&ctx)?;
            store.insert_profile_if_absent(
                &format!("lk_prof_orphan_order_{index:02}"),
                project_id.as_str(),
                "orphan",
                false,
                1,
            )?;
        }
    }

    let fleet_json = fleet.json(&[])?;
    let mut expected_counts = std::collections::BTreeMap::<&str, usize>::new();
    for (index, &(broken, policies, on_disk)) in cases.iter().enumerate() {
        let name = format!("order-{index:02}");
        let row = project_row(&fleet_json, &name)?;
        let expected = expected_fleet_state(broken, policies, on_disk);
        *expected_counts.entry(expected).or_default() += 1;
        assert_eq!(
            row["state"], expected,
            "broken={broken} policies={policies:?} on_disk={on_disk:?}: {row}"
        );
        // Guard against a vacuous setup: each condition must show in the row.
        assert_eq!(row["policies_total"], policies.total(), "{row}");
        let pending = row["pending_policies"].as_array().ok_or("pending_policies")?;
        assert_eq!(!pending.is_empty(), policies.pending(), "{row}");
        let files = row["env_files_on_disk"].as_array().ok_or("env_files_on_disk")?;
        assert_eq!(files.is_empty(), on_disk == OnDisk::None, "{row}");
        if on_disk != OnDisk::None {
            let ready = files.iter().all(|file| file["ready"] == true);
            assert_eq!(ready, on_disk == OnDisk::Ready, "{row}");
        }
        let broken_profiles = row["broken_profiles"].as_array().ok_or("broken_profiles")?;
        assert_eq!(!broken_profiles.is_empty(), broken, "{row}");
    }
    for state in [
        "archived",
        "ready_to_archive",
        "staged",
        "pending_approval",
        "broken_profiles",
        "needs_policy",
    ] {
        let expected = expected_counts.get(state).copied().unwrap_or(0);
        assert!(expected > 0, "the table never reaches {state}");
        assert_eq!(fleet_json["summary"][state], expected, "{state}: {}", fleet_json["summary"]);
    }
    Ok(())
}

#[test]
fn fleet_empty_env_file_is_nothing_to_import() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = fleet.project("app")?;
    cli(&ctx, &["policy", "add", "dev", "--", "/usr/bin/true"])?;
    fs::write(ctx.cwd.join(".env"), "# only a comment\n\n")?;

    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    let file = env_file(row, ".env")?;
    assert_eq!(file["empty"], true, "{file}");
    assert_eq!(file["ready"], false, "{file}");
    // Nothing to import is neither ready nor staged work.
    assert_eq!(row["state"], "archived", "{row}");
    assert_eq!(fleet_json["summary"]["staged"], 0, "{fleet_json}");
    let hints = fleet_json["next_commands"]["ignore_files"].as_array().ok_or("ignore_files")?;
    assert!(hints.iter().any(|hint| hint["paths"] == json!([".env"])), "{fleet_json}");
    let text = fleet.text(&[])?;
    assert!(text.contains(".env [empty (0 keys): nothing to import"), "{text}");
    assert!(text.contains("next_ignore: add to"), "{text}");

    // Beside a ready file, the empty one does not hold the project back.
    cli(&ctx, &["profile", "create", "prod"])?;
    fs::write(ctx.cwd.join(".env.production"), "PROD_KEY=value\n")?;
    cli(&ctx, &["import", ".env.production", "--profile", "prod", "--keep"])?;
    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    assert_eq!(row["state"], "ready_to_archive", "{row}");
    Ok(())
}

#[test]
fn fleet_nested_env_file_redefining_a_key_of_the_same_profile_is_a_conflict() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = fleet.project("app")?;
    cli(&ctx, &["policy", "add", "dev", "--", "/usr/bin/true"])?;
    fs::write(ctx.cwd.join(".env"), "DATABASE_URL=root-value\nAPI_KEY=value\n")?;
    cli(&ctx, &["import", ".env", "--keep"])?;
    seed_audit(&ctx, "dev", "RUN_POLICY", "SUCCESS")?;
    let nested = ctx.cwd.join("packages").join("database");
    fs::create_dir_all(&nested)?;
    fs::write(nested.join(".env"), "DATABASE_URL=nested-value\n")?;
    let separate = ctx.cwd.join("packages").join("web");
    fs::create_dir_all(&separate)?;
    fs::write(separate.join(".env"), "WEB_ONLY=1\n")?;

    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    let conflicting = env_file(row, "packages/database/.env")?;
    assert_eq!(conflicting["target_profile"], "dev", "{conflicting}");
    assert_eq!(conflicting["conflict"], true, "{conflicting}");
    assert_eq!(conflicting["conflict_keys"], json!(["DATABASE_URL"]), "{conflicting}");
    // Every name is in the vault, but a conflicting file is never ready.
    assert_eq!(conflicting["missing_keys_in_profile"], 0, "{conflicting}");
    assert_eq!(conflicting["ready"], false, "{conflicting}");
    // The root file is the project's own, and a nested file with its own
    // names does not conflict.
    assert_eq!(env_file(row, ".env")?["conflict"], false, "{row}");
    assert_eq!(env_file(row, ".env")?["ready"], true, "{row}");
    assert_eq!(env_file(row, "packages/web/.env")?["conflict"], false, "{row}");
    assert_eq!(row["state"], "staged", "{row}");
    let nested_hint = format!(
        "cd {} && locket setup --here",
        crate::support::handoff::shell_quote(&nested.canonicalize()?.to_string_lossy())
    );
    assert_eq!(fleet_json["next_commands"]["nested_projects"], json!([nested_hint]));

    let text = fleet.text(&[])?;
    let relative = PathBuf::from("packages").join("database").join(".env");
    let relative = relative.to_string_lossy();
    assert!(
        text.contains(&format!(
            "{relative} [conflict: DATABASE_URL defined with a different value by another 'dev' file"
        )),
        "{text}"
    );
    assert!(
        text.contains(&format!(
            "locket parity --against {} --profile dev",
            crate::support::handoff::shell_quote(&relative)
        )),
        "{text}"
    );
    assert!(text.contains(&format!("next_nested_project: {nested_hint}")), "{text}");
    assert!(!text.contains("nested-value") && !text.contains("root-value"), "{text}");
    Ok(())
}

#[test]
fn fleet_nested_env_file_with_equal_values_is_a_duplicate_ready_on_its_own_evidence() -> TestResult
{
    let fleet = Fleet::new()?;
    let ctx = fleet.project("app")?;
    cli(&ctx, &["policy", "add", "dev", "--", "/usr/bin/true"])?;
    fs::write(ctx.cwd.join(".env"), "DATABASE_URL=same-value\nAPI_KEY=root-only\n")?;
    cli(&ctx, &["import", ".env", "--keep"])?;
    seed_audit(&ctx, "dev", "RUN_POLICY", "SUCCESS")?;
    let nested = ctx.cwd.join("packages").join("database");
    fs::create_dir_all(&nested)?;
    fs::write(nested.join(".env"), "DATABASE_URL=same-value\n")?;
    let changed = ctx.cwd.join("packages").join("cache");
    fs::create_dir_all(&changed)?;
    fs::write(changed.join(".env"), "DATABASE_URL=same-value\nAPI_KEY=other-value\n")?;

    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    let duplicate = env_file(row, "packages/database/.env")?;
    assert_eq!(duplicate["duplicate"], true, "{duplicate}");
    assert_eq!(duplicate["duplicate_keys"], json!(["DATABASE_URL"]), "{duplicate}");
    assert_eq!(duplicate["conflict"], false, "{duplicate}");
    assert_eq!(duplicate["conflict_keys"], json!([]), "{duplicate}");
    assert_eq!(duplicate["overlap_comparison"], "values", "{duplicate}");
    // Its own names are in the vault and its profile has a verified run.
    assert_eq!(duplicate["ready"], true, "{duplicate}");
    assert_eq!(duplicate["ready_by"], "verified_run", "{duplicate}");
    // One different value makes the whole file a conflict; the equal key is
    // still reported as a duplicate.
    let conflict = env_file(row, "packages/cache/.env")?;
    assert_eq!(conflict["conflict"], true, "{conflict}");
    assert_eq!(conflict["conflict_keys"], json!(["API_KEY"]), "{conflict}");
    assert_eq!(conflict["duplicate_keys"], json!(["DATABASE_URL"]), "{conflict}");
    assert_eq!(conflict["duplicate"], false, "{conflict}");
    assert_eq!(conflict["ready"], false, "{conflict}");
    assert_eq!(env_file(row, ".env")?["duplicate"], false, "{row}");

    let text = fleet.text(&[])?;
    let relative = PathBuf::from("packages").join("database").join(".env");
    assert!(
        text.contains(&format!(
            "{} [ready_by verified_run, duplicate: DATABASE_URL same value as another 'dev' file (informational)",
            relative.display()
        )),
        "{text}"
    );
    for value in ["same-value", "root-only", "other-value"] {
        assert!(!text.contains(value), "{text}");
        assert!(!fleet_json.to_string().contains(value), "{fleet_json}");
    }
    Ok(())
}

#[test]
fn fleet_scan_stops_at_a_git_submodule_and_lists_it_as_unmanaged() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = fleet.project("app")?;
    cli(&ctx, &["policy", "add", "dev", "--", "/usr/bin/true"])?;
    fs::write(ctx.cwd.join(".env"), "API_KEY=value\n")?;
    cli(&ctx, &["import", ".env", "--keep"])?;
    seed_audit(&ctx, "dev", "RUN_POLICY", "SUCCESS")?;
    // A submodule checkout: `.git` is a file pointing at the parent's modules.
    let submodule = ctx.cwd.join("vendor-lib").join("sdk");
    fs::create_dir_all(&submodule)?;
    fs::write(submodule.join(".git"), "gitdir: ../../.git/modules/sdk\n")?;
    fs::write(submodule.join(".env"), "API_KEY=submodule-value\n")?;
    fs::write(submodule.join(".env.local"), "# nothing yet\n")?;
    let nested_dir = submodule.join("examples");
    fs::create_dir_all(&nested_dir)?;
    fs::write(nested_dir.join(".env"), "EXAMPLE=1\n")?;

    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    let paths: Vec<&str> = row["env_files_on_disk"]
        .as_array()
        .ok_or("env_files_on_disk")?
        .iter()
        .filter_map(|file| file["path"].as_str())
        .collect();
    // The submodule's files are not the project's, so they neither conflict
    // nor hold the project back.
    assert_eq!(paths, [".env"], "{row}");
    assert_eq!(row["state"], "ready_to_archive", "{row}");
    assert_eq!(fleet_json["summary"]["unmanaged_scanned"], false, "{fleet_json}");

    let scan_root = fleet.root().canonicalize()?.display().to_string();
    let fleet_json = fleet.json(&["--scan-unmanaged", &scan_root])?;
    assert_eq!(fleet_json["summary"]["unmanaged_scanned"], true, "{fleet_json}");
    let needs = fleet_json["unmanaged"]["needs_decision"].as_array().ok_or("needs_decision")?;
    let canonical_submodule = submodule.canonicalize()?.display().to_string();
    let entry = needs
        .iter()
        .find(|dir| dir["path"] == canonical_submodule.as_str())
        .ok_or_else(|| format!("submodule missing from {fleet_json}"))?;
    assert_eq!(entry["in_submodule"], true, "{entry}");
    assert_eq!(entry["env_files"], json!([".env", ".env.local"]), "{entry}");
    assert_eq!(entry["files"][0]["empty"], false, "{entry}");
    assert_eq!(entry["files"][1]["empty"], true, "{entry}");
    let examples = nested_dir.canonicalize()?.display().to_string();
    assert!(
        needs.iter().any(|dir| dir["path"] == examples.as_str() && dir["in_submodule"] == true),
        "{fleet_json}"
    );
    // The parent project's own folder is still not listed.
    let app_root = ctx.cwd.canonicalize()?.display().to_string();
    assert!(!needs.iter().any(|dir| dir["path"] == app_root.as_str()), "{fleet_json}");
    assert_eq!(fleet_json["summary"]["unmanaged_dirs"], 2, "{fleet_json}");

    let text = fleet.text(&["--scan-unmanaged", &scan_root])?;
    assert!(
        text.contains(&format!(
            "{canonical_submodule} (inside a project, past a .git boundary: a candidate for its own project) — .env, .env.local [empty (0 keys)]"
        )),
        "{text}"
    );
    // Nothing is deleted automatically.
    assert!(submodule.join(".env.local").exists());
    assert!(!text.contains("submodule-value"), "{text}");
    Ok(())
}

#[test]
fn fleet_without_scan_unmanaged_reports_unmanaged_as_not_scanned() -> TestResult {
    let fleet = Fleet::new()?;
    fleet.project("app")?;
    let fleet_json = fleet.json(&[])?;
    let summary = &fleet_json["summary"];
    let keys = summary.as_object().ok_or("summary")?;
    assert!(keys.contains_key("unmanaged_dirs") && keys.contains_key("unmanaged_scanned"));
    assert_eq!(summary["unmanaged_dirs"], serde_json::Value::Null, "{summary}");
    assert_eq!(summary["unmanaged_scanned"], false, "{summary}");
    let text = fleet.text(&[])?;
    assert!(text.contains("unmanaged: not scanned"), "{text}");

    let scan_root = fleet.root().canonicalize()?.display().to_string();
    let fleet_json = fleet.json(&["--scan-unmanaged", &scan_root])?;
    assert_eq!(fleet_json["summary"]["unmanaged_dirs"], 0, "{fleet_json}");
    assert_eq!(fleet_json["summary"]["unmanaged_scanned"], true, "{fleet_json}");
    let text = fleet.text(&["--scan-unmanaged", &scan_root])?;
    assert!(!text.contains("unmanaged: not scanned"), "{text}");
    Ok(())
}

#[test]
fn archived_projects_show_where_each_file_went_or_that_it_was_not_recorded() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = fleet.project("app")?;
    cli(&ctx, &["policy", "add", "dev", "--", "/usr/bin/true"])?;
    // An archive from before 0.3.21: its rows carry no archive_path.
    seed_audit_with(
        &ctx,
        "dev",
        "ENV_ARCHIVE",
        "SUCCESS",
        &json!({"source_file": ".env", "profile_name": "dev", "operation_id": "lk_arch_old"}),
    )?;
    let fleet_json = fleet.json(&[])?;
    let row = project_row(&fleet_json, "app")?;
    assert_eq!(row["state"], "archived", "{row}");
    assert_eq!(row["archives"][0]["file"], ".env", "{row}");
    assert_eq!(row["archives"][0]["archive_path"], serde_json::Value::Null, "{row}");
    assert_eq!(row["archives"][0]["location_recorded"], false, "{row}");
    let text = fleet.text(&[])?;
    assert!(
        text.contains("archived: .env [dev] archived before 0.3.21, location not recorded"),
        "{text}"
    );
    let (_, status) = cli(&ctx, &["status"])?;
    assert!(
        status.contains("archived: .env [dev] archived before 0.3.21, location not recorded"),
        "{status}"
    );

    // A newer archive records its path; a rolled-back or pending one does not count.
    let archived_to = fleet.root().join("archive").join("app").join(".env.archived");
    let path = archived_to.display().to_string();
    seed_audit_with(
        &ctx,
        "dev",
        "ENV_ARCHIVE",
        "PENDING",
        &json!({"source_file": ".env.local", "profile_name": "dev", "operation_id": "lk_arch_pending", "archive_path": "/nowhere/pending"}),
    )?;
    seed_audit_with(
        &ctx,
        "dev",
        "ENV_ARCHIVE",
        "SUCCESS",
        &json!({"source_file": ".env", "profile_name": "dev", "operation_id": "lk_arch_new", "archive_path": path}),
    )?;
    let fleet_json = fleet.json(&[])?;
    let archives = project_row(&fleet_json, "app")?["archives"].as_array().ok_or("archives")?;
    assert_eq!(archives.len(), 2, "{archives:?}");
    assert_eq!(archives[0]["archive_path"], path.as_str(), "{archives:?}");
    assert_eq!(archives[0]["location_recorded"], true, "{archives:?}");
    assert_eq!(archives[1]["location_recorded"], false, "{archives:?}");
    let text = fleet.text(&[])?;
    assert!(text.contains(&format!("archived: .env [dev] -> {path}")), "{text}");
    assert!(!text.contains("/nowhere/pending"), "{text}");
    let (_, status) = cli(&ctx, &["status", "--json"])?;
    let status: serde_json::Value = serde_json::from_str(&status)?;
    assert_eq!(status["archives"][0]["archive_path"], path.as_str(), "{status}");
    let (_, text) = cli(&ctx, &["status"])?;
    assert!(text.contains(&format!("archived: .env [dev] -> {path}")), "{text}");

    // Under privacy.redact_names the file, profile and path are hidden.
    cli(&ctx, &["config", "set", "privacy.redact_names", "true"])?;
    let (_, text) = cli(&ctx, &["status"])?;
    let lines: Vec<&str> = text.lines().filter(|line| line.starts_with("archived:")).collect();
    assert_eq!(lines.len(), 2, "{text}");
    for line in lines {
        assert!(!line.contains(".env") && !line.contains("[dev]"), "{text}");
    }
    assert!(!text.contains(&path), "{text}");
    let (_, status) = cli(&ctx, &["status", "--json"])?;
    let status: serde_json::Value = serde_json::from_str(&status)?;
    let archive = &status["archives"][0];
    assert_eq!(archive["archive_path"], serde_json::Value::Null, "{status}");
    assert_eq!(archive["location_recorded"], true, "{status}");
    assert_ne!(archive["file"], ".env", "{status}");
    assert_ne!(archive["profile"], "dev", "{status}");
    Ok(())
}

#[test]
fn doctor_json_reports_every_check_the_text_report_shows() -> TestResult {
    let fleet = Fleet::new()?;
    let ctx = fleet.project("app")?;
    let (text_code, text) = cli(&ctx, &["doctor"])?;
    let (json_code, out) = cli(&ctx, &["doctor", "--json"])?;
    assert_eq!(json_code, text_code, "{out}");
    let report: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(report["metadata_only"], true, "{report}");
    assert_eq!(report["exit_code"], json_code, "{report}");
    let checks = report["checks"].as_array().ok_or("checks")?;
    assert!(!checks.is_empty(), "{report}");
    let text_checks = text.lines().filter(|line| {
        ["pass ", "warn ", "fail ", "skip ", "info "].iter().any(|prefix| line.starts_with(prefix))
    });
    assert_eq!(text_checks.count(), checks.len(), "{text}\n{report}");
    for check in checks {
        let name = check["name"].as_str().ok_or("name")?;
        let status = check["status"].as_str().ok_or("status")?;
        assert!(matches!(status, "pass" | "warn" | "fail" | "skip" | "info"), "{check}");
        assert!(check["detail"].is_string(), "{check}");
        assert!(text.contains(&format!("{status} {name}:")), "{name} missing from {text}");
    }
    Ok(())
}
