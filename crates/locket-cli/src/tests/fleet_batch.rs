//! `policy setup --fleet`, `fleet verify`, `archive --fleet` on a fixture fleet.
#![cfg(unix)]

use std::collections::VecDeque;
use std::sync::Mutex;

use super::agent_fixture::{FixtureAgent, RefusingKeyStore};
use super::policy_profile_project::MultiProjectTestKeyStore;
#[allow(unused_imports)]
use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Answers prompts from a script, in order, and records each prompt label.
#[derive(Debug)]
pub(crate) struct ScriptedReader {
    answers: Mutex<VecDeque<String>>,
    prompts: Mutex<Vec<String>>,
    interactive: bool,
}

impl ScriptedReader {
    pub(super) fn new(answers: &[&str], interactive: bool) -> Arc<Self> {
        Arc::new(Self {
            answers: Mutex::new(answers.iter().map(|answer| (*answer).to_owned()).collect()),
            prompts: Mutex::new(Vec::new()),
            interactive,
        })
    }

    pub(super) fn prompts(&self) -> Vec<String> {
        self.prompts.lock().map(|prompts| prompts.clone()).unwrap_or_default()
    }
}

impl crate::runtime::prompts::ConfirmationReader for ScriptedReader {
    fn read_confirmation(&self, prompt: &str) -> Result<String, crate::CliError> {
        if let Ok(mut prompts) = self.prompts.lock() {
            prompts.push(prompt.to_owned());
        }
        self.answers
            .lock()
            .ok()
            .and_then(|mut answers| answers.pop_front())
            .ok_or_else(|| crate::confirmation_failed_error("no scripted answer left"))
    }

    fn is_interactive(&self) -> bool {
        self.interactive
    }
}

pub(super) struct Fleet {
    pub(super) workspace: tempfile::TempDir,
    pub(super) base: RuntimeContext,
}

const MAKEFILE: &str = "dev:\n\t@sleep 60\n\ntest:\n\t@sh ./check.sh\n";
const CHECK_SCRIPT: &str = "test -n \"$API_KEY\"\n";

impl Fleet {
    pub(super) fn new() -> TestResult<Self> {
        let workspace = tempdir()?;
        let key_store: Arc<dyn MasterKeyStore + Send + Sync> =
            Arc::new(MultiProjectTestKeyStore::default());
        let base = test_context_with_key_store(&workspace, key_store);
        Ok(Self { workspace, base })
    }

    pub(super) fn root(&self) -> PathBuf {
        self.workspace.path().to_path_buf()
    }

    /// A `needs_policy` project: a Makefile with `dev` and `test`, and an
    /// imported `.env` kept on disk.
    pub(super) fn project(&self, name: &str) -> TestResult<RuntimeContext> {
        let dir = self.root().join(name);
        fs::create_dir_all(&dir)?;
        let ctx = RuntimeContext { cwd: dir.canonicalize()?, ..self.base.clone() };
        cli(&ctx, &["init", "--name", name, "--profile", "dev"])?;
        fs::write(ctx.cwd.join("Makefile"), MAKEFILE)?;
        fs::write(ctx.cwd.join("check.sh"), CHECK_SCRIPT)?;
        fs::write(ctx.cwd.join(".env"), format!("API_KEY={name}-fixture-value\n"))?;
        cli(&ctx, &["import", ".env", "--keep"])?;
        Ok(ctx)
    }

    pub(super) fn with_reader(&self, reader: &Arc<ScriptedReader>) -> RuntimeContext {
        RuntimeContext { confirmation_reader: reader.clone(), ..self.base.clone() }
    }

    fn status(&self) -> TestResult<serde_json::Value> {
        let (_, out) = cli(&self.base, &["status", "--fleet", "--json"])?;
        Ok(serde_json::from_str(&out)?)
    }

    pub(super) fn state(&self, name: &str) -> TestResult<String> {
        let status = self.status()?;
        let row = status["projects"]
            .as_array()
            .ok_or("projects")?
            .iter()
            .find(|row| row["name"] == name)
            .ok_or_else(|| format!("{name} missing from {status}"))?;
        Ok(row["state"].as_str().ok_or("state")?.to_owned())
    }
}

pub(super) fn cli(ctx: &RuntimeContext, args: &[&str]) -> TestResult<(u8, String)> {
    let mut output = Vec::new();
    let code = run_with_context(
        Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?,
        ctx,
        &mut output,
    )?;
    Ok((code, String::from_utf8(output)?))
}

/// Runs a command that may fail, returning its output either way.
pub(super) fn cli_result(
    ctx: &RuntimeContext,
    args: &[&str],
) -> TestResult<(Result<u8, String>, String)> {
    let mut output = Vec::new();
    let result = run_with_context(
        Cli::try_parse_from(std::iter::once("locket").chain(args.iter().copied()))?,
        ctx,
        &mut output,
    )
    .map_err(|error| error.to_string());
    Ok((result, String::from_utf8(output)?))
}

pub(super) fn audit_rows(
    ctx: &RuntimeContext,
    action: &str,
) -> TestResult<Vec<(String, serde_json::Value)>> {
    let store = locket_store::Store::open(&ctx.store_path)?;
    let mut statement = store.connection().prepare(
        "SELECT status, metadata_json FROM audit_log WHERE action = ?1 ORDER BY sequence",
    )?;
    let rows = statement
        .query_map([action], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    rows.into_iter().map(|(status, json)| Ok((status, serde_json::from_str(&json)?))).collect()
}

fn policy_index_count(ctx: &RuntimeContext) -> TestResult<i64> {
    let store = locket_store::Store::open(&ctx.store_path)?;
    Ok(store
        .connection()
        .query_row("SELECT COUNT(*) FROM command_policies", [], |row| row.get(0))?)
}

#[cfg(unix)]
/// Every file under `directory`, at any depth, sorted.
fn archived_copies(directory: &Path) -> TestResult<Vec<PathBuf>> {
    let mut copies = Vec::new();
    let mut pending = vec![directory.to_path_buf()];
    while let Some(directory) = pending.pop() {
        for entry in fs::read_dir(&directory)? {
            let path = entry?.path();
            if fs::symlink_metadata(&path)?.is_dir() {
                pending.push(path);
            } else {
                copies.push(path);
            }
        }
    }
    copies.sort();
    Ok(copies)
}

fn mode(path: &Path) -> TestResult<u32> {
    use std::os::unix::fs::PermissionsExt;
    Ok(fs::metadata(path)?.permissions().mode() & 0o777)
}

#[test]
fn fixture_fleet_goes_from_needs_policy_to_archived_through_the_batch_verbs() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    let beta = fleet.project("beta")?;
    assert_eq!(fleet.state("alpha")?, "needs_policy");
    assert_eq!(fleet.state("beta")?, "needs_policy");

    // policy setup --fleet: one review, no skips, one confirmation.
    let reader = ScriptedReader::new(&["", "approve 4 policies"], true);
    let (code, out) = cli(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("policy_setup_fleet: 4 proposed policies across 2 projects"), "{out}");
    assert!(out.contains("policy_setup: dev (service, from Makefile)"), "{out}");
    assert!(out.contains("policy_setup: test (check, from Makefile)"), "{out}");
    assert!(out.contains("approved_policies: 4"), "{out}");
    assert!(!out.contains("fixture-value"), "{out}");
    assert_eq!(reader.prompts(), ["policy setup --fleet skip", "policy setup --fleet"]);
    for ctx in [&alpha, &beta] {
        let toml = fs::read_to_string(ctx.cwd.join("locket.toml"))?;
        assert!(toml.contains("[commands.dev]") && toml.contains("[commands.test]"), "{toml}");
        assert!(toml.contains("optional_secrets = [\"API_KEY\"]"), "{toml}");
    }
    assert_eq!(fleet.state("alpha")?, "staged");
    assert_eq!(fleet.state("beta")?, "staged");

    // fleet verify: the finite `test` check runs under `dev` in each project.
    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--verify-timeout", "60", "--json"])?;
    assert_eq!(code, 0, "{out}");
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    let results = verify["results"].as_array().ok_or("results")?;
    assert_eq!(results.len(), 2, "{verify}");
    for result in results {
        assert_eq!(result["status"], "passed", "{verify}");
        assert_eq!(result["policy"], "test", "{verify}");
        assert_eq!(result["kind"], "check", "{verify}");
        assert_eq!(result["profile"], "dev", "{verify}");
    }
    assert_eq!(verify["aborted"], false);
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    assert_eq!(fleet.state("beta")?, "ready_to_archive");

    // archive --fleet: one confirmation for both files.
    let archive_root = fleet.root().join("archive");
    let reader = ScriptedReader::new(&["archive 2 files"], true);
    let (code, out) = cli(
        &fleet.with_reader(&reader),
        &["archive", "--fleet", "--archive-root", archive_root.to_str().ok_or("path")?],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("archived: 2, skipped: 0, failed: 0"), "{out}");
    for (ctx, name) in [(&alpha, "alpha"), (&beta, "beta")] {
        assert!(!ctx.cwd.join(".env").exists(), "{name} .env still on disk");
        let dir = archive_root.join(name);
        assert_eq!(mode(&dir)?, 0o700);
        assert_eq!(fs::read_dir(&dir)?.count(), 1);
    }
    assert_eq!(fleet.state("alpha")?, "archived");
    assert_eq!(fleet.state("beta")?, "archived");
    let archives = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_completed_archives(&archives, 2);
    assert!(archives.iter().all(|(_, row)| row["archive_without_verify"] == false));
    Ok(())
}

/// Checks `rows` are `count` archives, each a `PENDING` row followed by the
/// `SUCCESS` row of the same operation.
fn assert_completed_archives(rows: &[(String, serde_json::Value)], count: usize) {
    // Rows of different projects interleave; group them by operation.
    let mut operations: std::collections::BTreeMap<&str, Vec<&(String, serde_json::Value)>> =
        std::collections::BTreeMap::new();
    for row in rows {
        let id = row.1["operation_id"].as_str().unwrap_or_default();
        assert!(id.starts_with("lk_archive_"), "{rows:?}");
        operations.entry(id).or_default().push(row);
    }
    assert_eq!(operations.len(), count, "{rows:?}");
    for pair in operations.values() {
        let statuses = pair.iter().map(|(status, _)| status.as_str()).collect::<Vec<_>>();
        assert_eq!(statuses, ["PENDING", "SUCCESS"], "{rows:?}");
        assert_eq!(pair[1].1.get("rolled_back"), None, "{rows:?}");
    }
}

#[test]
fn declining_the_policy_review_approves_nothing() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    let before = fs::read(alpha.cwd.join("locket.toml"))?;
    let indexed = policy_index_count(&alpha)?;

    let reader = ScriptedReader::new(&["", "approve", "yes", "no"], true);
    let (result, out) = cli_result(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert!(result.is_err(), "{out}");
    assert!(out.contains("nothing was written"), "{out}");
    assert_eq!(fs::read(alpha.cwd.join("locket.toml"))?, before);
    assert_eq!(policy_index_count(&alpha)?, indexed);
    assert_eq!(fleet.state("alpha")?, "needs_policy");

    // Skipping every project also writes nothing.
    let reader = ScriptedReader::new(&["alpha"], true);
    let (result, out) = cli_result(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert!(result.is_err(), "{out}");
    assert_eq!(fs::read(alpha.cwd.join("locket.toml"))?, before);
    Ok(())
}

#[test]
fn skipped_projects_are_left_without_policies() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    let beta = fleet.project("beta")?;
    let before = fs::read(beta.cwd.join("locket.toml"))?;
    let reader = ScriptedReader::new(&["beta", "approve 2 policies"], true);
    let (code, out) = cli(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("skipping: beta"), "{out}");
    assert!(fs::read_to_string(alpha.cwd.join("locket.toml"))?.contains("[commands.test]"));
    assert_eq!(fs::read(beta.cwd.join("locket.toml"))?, before);
    assert_eq!(fleet.state("beta")?, "needs_policy");
    Ok(())
}

#[test]
fn a_failed_project_save_reports_it_and_approves_the_rest() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    let beta = fleet.project("beta")?;
    // alpha is saved first; its policy index write fails.
    let store = locket_store::Store::open(&fleet.base.store_path)?;
    let alpha_id: String = store.connection().query_row(
        "SELECT id FROM projects WHERE name = 'alpha'",
        [],
        |row| row.get(0),
    )?;
    store.connection().execute_batch(&format!(
        "CREATE TRIGGER fail_alpha_policy BEFORE INSERT ON command_policies
         WHEN NEW.project_id = '{alpha_id}'
         BEGIN SELECT RAISE(ABORT, 'fixture policy save failure'); END;"
    ))?;
    drop(store);

    let reader = ScriptedReader::new(&["", "approve 4 policies"], true);
    let (result, out) = cli_result(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    let error = result.err().ok_or_else(|| format!("a failed save exited zero: {out}"))?;
    assert!(error.contains("alpha"), "{error}");
    assert!(out.contains("failed: alpha:"), "{out}");
    assert!(out.contains("approved: beta (dev, test)"), "{out}");
    assert!(out.contains("approved_policies: 2"), "{out}");
    assert!(out.contains("failed_projects: 1"), "{out}");
    assert!(fs::read_to_string(beta.cwd.join("locket.toml"))?.contains("[commands.test]"));
    assert_eq!(fleet.state("beta")?, "staged");
    // alpha's locket.toml was written, but its policies were never approved.
    assert_eq!(fleet.state("alpha")?, "pending_approval", "{}", alpha.cwd.display());
    Ok(())
}

#[test]
fn an_unloadable_audit_key_leaves_locket_toml_untouched() -> TestResult {
    let workspace = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let base = test_context_with_key_store(&workspace, keys.clone());
    let fleet = Fleet { workspace, base };
    let alpha = fleet.project("alpha")?;
    let config = alpha.cwd.join("locket.toml");
    let before = fs::read(&config)?;

    keys.start_refusing();
    let reader = ScriptedReader::new(&["", "approve 2 policies"], true);
    let (result, out) = cli_result(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert!(result.is_err(), "{out}");
    assert!(out.contains("failed: alpha:"), "{out}");
    assert!(fs::read(&config)? == before, "locket.toml changed: {out}");
    assert_eq!(policy_index_count(&alpha)?, 0);
    Ok(())
}

#[test]
fn non_interactive_policy_setup_prints_the_proposal_and_writes_nothing() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    let before = fs::read(alpha.cwd.join("locket.toml"))?;
    let reader = ScriptedReader::new(&[], false);
    let (result, out) = cli_result(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
    assert!(result.is_err(), "{out}");
    assert!(out.contains("policy_setup: test (check, from Makefile)"), "{out}");
    assert!(out.contains("nothing was written"), "{out}");
    assert_eq!(reader.prompts(), Vec::<String>::new());
    assert_eq!(fs::read(alpha.cwd.join("locket.toml"))?, before);

    let (code, out) = cli(&fleet.with_reader(&reader), &["policy", "setup", "--fleet", "--json"])?;
    assert_eq!(code, 0);
    let plan: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(plan["projects"][0]["project"], "alpha");
    assert_eq!(plan["projects"][0]["policies"][1]["keys"], json!(["API_KEY"]));
    assert_eq!(fs::read(alpha.cwd.join("locket.toml"))?, before);

    // archive --fleet is list-only without a terminal, too.
    let (result, out) = cli_result(&fleet.with_reader(&reader), &["archive", "--fleet"])?;
    assert!(result.is_ok(), "nothing is ready yet: {out}");
    Ok(())
}

/// A staged project whose `dev` file has a verified `test` run.
pub(super) fn ready_project(fleet: &Fleet, name: &str) -> TestResult<RuntimeContext> {
    let ctx = fleet.project(name)?;
    cli(&ctx, &["policy", "add", "test", "--", "make", "test"])?;
    cli(&ctx, &["policy", "allow", "test", "API_KEY"])?;
    Ok(ctx)
}

fn verified_runs(fleet: &Fleet, name: &str) -> TestResult<u64> {
    let status = fleet.status()?;
    let row = status["projects"]
        .as_array()
        .ok_or("projects")?
        .iter()
        .find(|row| row["name"] == name)
        .ok_or_else(|| format!("{name} missing from {status}"))?;
    Ok(row["verified_runs"].as_u64().ok_or("verified_runs")?)
}

#[test]
fn a_run_of_a_replaced_policy_stops_counting_once_a_new_revision_is_approved() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
    assert_eq!(verified_runs(&fleet, "alpha")?, 1);
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    let rows = audit_rows(&alpha, "RUN_POLICY")?;
    let first_digest = rows[0].1["policy_digest"].as_str().ok_or("digest")?.to_owned();
    assert!(rows[0].1["run_id"].as_str().is_some_and(|id| id.starts_with("lk_run_")));

    // Replace the policy and approve the new revision: the old success was a
    // run of a policy that no longer exists.
    let toml_path = alpha.cwd.join("locket.toml");
    let source = fs::read_to_string(&toml_path)?;
    assert!(source.contains("[commands.test]\n"), "{source}");
    fs::write(
        &toml_path,
        source.replace("[commands.test]\n", "[commands.test]\nttl = \"120s\"\n"),
    )?;
    super::approve_test_policy(&alpha, "test")?;
    assert_eq!(verified_runs(&fleet, "alpha")?, 0);
    assert_ne!(fleet.state("alpha")?, "ready_to_archive");

    // A run of the approved revision counts again.
    cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
    assert_eq!(verified_runs(&fleet, "alpha")?, 1);
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    let rows = audit_rows(&alpha, "RUN_POLICY")?;
    assert_eq!(rows.len(), 2);
    assert_ne!(rows[1].1["policy_digest"], first_digest.as_str());
    Ok(())
}

#[test]
fn exec_rows_show_a_profile_is_runnable_but_never_verify_it() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    cli(&alpha, &["exec", "--secret", "API_KEY", "--", "true"])?;
    assert_eq!(audit_rows(&alpha, "EXEC")?.len(), 1);
    assert_eq!(verified_runs(&fleet, "alpha")?, 0);
    assert_ne!(fleet.state("alpha")?, "ready_to_archive");
    Ok(())
}

#[test]
fn value_mismatch_skips_the_archive_and_leaves_the_file() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    fs::write(alpha.cwd.join(".env"), "API_KEY=changed-on-disk\n")?;

    let archive_root = fleet.root().join("archive");
    let reader = ScriptedReader::new(&["archive 1 file"], true);
    let (code, out) = cli(
        &fleet.with_reader(&reader),
        &["archive", "--fleet", "--archive-root", archive_root.to_str().ok_or("path")?],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("values differ for API_KEY; file left in place"), "{out}");
    assert!(out.contains("archived: 0, skipped: 1, failed: 0"), "{out}");
    assert!(!out.contains("changed-on-disk"), "{out}");
    assert_eq!(fs::read_to_string(alpha.cwd.join(".env"))?, "API_KEY=changed-on-disk\n");
    assert_eq!(audit_rows(&fleet.base, "ENV_ARCHIVE")?.len(), 0);
    Ok(())
}

#[test]
fn prod_file_is_never_run_and_is_archived_only_on_a_value_match() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    cli(&alpha, &["profile", "create", "prod"])?;
    fs::write(alpha.cwd.join(".env.production"), "PROD_TOKEN=prod-fixture-value\n")?;
    cli(&alpha, &["import", ".env.production", "--profile", "prod", "--keep"])?;

    let (_, out) = cli(&fleet.base, &["fleet", "verify", "--json"])?;
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    let results = verify["results"].as_array().ok_or("results")?;
    assert_eq!(results.len(), 1, "{verify}");
    assert_eq!(results[0]["profile"], "dev");
    let prod_runs = audit_rows(&fleet.base, "RUN_POLICY")?
        .into_iter()
        .filter(|(_, row)| row.to_string().contains("prod"))
        .count();
    assert_eq!(prod_runs, 0);
    let store = crate::open_store(&alpha)?;
    let project_id = crate::require_project(&alpha)?.config.project_id;
    let prod = store.get_profile_by_name(project_id.as_str(), "prod")?.ok_or("prod")?;
    let prod_rows: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action IN ('RUN_POLICY', 'EXEC') AND profile_id = ?1",
        [&prod.id],
        |row| row.get(0),
    )?;
    assert_eq!(prod_rows, 0, "fleet verify must never run a prod profile");
    drop(store);

    // A changed prod value keeps the file; the matching dev file is archived.
    fs::write(alpha.cwd.join(".env.production"), "PROD_TOKEN=prod-changed\n")?;
    let archive_root = fleet.root().join("archive");
    let root_arg = archive_root.to_str().ok_or("path")?;
    let reader = ScriptedReader::new(&["archive 2 files"], true);
    let (_, out) =
        cli(&fleet.with_reader(&reader), &["archive", "--fleet", "--archive-root", root_arg])?;
    assert!(out.contains("alpha/.env.production: skipped: values differ for PROD_TOKEN"), "{out}");
    assert!(alpha.cwd.join(".env.production").exists());
    assert!(!alpha.cwd.join(".env").exists());

    fs::write(alpha.cwd.join(".env.production"), "PROD_TOKEN=prod-fixture-value\n")?;
    let reader = ScriptedReader::new(&["archive 1 file"], true);
    let (_, out) =
        cli(&fleet.with_reader(&reader), &["archive", "--fleet", "--archive-root", root_arg])?;
    assert!(out.contains("archived: 1, skipped: 0, failed: 0"), "{out}");
    assert!(!alpha.cwd.join(".env.production").exists());
    assert_eq!(fleet.state("alpha")?, "archived");
    Ok(())
}

#[test]
fn a_linked_only_key_counts_toward_readiness_and_archives_on_a_value_match() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let linked_value = "linked-fixture-value";
    let shared = RuntimeContext {
        secret_value_reader: Arc::new(StaticSecretValueReader::new(linked_value)),
        ..alpha.clone()
    };
    cli(&shared, &["shared", "init"])?;
    cli(&shared, &["shared", "set", "GLOBAL_TOKEN"])?;
    cli(&alpha, &["link", "LINKED", "GLOBAL_TOKEN"])?;
    fs::write(
        alpha.cwd.join(".env"),
        format!("API_KEY=alpha-fixture-value\nLINKED={linked_value}\n"),
    )?;
    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
    assert_eq!(code, 0, "{out}");
    let status = fleet.status()?;
    assert_eq!(fleet.state("alpha")?, "ready_to_archive", "{status}");
    assert!(!status.to_string().contains(linked_value));

    let archive_root = fleet.root().join("archive");
    let reader = ScriptedReader::new(&["archive 1 file"], true);
    let (code, out) = cli(
        &fleet.with_reader(&reader),
        &["archive", "--fleet", "--archive-root", archive_root.to_str().ok_or("path")?],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("archived: 1, skipped: 0, failed: 0"), "{out}");
    assert!(!alpha.cwd.join(".env").exists(), "{out}");
    let store = crate::open_store(&alpha)?;
    let project_id = crate::require_project(&alpha)?.config.project_id;
    let dev = store.get_profile_by_name(project_id.as_str(), "dev")?.ok_or("dev")?;
    assert!(
        store.get_active_secret(project_id.as_str(), &dev.id, "LINKED", "user-local")?.is_none()
    );
    Ok(())
}

fn archive_without_verify(fleet: &Fleet, archive_root: &Path) -> TestResult<(u8, String)> {
    let reader = ScriptedReader::new(&["archive 1 file"], true);
    let root_arg = archive_root.to_str().ok_or("path")?;
    let args = ["archive", "--fleet", "--archive-root", root_arg, "--without-verify", "alpha"];
    cli(&fleet.with_reader(&reader), &args)
}

#[test]
fn advisory_dotenv_loaders_are_shown_but_do_not_keep_the_file() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    fs::write(alpha.cwd.join("package.json"), r#"{"dependencies":{"dotenv":"^16.4.0"}}"#)?;
    fs::create_dir(alpha.cwd.join("scripts"))?;
    fs::write(alpha.cwd.join("scripts/seed.mjs"), "import 'dotenv/config';\n")?;
    let archive_root = fleet.root().join("archive");
    let root_arg = archive_root.to_str().ok_or("path")?;
    let plan = cli(
        &fleet.base,
        &["archive", "--fleet", "--archive-root", root_arg, "--without-verify", "alpha", "--json"],
    )?
    .1;
    let plan: serde_json::Value = serde_json::from_str(&plan)?;
    assert_eq!(plan["skipped"], serde_json::json!([]), "{plan}");
    let notes = plan["targets"][0]["advisory_warnings"].as_array().ok_or("advisory notes")?;
    assert_eq!(notes.len(), 2, "{plan}");

    let (code, out) = archive_without_verify(&fleet, &archive_root)?;
    assert_eq!(code, 0, "{out}");
    assert!(!out.contains("stays: alpha/.env"), "{out}");
    assert!(out.contains("    advisory: package.json depends on dotenv;"), "{out}");
    assert!(out.contains("    advisory: scripts/seed.mjs loads .env;"), "{out}");
    assert!(out.contains("archived: 1, skipped: 0, failed: 0"), "{out}");
    assert!(!alpha.cwd.join(".env").exists());
    Ok(())
}

#[test]
fn advisories_print_one_line_per_kind_with_a_count_and_one_example() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    for package in ["p1", "p2", "p3", "p4"] {
        let dir = alpha.cwd.join("packages").join(package);
        fs::create_dir_all(&dir)?;
        fs::write(
            dir.join("package.json"),
            r#"{"dependencies":{"dotenv":"^16.4.0"},"devDependencies":{"vite":"^6.0.0","vitest":"^3.0.0"}}"#,
        )?;
    }
    let scripts = alpha.cwd.join("packages/contracts/scripts");
    fs::create_dir_all(&scripts)?;
    for script in ["a.mjs", "b.mjs", "c.mjs", "d.mjs", "e.mjs", "f.mjs"] {
        fs::write(scripts.join(script), "import 'dotenv/config';\n")?;
    }
    let archive_root = fleet.root().join("archive");
    let root_arg = archive_root.to_str().ok_or("path")?;
    let plan = cli(
        &fleet.base,
        &["archive", "--fleet", "--archive-root", root_arg, "--without-verify", "alpha", "--json"],
    )?
    .1;
    let plan: serde_json::Value = serde_json::from_str(&plan)?;
    let target = &plan["targets"][0];
    // The full list keeps every note; the summary folds them per kind.
    let notes = target["advisory_warnings"].as_array().ok_or("advisory notes")?;
    assert_eq!(notes.len(), 9, "{plan}");
    assert_eq!(
        target["advisory_summary"],
        serde_json::json!([
            {
                "kind": "loader",
                "count": 6,
                "example": "a.mjs",
                "message": "6 scripts under packages/contracts/scripts load .env (e.g. a.mjs)",
            },
            {
                "kind": "dotenv_dependency",
                "count": 4,
                "example": "packages/p1",
                "message": "4 packages depend on dotenv (e.g. packages/p1)",
            },
            {
                "kind": "vite_auto_load",
                "count": 4,
                "example": "packages/p1",
                "message": "4 packages use vite/vitest (e.g. packages/p1), which auto-load .env/.env.local",
            },
        ]),
        "{plan}"
    );

    let (code, out) = archive_without_verify(&fleet, &archive_root)?;
    assert_eq!(code, 0, "{out}");
    let advisories =
        out.lines().filter(|line| line.starts_with("    advisory: ")).collect::<Vec<_>>();
    assert_eq!(
        advisories,
        [
            "    advisory: 6 scripts under packages/contracts/scripts load .env (e.g. a.mjs)",
            "    advisory: 4 packages depend on dotenv (e.g. packages/p1)",
            "    advisory: 4 packages use vite/vitest (e.g. packages/p1), which auto-load .env/.env.local",
        ],
        "{out}"
    );
    Ok(())
}

#[test]
fn a_makefile_that_includes_the_env_file_keeps_it_until_the_warning_is_ignored() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    fs::write(alpha.cwd.join("Makefile"), format!("include .env\n{MAKEFILE}"))?;
    let archive_root = fleet.root().join("archive");
    let (code, out) = archive_without_verify(&fleet, &archive_root)?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("stays: alpha/.env (archive warnings: "), "{out}");
    assert!(out.contains("includes .env in Makefile"), "{out}");
    assert!(out.contains("`[import] ignore_warnings`"), "{out}");
    assert!(out.contains("archive_fleet: 0 files"), "{out}");
    assert!(alpha.cwd.join(".env").exists());
    assert!(!archive_root.exists());

    let config = alpha.cwd.join("locket.toml");
    let mut document: toml::Value = toml::from_str(&fs::read_to_string(&config)?)?;
    let table = document.as_table_mut().ok_or("table")?;
    let import = table
        .entry("import")
        .or_insert_with(|| toml::Value::Table(toml::map::Map::new()))
        .as_table_mut()
        .ok_or("import table")?;
    import.insert("ignore_warnings".into(), toml::Value::Array(vec!["Makefile".into()]));
    fs::write(&config, toml::to_string(&document)?)?;
    let (code, out) = archive_without_verify(&fleet, &archive_root)?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("archived: 1, skipped: 0, failed: 0"), "{out}");
    assert!(!alpha.cwd.join(".env").exists());
    Ok(())
}

/// A policy that reads `.env` through `external_env_sources` needs it at run
/// time, so `archive --fleet` keeps the file with a blocking warning naming
/// the policy.
#[test]
fn a_policy_file_source_keeps_the_env_file() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let toml_path = alpha.cwd.join("locket.toml");
    let source = fs::read_to_string(&toml_path)?;
    assert!(source.contains("[commands.test]\n"), "{source}");
    fs::write(
        &toml_path,
        source.replace(
            "[commands.test]\n",
            "[commands.test]\nexternal_env_sources = [{ file = \".env\" }]\n",
        ),
    )?;
    super::approve_test_policy(&alpha, "test")?;
    let archive_root = fleet.root().join("archive");
    let (code, out) = archive_without_verify(&fleet, &archive_root)?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("stays: alpha/.env (archive warnings: "), "{out}");
    assert!(
        out.contains("locket.toml policy test reads .env through external_env_sources"),
        "{out}"
    );
    assert!(alpha.cwd.join(".env").exists());
    assert!(!archive_root.exists());
    Ok(())
}

#[test]
fn a_symlinked_archive_root_or_project_directory_is_refused() -> TestResult {
    use std::os::unix::fs::{PermissionsExt, symlink};

    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let real = fleet.root().join("real");
    let outside = fleet.root().join("outside");
    fs::create_dir(&real)?;
    fs::create_dir(&outside)?;
    fs::set_permissions(&outside, fs::Permissions::from_mode(0o755))?;
    let alias = fleet.root().join("alias");
    symlink(&real, &alias)?;

    // The archive root itself is a symbolic link.
    let (code, out) = archive_without_verify(&fleet, &alias)?;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("alpha/.env: failed: could not create"), "{out}");
    assert!(alpha.cwd.join(".env").exists());
    assert_eq!(fs::read_dir(&real)?.count(), 0);

    // The project directory is a symbolic link.
    fs::create_dir(real.join("archive"))?;
    symlink(&outside, real.join("archive").join("alpha"))?;
    let (code, out) = archive_without_verify(&fleet, &real.join("archive"))?;
    assert_eq!(code, 1, "{out}");
    assert!(alpha.cwd.join(".env").exists());
    assert_eq!(fs::read_dir(&outside)?.count(), 0);
    assert_eq!(mode(&outside)?, 0o755);
    assert_eq!(audit_rows(&fleet.base, "ENV_ARCHIVE")?.len(), 0);

    // A symbolic link above the archive root, like /var -> /private/var, is allowed.
    let (code, out) = archive_without_verify(&fleet, &alias.join("fresh"))?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("archived: 1, skipped: 0, failed: 0"), "{out}");
    assert!(!alpha.cwd.join(".env").exists());
    assert_eq!(mode(&real.join("fresh").join("alpha"))?, 0o700);
    assert_eq!(fs::read_dir(real.join("fresh").join("alpha"))?.count(), 1);
    Ok(())
}

#[test]
fn without_verify_preview_names_new_keys_and_skips_unreadable_files() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    fs::write(alpha.cwd.join(".env"), "API_KEY=alpha-fixture-value\nNEW_KEY=new-fixture\n")?;
    let archive_root = fleet.root().join("archive");
    let root_arg = archive_root.to_str().ok_or("path")?;
    let args = ["archive", "--fleet", "--archive-root", root_arg, "--without-verify", "alpha"];
    let (_, out) = cli(&fleet.base, &[args.as_slice(), &["--json"]].concat())?;
    let plan: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(plan["targets"][0]["new_keys"], 1, "{plan}");
    let reader = ScriptedReader::new(&["no"], true);
    let (_, out) = cli_result(&fleet.with_reader(&reader), &args)?;
    assert!(out.contains("without_verify; imports 1 new key first; archived only if"), "{out}");

    fs::set_permissions(alpha.cwd.join(".env"), fs::Permissions::from_mode(0o000))?;
    if fs::read(alpha.cwd.join(".env")).is_err() {
        let (code, out) = cli(&fleet.base, &args)?;
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("stays: alpha/.env (its key names could not be read)"), "{out}");
        assert!(out.contains("archive_fleet: 0 files"), "{out}");
    }
    fs::set_permissions(alpha.cwd.join(".env"), fs::Permissions::from_mode(0o600))?;
    Ok(())
}

#[test]
fn a_container_run_that_fails_before_the_spawn_is_not_left_running() -> TestResult {
    let workspace = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let base = test_context_with_key_store(&workspace, keys.clone());
    let fleet = Fleet { workspace, base };
    let alpha = fleet.project("alpha")?;
    cli(&alpha, &["policy", "add", "up", "--", "sh", "-c", "echo docker compose up"])?;
    cli(&alpha, &["policy", "allow", "up", "API_KEY"])?;
    // A run that does start a child is still listed.
    let beta = fleet.project("beta")?;
    cli(&beta, &["policy", "add", "up", "--", "sh", "-c", "echo docker compose up"])?;
    cli(&beta, &["policy", "allow", "up", "API_KEY"])?;
    let (_, out) = cli(&fleet.base, &["fleet", "verify", "--project", "beta", "--json"])?;
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(verify["results"][0]["status"], "passed", "{verify}");
    assert_eq!(verify["docker_stacks"][0]["project"], "beta", "{verify}");

    // The vault key cannot be loaded, so the run errors before any child starts.
    keys.start_refusing();
    let (_, out) = cli(&fleet.base, &["fleet", "verify", "--project", "alpha", "--json"])?;
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(verify["results"][0]["policy"], "up", "{verify}");
    assert_eq!(verify["results"][0]["status"], "error", "{verify}");
    assert_eq!(verify["docker_stacks"], serde_json::json!([]), "{verify}");
    let (_, out) = cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
    assert!(!out.contains("left running"), "{out}");
    Ok(())
}

#[test]
fn without_verify_records_archive_without_verify() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    assert_eq!(fleet.state("alpha")?, "staged");
    let archive_root = fleet.root().join("archive");
    let (code, out) = cli(
        &fleet.base,
        &[
            "archive",
            "--fleet",
            "--archive-root",
            archive_root.to_str().ok_or("path")?,
            "--without-verify",
            "alpha",
            "--json",
        ],
    )?;
    assert_eq!(code, 0);
    let plan: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(plan["targets"][0]["archive_without_verify"], true, "{plan}");

    let reader = ScriptedReader::new(&["archive 1 file"], true);
    let (code, out) = cli(
        &fleet.with_reader(&reader),
        &[
            "archive",
            "--fleet",
            "--archive-root",
            archive_root.to_str().ok_or("path")?,
            "--without-verify",
            "alpha",
        ],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(!alpha.cwd.join(".env").exists(), "{out}");
    let archives = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_completed_archives(&archives, 1);
    assert_eq!(archives[1].1["archive_without_verify"], true, "{:?}", archives[1]);
    Ok(())
}

#[test]
fn agent_unlocked_fleet_verifies_and_archives_without_keychain_reads() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let workspace = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let agent_dir = tempfile::Builder::new().prefix("f").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let base = RuntimeContext {
        agent_data_dir: Some(agent_dir.path().into()),
        ..test_context_with_key_store(&workspace, keys.clone())
    };
    let fleet = Fleet { workspace, base };
    let agent = FixtureAgent::start(&fleet.base)?;
    let flow = || -> TestResult<usize> {
        let alpha = fleet.project("alpha")?;
        let beta = fleet.project("beta")?;
        FixtureAgent::unlock(&alpha)?;
        FixtureAgent::unlock(&beta)?;
        let reader = ScriptedReader::new(&["", "approve 4 policies"], true);
        let (code, out) = cli(&fleet.with_reader(&reader), &["policy", "setup", "--fleet"])?;
        assert_eq!(code, 0, "{out}");
        assert_eq!(fleet.state("alpha")?, "staged");

        // From here on the agent holds both vaults; the keychain refuses.
        keys.start_refusing();
        let (code, out) = cli(&fleet.base, &["fleet", "verify", "--json"])?;
        assert_eq!(code, 0, "{out}");
        assert_eq!(fleet.state("alpha")?, "ready_to_archive");
        assert_eq!(fleet.state("beta")?, "ready_to_archive");
        let archive_root = fleet.root().join("archive");
        let reader = ScriptedReader::new(&["archive 2 files"], true);
        let (code, out) = cli(
            &fleet.with_reader(&reader),
            &["archive", "--fleet", "--archive-root", archive_root.to_str().ok_or("path")?],
        )?;
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("archived: 2, skipped: 0, failed: 0"), "{out}");
        assert_eq!(fleet.state("alpha")?, "archived");
        assert_eq!(fleet.state("beta")?, "archived");
        assert_completed_archives(&audit_rows(&fleet.base, "ENV_ARCHIVE")?, 2);
        assert_eq!(audit_rows(&fleet.base, "RUN_POLICY")?.len(), 2);
        Ok(keys.loads())
    };
    let loads = flow();
    agent.stop()?;
    assert_eq!(loads?, 0, "fleet verify and archive must not read the keychain");
    Ok(())
}

/// Makes every `ENV_ARCHIVE` append fail, in the CLI and in the agent alike.
fn fail_env_archive_rows(ctx: &RuntimeContext) -> TestResult {
    locket_store::Store::open(&ctx.store_path)?.connection().execute_batch(
        "CREATE TRIGGER fail_env_archive BEFORE INSERT ON audit_log
         WHEN NEW.action = 'ENV_ARCHIVE'
         BEGIN SELECT RAISE(ABORT, 'fixture archive row failure'); END;",
    )?;
    Ok(())
}

/// Archives alpha's `.env` with `--without-verify` and checks that a failed
/// `ENV_ARCHIVE` append moved nothing.
fn assert_failed_archive_row_moves_nothing(
    fleet: &Fleet,
    alpha: &RuntimeContext,
) -> TestResult<String> {
    let archive_root = fleet.root().join("archive");
    let before = fs::read(alpha.cwd.join(".env"))?;
    let reader = ScriptedReader::new(&["archive 1 file"], true);
    let (code, out) = cli(
        &fleet.with_reader(&reader),
        &[
            "archive",
            "--fleet",
            "--archive-root",
            archive_root.to_str().ok_or("path")?,
            "--without-verify",
            "alpha",
        ],
    )?;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("archived: 0, skipped: 0, failed: 1"), "{out}");
    assert!(out.contains("ENV_ARCHIVE"), "{out}");
    assert_eq!(fs::read(alpha.cwd.join(".env"))?, before, "the source was moved: {out}");
    let leftovers = fs::read_dir(archive_root.join("alpha"))?.count();
    assert_eq!(leftovers, 0, "the archive copy was left behind: {out}");
    assert_eq!(audit_rows(&fleet.base, "ENV_ARCHIVE")?.len(), 0);
    assert!(!out.contains("fixture-value"), "{out}");
    Ok(out)
}

#[test]
fn a_failed_archive_row_leaves_the_file_in_place() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    fail_env_archive_rows(&fleet.base)?;
    assert_failed_archive_row_moves_nothing(&fleet, &alpha)?;
    Ok(())
}

#[test]
fn a_failed_agent_archive_row_leaves_the_file_in_place() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let workspace = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let agent_dir = tempfile::Builder::new().prefix("f").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let base = RuntimeContext {
        agent_data_dir: Some(agent_dir.path().into()),
        ..test_context_with_key_store(&workspace, keys.clone())
    };
    let fleet = Fleet { workspace, base };
    let agent = FixtureAgent::start(&fleet.base)?;
    let flow = || -> TestResult<usize> {
        let alpha = ready_project(&fleet, "alpha")?;
        FixtureAgent::unlock(&alpha)?;
        fail_env_archive_rows(&fleet.base)?;
        // Only the agent can write the row; the keychain refuses.
        keys.start_refusing();
        assert_failed_archive_row_moves_nothing(&fleet, &alpha)?;
        Ok(keys.loads())
    };
    let loads = flow();
    agent.stop()?;
    assert_eq!(loads?, 0, "the agent path must not read the keychain");
    Ok(())
}

/// What goes wrong between the archive copy and the unlink.
#[derive(Clone, Copy)]
enum AfterRow {
    /// The source is edited, so it no longer matches the copy.
    SourceChanged,
    /// The source's directory turns read-only, so the unlink fails.
    UnlinkFails,
}

/// Restores a directory's permissions when dropped.
struct WritableAgain(PathBuf);

impl Drop for WritableAgain {
    fn drop(&mut self) {
        use std::os::unix::fs::PermissionsExt;
        let _ignored = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o755));
    }
}

/// Archives alpha's `.env` with `--without-verify` while `after_row` strikes
/// after the copy, and checks for a PENDING row followed by a FAILED
/// rollback row, the file kept, no archive copy, and a reported failure.
fn assert_archive_rolled_back(
    fleet: &Fleet,
    alpha: &RuntimeContext,
    after_row: AfterRow,
) -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let source = alpha.cwd.join(".env");
    let before = fs::read(&source)?;
    let restore = WritableAgain(alpha.cwd.clone());
    crate::commands::secrets::import::archive_test_seam::set_after_row(
        move |path| match after_row {
            AfterRow::SourceChanged => {
                let _ignored = fs::OpenOptions::new()
                    .append(true)
                    .open(path)
                    .and_then(|mut file| file.write_all(b"EDITED=1\n"));
            }
            AfterRow::UnlinkFails => {
                if let Some(parent) = path.parent() {
                    let _ignored = fs::set_permissions(parent, fs::Permissions::from_mode(0o555));
                }
            }
        },
    );
    let archive_root = fleet.root().join("archive");
    let reader = ScriptedReader::new(&["archive 1 file"], true);
    let (code, out) = cli(
        &fleet.with_reader(&reader),
        &[
            "archive",
            "--fleet",
            "--archive-root",
            archive_root.to_str().ok_or("path")?,
            "--without-verify",
            "alpha",
        ],
    )?;
    drop(restore);
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("archived: 0, skipped: 0, failed: 1"), "{out}");
    assert!(out.contains("rollback row"), "{out}");
    assert!(source.is_file(), "the source was removed: {out}");
    let kept = fs::read(&source)?;
    match after_row {
        AfterRow::SourceChanged => assert!(kept.starts_with(&before) && kept != before),
        AfterRow::UnlinkFails => assert_eq!(kept, before),
    }
    assert_eq!(fs::read_dir(archive_root.join("alpha"))?.count(), 0, "copy left: {out}");
    let rows = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_eq!(rows.len(), 2, "{rows:?} {out}");
    assert_eq!(rows[0].0, "PENDING");
    assert_eq!(rows[0].1.get("rolled_back"), None, "{rows:?}");
    assert_eq!(rows[1].0, "FAILED");
    let rollback = &rows[1].1;
    assert_eq!(rollback["rolled_back"], true, "{rollback}");
    let reason = match after_row {
        AfterRow::SourceChanged => "source_changed",
        AfterRow::UnlinkFails => "unlink_failed",
    };
    assert_eq!(rollback["failure_reason"], reason, "{rollback}");
    for field in
        ["source_file", "profile_id", "profile_name", "archive_without_verify", "operation_id"]
    {
        assert_eq!(rollback[field], rows[0].1[field], "{field}: {rows:?}");
    }
    assert!(!out.contains("fixture-value"), "{out}");
    Ok(())
}

#[test]
fn a_source_change_after_the_archive_row_is_rolled_back() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    assert_archive_rolled_back(&fleet, &alpha, AfterRow::SourceChanged)
}

#[test]
fn an_unlink_failure_after_the_archive_row_is_rolled_back() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    assert_archive_rolled_back(&fleet, &alpha, AfterRow::UnlinkFails)
}

#[test]
fn agent_archive_rows_are_rolled_back_after_a_source_change_or_unlink_failure() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    for after_row in [AfterRow::SourceChanged, AfterRow::UnlinkFails] {
        let workspace = tempdir()?;
        let keys = Arc::new(RefusingKeyStore::default());
        let agent_dir = tempfile::Builder::new().prefix("f").rand_bytes(4).tempdir()?;
        fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
        let base = RuntimeContext {
            agent_data_dir: Some(agent_dir.path().into()),
            ..test_context_with_key_store(&workspace, keys.clone())
        };
        let fleet = Fleet { workspace, base };
        let agent = FixtureAgent::start(&fleet.base)?;
        let flow = || -> TestResult<usize> {
            let alpha = ready_project(&fleet, "alpha")?;
            FixtureAgent::unlock(&alpha)?;
            // Only the agent can write either row; the keychain refuses.
            keys.start_refusing();
            assert_archive_rolled_back(&fleet, &alpha, after_row)?;
            Ok(keys.loads())
        };
        let loads = flow();
        agent.stop()?;
        assert_eq!(loads?, 0, "the agent path must not read the keychain");
    }
    Ok(())
}

/// Runs `archive --fleet --without-verify alpha` and returns its exit code
/// and output.
fn archive_alpha_without_verify(fleet: &Fleet) -> TestResult<(u8, String)> {
    let archive_root = fleet.root().join("archive");
    let reader = ScriptedReader::new(&["archive 1 file"], true);
    cli(
        &fleet.with_reader(&reader),
        &[
            "archive",
            "--fleet",
            "--archive-root",
            archive_root.to_str().ok_or("path")?,
            "--without-verify",
            "alpha",
        ],
    )
}

fn archive_operation_state(
    ctx: &RuntimeContext,
    row: &serde_json::Value,
) -> TestResult<locket_store::AuditOperationState> {
    let project_id = crate::require_project(ctx)?.config.project_id.to_string();
    let operation_id = row["operation_id"].as_str().ok_or("operation id")?;
    Ok(locket_store::Store::open(&ctx.store_path)?.audit_operation_state(
        &project_id,
        "ENV_ARCHIVE",
        operation_id,
    )?)
}

#[test]
fn an_archive_stopped_after_its_pending_row_records_no_archive() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let before = fs::read(alpha.cwd.join(".env"))?;
    crate::commands::secrets::import::archive_test_seam::set_stop_after_pending();
    let (code, out) = archive_alpha_without_verify(&fleet)?;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("archived: 0, skipped: 0, failed: 1"), "{out}");
    assert_eq!(fs::read(alpha.cwd.join(".env"))?, before, "the source was moved: {out}");
    assert_eq!(fs::read_dir(fleet.root().join("archive").join("alpha"))?.count(), 0);
    let rows = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "PENDING");
    assert_eq!(
        archive_operation_state(&alpha, &rows[0].1)?,
        locket_store::AuditOperationState::Incomplete
    );
    assert_ne!(fleet.state("alpha")?, "archived");

    // The normal path leaves PENDING then SUCCESS, and the file is gone.
    let (code, out) = archive_alpha_without_verify(&fleet)?;
    assert_eq!(code, 0, "{out}");
    assert!(!alpha.cwd.join(".env").exists(), "{out}");
    let rows = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_completed_archives(&rows[1..], 1);
    assert_eq!(
        archive_operation_state(&alpha, &rows[2].1)?,
        locket_store::AuditOperationState::Succeeded
    );
    assert_eq!(fleet.state("alpha")?, "archived");
    Ok(())
}

#[test]
fn a_fleet_run_archives_each_project_file_under_one_timestamp_directory() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let web = alpha.cwd.join("apps/web");
    fs::create_dir_all(&web)?;
    fs::write(web.join(".env"), "WEB_KEY=fixture-web-value\n")?;
    crate::commands::secrets::import::archive_test_seam::set_stamp("20261128-231502");
    let archive_root = fleet.root().join("archive");
    // Another run already holds this second's directory.
    let earlier = archive_root.join("alpha/20261128-231502");
    fs::create_dir_all(&earlier)?;
    let reader = ScriptedReader::new(&["archive 2 files"], true);
    let root_arg = archive_root.to_str().ok_or("path")?;
    let args = ["archive", "--fleet", "--archive-root", root_arg, "--without-verify", "alpha"];
    let (code, out) = cli(&fleet.with_reader(&reader), &args)?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("archived: 2, skipped: 0, failed: 0"), "{out}");
    assert!(!alpha.cwd.join(".env").exists() && !web.join(".env").exists(), "{out}");

    let run = archive_root.join("alpha/20261128-231502-2").canonicalize()?;
    let copies = archived_copies(&archive_root.join("alpha"))?;
    let copies = copies.iter().map(|copy| copy.canonicalize()).collect::<Result<Vec<_>, _>>()?;
    assert_eq!(copies, [run.join(".env"), run.join("apps/web/.env")], "{out}");
    assert_eq!(fs::read_dir(&earlier)?.count(), 0, "the earlier run was touched");
    for directory in [run.clone(), run.join("apps"), run.join("apps/web")] {
        assert_eq!(mode(&directory)?, 0o700, "{}", directory.display());
    }
    for copy in &copies {
        assert_eq!(mode(copy)?, 0o600, "{}", copy.display());
        assert!(out.contains(&format!("archived -> {}", copy.display())), "{out}");
    }
    let rows = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_completed_archives(&rows, 2);
    let mut recorded = rows
        .iter()
        .map(|(_, row)| row["archive_path"].as_str().map(PathBuf::from).ok_or("archive_path"))
        .collect::<Result<Vec<_>, _>>()?;
    recorded.sort();
    recorded.dedup();
    assert_eq!(recorded, copies, "{rows:?}");
    assert!(!out.contains("fixture-web-value"), "{out}");
    Ok(())
}

#[test]
fn a_failed_success_row_after_the_unlink_puts_the_file_back() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let source = alpha.cwd.join(".env");
    let before = fs::read(&source)?;
    locket_store::Store::open(&fleet.base.store_path)?.connection().execute_batch(
        "CREATE TRIGGER fail_env_archive_success BEFORE INSERT ON audit_log
         WHEN NEW.action = 'ENV_ARCHIVE' AND NEW.status = 'SUCCESS'
         BEGIN SELECT RAISE(ABORT, 'fixture archive success failure'); END;",
    )?;
    let (code, out) = archive_alpha_without_verify(&fleet)?;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("back in place"), "{out}");
    assert_eq!(fs::read(&source)?, before, "the source was not restored: {out}");
    assert_eq!(fs::read_dir(fleet.root().join("archive").join("alpha"))?.count(), 0);
    let rows = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0].0, "PENDING");
    assert_eq!(
        archive_operation_state(&alpha, &rows[0].1)?,
        locket_store::AuditOperationState::Incomplete
    );
    assert!(!out.contains("fixture-value"), "{out}");
    Ok(())
}

#[test]
fn agent_archive_rows_are_two_phase_and_a_stop_after_pending_records_no_archive() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let workspace = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let agent_dir = tempfile::Builder::new().prefix("f").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let base = RuntimeContext {
        agent_data_dir: Some(agent_dir.path().into()),
        ..test_context_with_key_store(&workspace, keys.clone())
    };
    let fleet = Fleet { workspace, base };
    let agent = FixtureAgent::start(&fleet.base)?;
    let flow = || -> TestResult<usize> {
        let alpha = ready_project(&fleet, "alpha")?;
        FixtureAgent::unlock(&alpha)?;
        keys.start_refusing();
        crate::commands::secrets::import::archive_test_seam::set_stop_after_pending();
        let (code, out) = archive_alpha_without_verify(&fleet)?;
        assert_eq!(code, 1, "{out}");
        assert!(alpha.cwd.join(".env").is_file(), "{out}");
        let rows = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
        assert_eq!(rows.len(), 1, "{rows:?}");
        assert_eq!(rows[0].0, "PENDING");
        let (code, out) = archive_alpha_without_verify(&fleet)?;
        assert_eq!(code, 0, "{out}");
        assert!(!alpha.cwd.join(".env").exists(), "{out}");
        assert_completed_archives(&audit_rows(&fleet.base, "ENV_ARCHIVE")?[1..], 1);
        Ok(keys.loads())
    };
    let loads = flow();
    agent.stop()?;
    assert_eq!(loads?, 0, "the agent path must not read the keychain");
    Ok(())
}

#[test]
fn mcp_fleet_tools_return_plans_and_write_nothing() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    let before = fs::read(alpha.cwd.join("locket.toml"))?;
    let call = |id: u64, name: &str, arguments: serde_json::Value| {
        json!({
            "jsonrpc": "2.0", "id": id, "method": "tools/call",
            "params": {"name": name, "arguments": arguments},
        })
        .to_string()
    };
    let requests = [
        call(1, "locket_fleet_status", json!({})),
        call(2, "locket_fleet_policy_setup_plan", json!({})),
        call(3, "locket_fleet_verify_plan", json!({"projects": ["alpha"]})),
        call(
            4,
            "locket_fleet_archive_plan",
            json!({"without_verify": ["alpha"], "archive_root": "/nonexistent-archive"}),
        ),
    ];
    let mut input = std::io::Cursor::new(requests.join("\n"));
    let mut output = Vec::new();
    crate::commands::mcp::serve(&mut input, &mut output, &fleet.base)?;
    let replies: Vec<serde_json::Value> =
        String::from_utf8(output)?.lines().map(serde_json::from_str).collect::<Result<_, _>>()?;
    let payload = |index: usize| -> TestResult<serde_json::Value> {
        let reply = &replies[index];
        assert_ne!(reply["result"]["isError"], true, "{reply}");
        Ok(serde_json::from_str(reply["result"]["content"][0]["text"].as_str().ok_or("text")?)?)
    };
    assert_eq!(payload(0)?["summary"]["needs_policy"], 1);
    assert_eq!(payload(1)?["projects"][0]["policies"][0]["name"], "dev");
    assert_eq!(payload(2)?["runs"], json!([]));
    let archive = payload(3)?;
    assert_eq!(archive["targets"][0]["archive_without_verify"], true, "{archive}");
    assert_eq!(fs::read(alpha.cwd.join("locket.toml"))?, before);
    assert!(alpha.cwd.join(".env").exists());
    assert!(!Path::new("/nonexistent-archive").exists());
    assert_eq!(fleet.state("alpha")?, "needs_policy");
    Ok(())
}

#[test]
fn an_interrupted_run_aborts_the_rest_of_the_verify_batch() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    // Exit 130 is how a child reports Ctrl-C; Locket scores it as an interrupt.
    cli(&alpha, &["policy", "add", "test", "--", "/bin/sh", "-c", "exit 130"])?;
    ready_project(&fleet, "beta")?;

    let (result, out) = cli_result(&fleet.base, &["fleet", "verify", "--json"])?;
    assert_eq!(result, Ok(130), "{out}");
    let verify: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(verify["aborted"], true, "{verify}");
    assert_eq!(verify["results"].as_array().map(Vec::len), Some(1), "{verify}");
    assert_eq!(verify["results"][0]["project"], "alpha");
    assert_eq!(verify["results"][0]["status"], "interrupted");
    assert_eq!(verify["not_started"][0]["project"], "beta", "{verify}");
    let runs = audit_rows(&fleet.base, "RUN_POLICY")?;
    assert_eq!(runs.len(), 1, "{runs:?}");
    assert_eq!(runs[0].0, "FAILED");
    assert_eq!(runs[0].1["ended_by"], "interrupt");
    assert_eq!(fleet.state("beta")?, "staged");
    Ok(())
}

#[test]
fn archive_without_a_terminal_or_confirmation_moves_nothing() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let archive_root = fleet.root().join("archive");
    let args = [
        "archive",
        "--fleet",
        "--archive-root",
        archive_root.to_str().ok_or("path")?,
        "--without-verify",
        "alpha",
    ];
    for reader in [ScriptedReader::new(&[], false), ScriptedReader::new(&["no", "nope", "n"], true)]
    {
        let (result, out) = cli_result(&fleet.with_reader(&reader), &args)?;
        assert!(result.is_err(), "{out}");
        assert!(out.contains("alpha/.env [dev]"), "{out}");
        assert!(out.contains("nothing was moved"), "{out}");
        assert!(alpha.cwd.join(".env").exists());
        assert!(!archive_root.exists());
        assert_eq!(audit_rows(&fleet.base, "ENV_ARCHIVE")?.len(), 0);
    }
    Ok(())
}

/// Answers one confirmation after running a hook, so the hook lands between
/// the archive plan and its apply.
struct HookReader {
    answer: String,
    hook: Mutex<Option<Box<dyn FnOnce() + Send>>>,
}

impl std::fmt::Debug for HookReader {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.debug_struct("HookReader").finish_non_exhaustive()
    }
}

impl crate::runtime::prompts::ConfirmationReader for HookReader {
    fn read_confirmation(&self, _prompt: &str) -> Result<String, crate::CliError> {
        if let Some(hook) = self.hook.lock().ok().and_then(|mut hook| hook.take()) {
            hook();
        }
        Ok(self.answer.clone())
    }

    fn is_interactive(&self) -> bool {
        true
    }
}

/// Runs `archive --fleet` and runs `hook` once the plan is printed, before
/// anything moves.
fn archive_with_hook(
    fleet: &Fleet,
    hook: impl FnOnce() + Send + 'static,
) -> TestResult<(u8, String)> {
    let archive_root = fleet.root().join("archive");
    let reader = Arc::new(HookReader {
        answer: "archive 1 file".to_owned(),
        hook: Mutex::new(Some(Box::new(hook))),
    });
    let context = RuntimeContext { confirmation_reader: reader, ..fleet.base.clone() };
    cli(&context, &["archive", "--fleet", "--archive-root", archive_root.to_str().ok_or("path")?])
}

/// Rewrites alpha's `[commands.test]` without approving the change.
fn edit_test_command(locket_toml: &Path, remove: bool) -> TestResult {
    let mut document: toml::Table = toml::from_str(&fs::read_to_string(locket_toml)?)?;
    let commands =
        document.get_mut("commands").and_then(toml::Value::as_table_mut).ok_or("commands")?;
    if remove {
        commands.remove("test");
    } else {
        let test = commands.get_mut("test").and_then(toml::Value::as_table_mut).ok_or("test")?;
        test.insert("ttl".to_owned(), toml::Value::String("120s".to_owned()));
    }
    fs::write(locket_toml, toml::to_string(&document)?)?;
    Ok(())
}

#[test]
fn a_command_edited_or_removed_without_a_refresh_no_longer_verifies() -> TestResult {
    for remove in [false, true] {
        let fleet = Fleet::new()?;
        let alpha = ready_project(&fleet, "alpha")?;
        cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
        assert_eq!(verified_runs(&fleet, "alpha")?, 1);
        assert_eq!(fleet.state("alpha")?, "ready_to_archive");

        edit_test_command(&alpha.cwd.join("locket.toml"), remove)?;
        assert_eq!(verified_runs(&fleet, "alpha")?, 0, "remove={remove}");
        assert_ne!(fleet.state("alpha")?, "ready_to_archive");
        let status = fleet.status()?;
        let files = status["projects"][0]["env_files_on_disk"].as_array().ok_or("files")?;
        assert!(files.iter().all(|file| file["ready_by"].is_null()), "{status}");

        let archive_root = fleet.root().join("archive");
        let reader = ScriptedReader::new(&["archive 1 file"], true);
        let (code, out) = cli(
            &fleet.with_reader(&reader),
            &["archive", "--fleet", "--archive-root", archive_root.to_str().ok_or("path")?],
        )?;
        assert_eq!(code, 0, "{out}");
        assert!(out.contains("stays: alpha/.env (not ready"), "{out}");
        assert!(out.contains("archive_fleet: 0 files"), "{out}");
        assert!(alpha.cwd.join(".env").is_file());
    }
    Ok(())
}

#[test]
fn a_command_edited_between_plan_and_apply_keeps_the_file() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    let locket_toml = alpha.cwd.join("locket.toml");
    let (code, out) = archive_with_hook(&fleet, move || {
        let _ignored = edit_test_command(&locket_toml, false);
    })?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("archive_fleet: 1 file"), "{out}");
    assert!(out.contains("alpha/.env: skipped: not ready"), "{out}");
    assert!(out.contains("re-checked before the move"), "{out}");
    assert!(out.contains("archived: 0, skipped: 1, failed: 0"), "{out}");
    assert!(alpha.cwd.join(".env").is_file());
    assert_eq!(audit_rows(&fleet.base, "ENV_ARCHIVE")?.len(), 0);
    Ok(())
}

#[test]
fn a_consumer_added_between_plan_and_apply_keeps_the_file() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    let makefile = alpha.cwd.join("Makefile");
    let (code, out) = archive_with_hook(&fleet, move || {
        let _ignored = fs::write(&makefile, format!("include .env\n{MAKEFILE}"));
    })?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("archive_fleet: 1 file"), "{out}");
    assert!(out.contains("alpha/.env: skipped: archive warnings: "), "{out}");
    assert!(out.contains("includes .env in Makefile"), "{out}");
    assert!(out.contains("archived: 0, skipped: 1, failed: 0"), "{out}");
    assert!(alpha.cwd.join(".env").is_file());
    assert_eq!(audit_rows(&fleet.base, "ENV_ARCHIVE")?.len(), 0);
    Ok(())
}

/// Archives alpha's `.env` while the `SUCCESS` row's reply is lost after its
/// commit, and checks the archive stands: success reported, the copy kept,
/// and PENDING then SUCCESS rows naming the copy.
fn assert_lost_reply_keeps_the_archive(fleet: &Fleet, alpha: &RuntimeContext) -> TestResult {
    let source = alpha.cwd.join(".env");
    let before = fs::read(&source)?;
    crate::commands::secrets::import::archive_test_seam::set_lose_terminal_reply();
    let (code, out) = archive_alpha_without_verify(fleet)?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("archived: 1, skipped: 0, failed: 0"), "{out}");
    assert!(!source.exists(), "the source was put back: {out}");
    let copies = archived_copies(&fleet.root().join("archive").join("alpha"))?;
    assert_eq!(copies.len(), 1, "{out}");
    assert_eq!(fs::read(&copies[0])?, before);
    let rows = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_completed_archives(&rows, 1);
    let copy = copies[0].canonicalize()?;
    for (_, row) in &rows {
        assert_eq!(row["archive_path"], copy.display().to_string(), "{rows:?}");
    }
    assert_eq!(
        archive_operation_state(alpha, &rows[0].1)?,
        locket_store::AuditOperationState::Succeeded
    );
    assert_eq!(fleet.state("alpha")?, "archived");
    assert!(!out.contains("fixture-value"), "{out}");
    Ok(())
}

#[test]
fn a_lost_success_reply_after_the_commit_keeps_the_archive() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    assert_lost_reply_keeps_the_archive(&fleet, &alpha)
}

#[test]
fn a_lost_agent_success_reply_after_the_commit_keeps_the_archive() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let workspace = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let agent_dir = tempfile::Builder::new().prefix("f").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let base = RuntimeContext {
        agent_data_dir: Some(agent_dir.path().into()),
        ..test_context_with_key_store(&workspace, keys.clone())
    };
    let fleet = Fleet { workspace, base };
    let agent = FixtureAgent::start(&fleet.base)?;
    let flow = || -> TestResult<usize> {
        let alpha = ready_project(&fleet, "alpha")?;
        FixtureAgent::unlock(&alpha)?;
        keys.start_refusing();
        assert_lost_reply_keeps_the_archive(&fleet, &alpha)?;
        Ok(keys.loads())
    };
    let loads = flow();
    agent.stop()?;
    assert_eq!(loads?, 0, "the agent path must not read the keychain");
    Ok(())
}

#[test]
fn a_source_that_cannot_be_put_back_is_named_by_doctor() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let source = alpha.cwd.join(".env");
    let before = fs::read(&source)?;
    locket_store::Store::open(&fleet.base.store_path)?.connection().execute_batch(
        "CREATE TRIGGER fail_env_archive_success BEFORE INSERT ON audit_log
         WHEN NEW.action = 'ENV_ARCHIVE' AND NEW.status = 'SUCCESS'
         BEGIN SELECT RAISE(ABORT, 'fixture archive success failure'); END;",
    )?;
    let (_, out) = cli(&alpha, &["doctor"])?;
    assert!(out.contains("stranded_env_archives"), "{out}");
    crate::commands::secrets::import::archive_test_seam::set_fail_restore();
    let (code, out) = archive_alpha_without_verify(&fleet)?;
    assert_eq!(code, 1, "{out}");
    assert!(out.contains("could not be put back"), "{out}");
    assert!(out.contains("locket doctor"), "{out}");
    assert!(!source.exists());
    let rows = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_eq!(rows.len(), 1, "{rows:?}");
    let copy = PathBuf::from(rows[0].1["archive_path"].as_str().ok_or("archive_path")?);
    assert_eq!(fs::read(&copy)?, before);
    // The directory holds only the copy: no partial restore was left beside it.
    assert_eq!(
        fs::read_dir(&alpha.cwd)?
            .filter_map(Result::ok)
            .filter(|entry| { entry.file_name().to_string_lossy().starts_with(".locket-restore-") })
            .count(),
        0
    );

    let (_, out) = cli(&alpha, &["doctor"])?;
    let line = out.lines().find(|line| line.contains("stranded_env_archives")).ok_or("check")?;
    assert!(line.contains(&copy.display().to_string()), "{out}");
    assert!(!out.contains("fixture-value"), "{out}");
    // A shareable debug bundle counts them without naming local paths.
    let bundle_path = fleet.root().join("bundle.tar.gz");
    let bundle_arg = bundle_path.to_str().ok_or("path")?;
    cli(&alpha, &["debug", "bundle", "--redacted", "--output", bundle_arg])?;
    let bundle = super::read_debug_bundle_json(&bundle_path)?;
    assert!(bundle.contains("1 dotenv archive(s) stopped"), "{bundle}");
    assert!(!bundle.contains(&copy.display().to_string()), "{bundle}");
    Ok(())
}

fn env_file_row(fleet: &Fleet, project: &str, path: &str) -> TestResult<serde_json::Value> {
    let status = fleet.status()?;
    let row = status["projects"]
        .as_array()
        .ok_or("projects")?
        .iter()
        .find(|row| row["name"] == project)
        .ok_or_else(|| format!("{project} missing from {status}"))?;
    row["env_files_on_disk"]
        .as_array()
        .ok_or("env_files_on_disk")?
        .iter()
        .find(|file| file["path"] == path)
        .cloned()
        .ok_or_else(|| format!("{path} missing from {row}").into())
}

#[test]
fn a_nested_duplicate_is_archived_only_as_its_own_target() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let nested = alpha.cwd.join("packages").join("db");
    fs::create_dir_all(&nested)?;
    fs::write(nested.join(".env"), "API_KEY=alpha-fixture-value\n")?;
    cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
    let file = env_file_row(&fleet, "alpha", "packages/db/.env")?;
    assert_eq!(file["duplicate"], true, "{file}");
    assert_eq!(file["ready"], true, "{file}");
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");

    let archive_root = fleet.root().join("archive");
    let reader = ScriptedReader::new(&["archive 2 files"], true);
    let (code, out) = cli(
        &fleet.with_reader(&reader),
        &["archive", "--fleet", "--archive-root", archive_root.to_str().ok_or("path")?],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("alpha/packages/db/.env: archived -> "), "{out}");
    assert!(out.contains("archived: 2, skipped: 0, failed: 0"), "{out}");
    assert!(!nested.join(".env").exists() && !alpha.cwd.join(".env").exists());
    assert_eq!(fleet.state("alpha")?, "archived");
    let status = fleet.status()?;
    let archives = status["projects"][0]["archives"].as_array().ok_or("archives")?;
    assert_eq!(archives.len(), 2, "{status}");
    for entry in archives {
        let path = entry["archive_path"].as_str().ok_or("archive_path")?;
        assert!(Path::new(path).is_file(), "{entry}");
    }
    Ok(())
}

#[test]
fn archiving_the_parent_leaves_a_nested_duplicate_that_is_not_ready() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = ready_project(&fleet, "alpha")?;
    let nested = alpha.cwd.join("packages").join("db");
    fs::create_dir_all(&nested)?;
    // Same API_KEY, plus a key the vault does not hold: not ready on its own.
    let nested_text = "API_KEY=alpha-fixture-value\nNESTED_ONLY=x\n";
    fs::write(nested.join(".env"), nested_text)?;
    cli(&fleet.base, &["fleet", "verify", "--project", "alpha"])?;
    let file = env_file_row(&fleet, "alpha", "packages/db/.env")?;
    assert_eq!(file["duplicate"], true, "{file}");
    assert_eq!(file["ready"], false, "{file}");

    let archive_root = fleet.root().join("archive");
    let reader = ScriptedReader::new(&["archive 1 file"], true);
    let (code, out) = cli(
        &fleet.with_reader(&reader),
        &["archive", "--fleet", "--archive-root", archive_root.to_str().ok_or("path")?],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("stays: alpha/packages/db/.env (not ready"), "{out}");
    assert!(out.contains("archived: 1, skipped: 0, failed: 0"), "{out}");
    assert!(!alpha.cwd.join(".env").exists());
    assert_eq!(fs::read_to_string(nested.join(".env"))?, nested_text);
    // With the parent's copy gone, the nested file no longer overlaps.
    let file = env_file_row(&fleet, "alpha", "packages/db/.env")?;
    assert_eq!(file["duplicate"], false, "{file}");
    Ok(())
}

/// Makes `ctx` `staged` with a dev server as its only policy, so `fleet
/// verify` passes it by uptime.
fn add_service_policy(fleet: &Fleet, ctx: &RuntimeContext) -> TestResult {
    let (code, out) = cli(ctx, &["policy", "add", "dev", "--", "/bin/sleep", "30"])?;
    assert_eq!(code, 0, "{out}");
    assert_eq!(fleet.state(&crate::require_project(ctx)?.config.name)?, "staged");
    Ok(())
}

fn verify_service(context: &RuntimeContext) -> TestResult<(serde_json::Value, String)> {
    let (code, out) = cli(context, &["fleet", "verify", "--verify-for", "2s", "--json"])?;
    assert_eq!(code, 0, "{out}");
    Ok((serde_json::from_str(&out)?, out))
}

#[test]
fn fleet_verify_says_an_unobserved_uptime_pass_is_not_counted() -> TestResult {
    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    add_service_policy(&fleet, &alpha)?;
    // No agent: the CLI writes the row itself, so no agent observed the child.
    let (verify, out) = verify_service(&fleet.base)?;
    let result = &verify["results"][0];
    assert_eq!(result["status"], "passed", "{out}");
    assert_eq!(result["kind"], "service", "{out}");
    assert_eq!(result["counted"], false, "{out}");
    assert_eq!(fleet.state("alpha")?, "staged", "an unobserved uptime run must not count");

    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--verify-for", "2s"])?;
    assert_eq!(code, 0, "{out}");
    assert!(
        out.contains(
            "-> passed (not counted: the agent did not observe the run; re-run with the vault unlocked in the agent)"
        ),
        "{out}"
    );
    assert!(out.contains("counted: 0/1"), "{out}");
    Ok(())
}

#[test]
fn fleet_verify_counts_an_uptime_pass_the_agent_observed() -> TestResult {
    use std::os::unix::fs::PermissionsExt;

    let fleet = Fleet::new()?;
    let agent_dir = tempfile::Builder::new().prefix("o").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let fleet = Fleet {
        base: RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..fleet.base },
        workspace: fleet.workspace,
    };
    let alpha = fleet.project("alpha")?;
    let agent = FixtureAgent::start(&fleet.base)?;
    let result = (|| -> TestResult<(serde_json::Value, String)> {
        // The agent takes policy snapshots only while the vault is unlocked.
        FixtureAgent::unlock(&alpha)?;
        add_service_policy(&fleet, &alpha)?;
        verify_service(&fleet.base)
    })();
    agent.stop()?;
    let (verify, out) = result?;
    let result = &verify["results"][0];
    assert_eq!(result["status"], "passed", "{out}");
    assert_eq!(result["counted"], true, "{out}");
    assert_eq!(fleet.state("alpha")?, "ready_to_archive");
    Ok(())
}
