//! Fleet and archiving commands cost at most one daemon user verification,
//! on an agent that requires one for every grant, as the installed daemon does.
#![cfg(unix)]

use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::time::Duration;

use super::agent_fixture::{FixtureAgent, RefusingKeyStore};
use super::fleet_batch::{Fleet, ScriptedReader, audit_rows, cli, cli_result, ready_project};
use super::policy_profile_project::MultiProjectTestKeyStore;
#[allow(unused_imports)]
use super::*;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

/// Counts verifications, and can decline them or take a while to answer.
#[derive(Default)]
struct CountingVerifier {
    calls: AtomicUsize,
    decline: AtomicBool,
    delay: Mutex<Duration>,
}

impl CountingVerifier {
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }

    fn reset(&self) {
        self.calls.store(0, Ordering::SeqCst);
    }
}

impl locket_platform::LocalUserVerifier for CountingVerifier {
    fn verify_user(
        &self,
        request: &locket_platform::LocalUserVerificationRequest,
    ) -> Result<locket_platform::LocalUserVerification, PlatformError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let delay = *self.delay.lock().map_err(|_| PlatformError::MemoryPoisoned)?;
        std::thread::sleep(delay);
        if self.decline.load(Ordering::SeqCst) {
            return Err(PlatformError::LocalUserVerificationFailed);
        }
        locket_platform::MemoryLocalUserVerifier::allowing().verify_user(request)
    }
}

/// A fleet whose agent requires a fresh verification for every grant.
struct Enforced {
    fleet: Fleet,
    agent: Option<FixtureAgent>,
    verifier: Arc<CountingVerifier>,
    _agent_dir: tempfile::TempDir,
}

impl Enforced {
    /// Keys read silently, like a `root:local-v1` item whose ACL trusts the CLI.
    fn new() -> TestResult<Self> {
        Self::with_keys(Arc::new(MultiProjectTestKeyStore::default()))
    }

    fn with_keys(keys: Arc<dyn MasterKeyStore + Send + Sync>) -> TestResult<Self> {
        use std::os::unix::fs::PermissionsExt;

        let workspace = tempdir()?;
        let agent_dir = tempfile::Builder::new().prefix("g").rand_bytes(4).tempdir()?;
        fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
        let base = RuntimeContext {
            agent_data_dir: Some(agent_dir.path().into()),
            ..test_context_with_key_store(&workspace, keys)
        };
        let fleet = Fleet { workspace, base };
        let verifier = Arc::new(CountingVerifier::default());
        let agent_verifier = verifier.clone();
        let agent = FixtureAgent::start_with(&fleet.base, move |state| {
            state.with_user_verifier(agent_verifier).with_daemon_user_verification(true)
        })?;
        Ok(Self { fleet, agent: Some(agent), verifier, _agent_dir: agent_dir })
    }

    /// Unlocks each project in the agent (one verification each), then
    /// starts counting from zero.
    fn unlock(&self, projects: &[&RuntimeContext]) -> TestResult {
        for project in projects {
            FixtureAgent::unlock(project)?;
        }
        self.verifier.reset();
        Ok(())
    }

    /// Grants the agent still holds once a command has finished.
    fn live_grants(&self) -> TestResult<usize> {
        self.agent.as_ref().ok_or("agent stopped")?.live_grant_count()
    }

    fn grant_rows(&self) -> TestResult<Vec<serde_json::Value>> {
        Ok(audit_rows(&self.fleet.base, "AGENT_GRANT")?.into_iter().map(|(_, row)| row).collect())
    }
}

impl Drop for Enforced {
    fn drop(&mut self) {
        if let Some(agent) = self.agent.take() {
            let _ignored = agent.stop();
        }
    }
}

/// A project with a ready dev `.env` and a prod `.env.production` already imported.
fn project_with_prod_file(fleet: &Fleet, name: &str) -> TestResult<RuntimeContext> {
    let ctx = fleet.project(name)?;
    cli(&ctx, &["profile", "create", "prod"])?;
    fs::write(ctx.cwd.join(".env.production"), format!("PROD_TOKEN={name}-prod-value\n"))?;
    cli(&ctx, &["import", ".env.production", "--profile", "prod", "--keep"])?;
    Ok(ctx)
}

fn archive_root_arg(fleet: &Fleet) -> TestResult<String> {
    Ok(fleet.root().join("archive").to_str().ok_or("archive path")?.to_owned())
}

#[test]
fn archive_fleet_over_two_projects_and_four_files_verifies_once() -> TestResult {
    let enforced = Enforced::new()?;
    let fleet = &enforced.fleet;
    let alpha = project_with_prod_file(fleet, "alpha")?;
    let beta = project_with_prod_file(fleet, "beta")?;
    enforced.unlock(&[&alpha, &beta])?;

    let reader = ScriptedReader::new(&["archive 4 files"], true);
    let root = archive_root_arg(fleet)?;
    let (code, out) = cli(
        &fleet.with_reader(&reader),
        &[
            "archive",
            "--fleet",
            "--archive-root",
            &root,
            "--without-verify",
            "alpha",
            "--without-verify",
            "beta",
        ],
    )?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("archived: 4, skipped: 0, failed: 0"), "{out}");
    assert_eq!(enforced.verifier.calls(), 1, "one approval for the whole fleet: {out}");
    for ctx in [&alpha, &beta] {
        assert!(!ctx.cwd.join(".env").exists());
        assert!(!ctx.cwd.join(".env.production").exists());
    }
    // Each archive writes a PENDING row and its SUCCESS row.
    let archives = audit_rows(&fleet.base, "ENV_ARCHIVE")?;
    assert_eq!(archives.len(), 8, "{archives:?}");
    assert_eq!(archives.iter().filter(|(status, _)| status == "SUCCESS").count(), 4);
    // Two grants per file: the import, and the archive row with its rollback.
    let grants = enforced.grant_rows()?;
    assert_eq!(grants.len(), 8, "{grants:?}");
    assert!(grants.iter().all(|row| row["batch_size"] == 8), "{grants:?}");
    assert_eq!(enforced.live_grants()?, 0, "the batch must not outlive the command");
    Ok(())
}

#[test]
fn fleet_verify_over_three_runs_verifies_once() -> TestResult {
    let enforced = Enforced::new()?;
    let fleet = &enforced.fleet;
    let projects = ["alpha", "beta", "gamma"]
        .into_iter()
        .map(|name| ready_project(fleet, name))
        .collect::<TestResult<Vec<_>>>()?;
    enforced.unlock(&projects.iter().collect::<Vec<_>>())?;

    let (code, out) = cli(&fleet.base, &["fleet", "verify", "--json"])?;
    assert_eq!(code, 0, "{out}");
    assert_eq!(enforced.verifier.calls(), 1, "one approval for every run: {out}");
    assert_eq!(audit_rows(&fleet.base, "RUN_POLICY")?.len(), 3);
    for name in ["alpha", "beta", "gamma"] {
        assert_eq!(fleet.state(name)?, "ready_to_archive");
    }
    assert_eq!(enforced.live_grants()?, 0, "the batch must not outlive the command");
    Ok(())
}

#[test]
fn import_archive_if_matching_verifies_once() -> TestResult {
    let enforced = Enforced::new()?;
    let alpha = enforced.fleet.project("alpha")?;
    enforced.unlock(&[&alpha])?;

    let args = ["import", ".env", "--archive", "backups", "--archive-if-matching"];
    let (code, out) = cli(&alpha, &args)?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("delete_env: archived"), "{out}");
    assert!(!alpha.cwd.join(".env").exists());
    assert_eq!(enforced.verifier.calls(), 1, "{out}");
    assert_eq!(enforced.grant_rows()?.len(), 2);
    assert_eq!(enforced.live_grants()?, 0, "the batch must not outlive the command");
    Ok(())
}

#[test]
fn an_archiving_import_that_adds_the_first_policy_secret_verifies_once() -> TestResult {
    let enforced = Enforced::new()?;
    let alpha = enforced.fleet.project("alpha")?;
    // The verification policy reads `NEW_KEY`, which the vault does not hold
    // yet: the import below adds it before the policy runs.
    fs::write(alpha.cwd.join("check.sh"), "test -n \"$NEW_KEY\"\n")?;
    cli(&alpha, &["policy", "add", "test", "--", "make", "test"])?;
    cli(&alpha, &["policy", "allow", "test", "NEW_KEY"])?;
    fs::write(alpha.cwd.join(".env"), "API_KEY=alpha-fixture-value\nNEW_KEY=new-fixture-value\n")?;
    enforced.unlock(&[&alpha])?;

    let args = [
        "import",
        ".env",
        "--archive",
        "backups",
        "--archive-if-matching",
        "--verify-policy",
        "test",
    ];
    let (code, out) = cli(&alpha, &args)?;
    assert_eq!(code, 0, "{out}");
    assert!(!alpha.cwd.join(".env").exists(), "{out}");
    assert_eq!(audit_rows(&alpha, "RUN_POLICY")?.len(), 1, "{out}");
    assert_eq!(enforced.verifier.calls(), 1, "the verification run's grant was planned: {out}");
    assert_eq!(enforced.live_grants()?, 0, "the batch must not outlive the command");
    Ok(())
}

#[test]
fn archive_fleet_refuses_an_agent_of_another_version_before_the_confirmation() -> TestResult {
    use super::agent_fixture::{OLD_AGENT_VERSION, RESTART_HINT, ScriptedAgent};
    use std::os::unix::fs::PermissionsExt;

    let fleet = Fleet::new()?;
    let alpha = fleet.project("alpha")?;
    let agent_dir = tempfile::Builder::new().prefix("g").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let fleet = Fleet {
        base: RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..fleet.base },
        workspace: fleet.workspace,
    };
    let agent = ScriptedAgent::status_then(
        &fleet.base,
        serde_json::json!({"agent_version": OLD_AGENT_VERSION, "lock_state": "locked"}),
        locket_agent::ResponseEnvelope::Error(locket_agent::ErrorEnvelope::new(
            "x",
            "ProtocolError",
            "unknown agent method",
            false,
        )),
    )?;

    let reader = ScriptedReader::new(&["archive 1 file"], true);
    let root = archive_root_arg(&fleet)?;
    let args = ["archive", "--fleet", "--archive-root", &root, "--without-verify", "alpha"];
    let (result, out) = cli_result(&fleet.with_reader(&reader), &args)?;
    let error = result.err().ok_or("older agent was accepted")?;
    assert!(error.contains(RESTART_HINT), "{error}\n{out}");
    assert!(error.contains(OLD_AGENT_VERSION), "{error}");
    assert_eq!(reader.prompts(), Vec::<String>::new(), "asked before refusing: {out}");
    assert!(agent.only_status_requests(), "{:?}", agent.methods());
    assert!(alpha.cwd.join(".env").exists(), "{out}");
    Ok(())
}

#[test]
fn a_malformed_file_asks_for_no_grant() -> TestResult {
    let enforced = Enforced::new()?;
    let alpha = enforced.fleet.project("alpha")?;
    enforced.unlock(&[&alpha])?;
    fs::write(alpha.cwd.join(".env"), "API_KEY='unterminated\n")?;
    let args = ["import", ".env", "--archive", "backups", "--archive-if-matching"];
    let (_, out) = cli_result(&alpha, &args)?;
    assert_eq!(enforced.verifier.calls(), 0, "{out}");
    assert!(alpha.cwd.join(".env").exists(), "{out}");
    Ok(())
}

#[test]
fn a_declined_approval_archives_and_runs_nothing() -> TestResult {
    let enforced = Enforced::new()?;
    let fleet = &enforced.fleet;
    let alpha = ready_project(fleet, "alpha")?;
    let beta = ready_project(fleet, "beta")?;
    enforced.unlock(&[&alpha, &beta])?;
    enforced.verifier.decline.store(true, Ordering::SeqCst);

    let (result, out) = cli_result(&fleet.base, &["fleet", "verify"])?;
    assert!(result.is_err(), "{out}");
    assert_eq!(enforced.verifier.calls(), 1);
    assert_eq!(audit_rows(&fleet.base, "RUN_POLICY")?.len(), 0, "nothing may run: {out}");

    let reader = ScriptedReader::new(&["archive 2 files"], true);
    let root = archive_root_arg(fleet)?;
    let args = [
        "archive",
        "--fleet",
        "--archive-root",
        root.as_str(),
        "--without-verify",
        "alpha",
        "--without-verify",
        "beta",
    ];
    let (result, out) = cli_result(&fleet.with_reader(&reader), &args)?;
    assert!(result.is_err(), "{out}");
    assert!(out.contains("nothing was moved"), "{out}");
    assert_eq!(enforced.verifier.calls(), 2);
    assert!(alpha.cwd.join(".env").exists() && beta.cwd.join(".env").exists());
    assert_eq!(audit_rows(&fleet.base, "ENV_ARCHIVE")?.len(), 0);
    assert_eq!(enforced.grant_rows()?.len(), 0, "a declined batch issues no grant");

    let (result, out) =
        cli_result(&alpha, &["import", ".env", "--archive", "backups", "--archive-if-matching"])?;
    assert!(result.is_err(), "{out}");
    assert!(alpha.cwd.join(".env").exists());
    assert_eq!(audit_rows(&fleet.base, "ENV_ARCHIVE")?.len(), 0);
    assert_eq!(enforced.live_grants()?, 0);
    Ok(())
}

#[test]
fn a_slow_approval_outlasts_the_short_rpc_deadline() -> TestResult {
    let enforced = Enforced::new()?;
    let alpha = enforced.fleet.project("alpha")?;
    enforced.unlock(&[&alpha])?;
    // Scaled: answering takes longer than the deadline every other call gets.
    *enforced.verifier.delay.lock().map_err(|_| "poisoned")? = Duration::from_secs(5);
    crate::commands::exec::run::DEFAULT_RPC_DEADLINE.with(|deadline| {
        deadline.set(Duration::from_secs(3));
    });
    let result =
        cli_result(&alpha, &["import", ".env", "--archive", "backups", "--archive-if-matching"]);
    crate::commands::exec::run::DEFAULT_RPC_DEADLINE.with(|deadline| {
        deadline.set(Duration::from_secs(15));
    });
    let (result, out) = result?;
    assert_eq!(result, Ok(0), "{out}");
    assert!(!alpha.cwd.join(".env").exists(), "{out}");
    assert_eq!(enforced.verifier.calls(), 1);
    Ok(())
}

#[test]
fn verification_rpcs_wait_past_the_verifier_deadline() {
    use crate::commands::exec::run::{USER_VERIFICATION_RPC_DEADLINE, agent_rpc_deadline};
    use locket_agent::AgentMethod;

    assert!(USER_VERIFICATION_RPC_DEADLINE >= Duration::from_secs(150));
    for method in [
        AgentMethod::Unlock,
        AgentMethod::UnlockBatch,
        AgentMethod::RequestGrant,
        AgentMethod::RequestGrantBatch,
    ] {
        assert_eq!(agent_rpc_deadline(method), USER_VERIFICATION_RPC_DEADLINE, "{method:?}");
    }
    for method in [AgentMethod::Status, AgentMethod::ImportDotenv, AgentMethod::RevokeGrant] {
        assert_eq!(agent_rpc_deadline(method), Duration::from_secs(15), "{method:?}");
    }
}

#[test]
fn migrate_fleet_asks_once_per_approving_step() -> TestResult {
    let enforced = Enforced::new()?;
    let fleet = &enforced.fleet;
    fleet.project("alpha")?;
    fleet.project("beta")?;
    enforced.verifier.reset();

    let reader = ScriptedReader::new(&["", "approve 4 policies", "archive 2 files"], true);
    let root = archive_root_arg(fleet)?;
    let (code, out) =
        cli_result(&fleet.with_reader(&reader), &["migrate", "--fleet", "--archive-root", &root])?;
    assert_eq!(code, Ok(0), "{out}");
    assert!(out.contains("migrate_fleet: completed"), "{out}");
    assert_eq!(fleet.state("alpha")?, "archived", "{out}");
    assert_eq!(fleet.state("beta")?, "archived", "{out}");
    // `unlock --all`, the `fleet verify` batch, and the `archive --fleet`
    // batch. `policy setup --fleet` reads its audit keys silently.
    assert_eq!(enforced.verifier.calls(), 3, "{out}");
    Ok(())
}

/// `context` as a new process: no master key cached by earlier commands.
fn fresh(context: &RuntimeContext) -> RuntimeContext {
    RuntimeContext {
        master_key_cache: crate::runtime::context::MasterKeyCache::new(),
        ..context.clone()
    }
}

/// `AGENT_GRANT` rows for `action`.
fn grant_rows(enforced: &Enforced, action: &str) -> TestResult<usize> {
    Ok(enforced.grant_rows()?.iter().filter(|row| row["grant_actions"] == json!([action])).count())
}

/// An enforcing agent over keys that refuse silent reads, as a vault whose
/// Keychain item would show a dialog. Call `start_requiring_interaction`
/// after unlocking.
fn enforced_requiring_interaction() -> TestResult<(Enforced, Arc<RefusingKeyStore>)> {
    let keys = Arc::new(RefusingKeyStore::default());
    Ok((Enforced::with_keys(keys.clone())?, keys))
}

#[test]
fn silently_readable_keys_run_and_approve_locally_without_verifying() -> TestResult {
    let enforced = Enforced::new()?;
    let fleet = &enforced.fleet;
    let alpha = fleet.project("alpha")?;
    let beta = fleet.project("beta")?;
    enforced.unlock(&[&alpha, &beta])?;

    let reader = ScriptedReader::new(&["", "approve 4 policies"], true);
    let (code, out) = cli(&fresh(&fleet.with_reader(&reader)), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    assert_eq!(fleet.state("alpha")?, "staged");
    let (code, out) = cli(&fresh(&alpha), &["policy", "add", "check", "--", "make", "test"])?;
    assert_eq!(code, 0, "{out}");
    cli(&fresh(&alpha), &["policy", "allow", "check", "API_KEY"])?;
    let (code, out) = cli(&fresh(&alpha), &["run", "check"])?;
    assert_eq!(code, 0, "{out}");
    assert_eq!(enforced.verifier.calls(), 0, "silent keys need no verification");
    assert_eq!(grant_rows(&enforced, "ApplyPolicy")?, 0);
    assert_eq!(grant_rows(&enforced, "ResolveReference")?, 0);
    assert_eq!(audit_rows(&fleet.base, "RESOLVE_REFERENCE")?.len(), 0);
    Ok(())
}

#[test]
fn keys_requiring_interaction_cost_one_verification_and_no_dialog() -> TestResult {
    let (enforced, keys) = enforced_requiring_interaction()?;
    let fleet = &enforced.fleet;
    let alpha = fleet.project("alpha")?;
    let beta = fleet.project("beta")?;
    enforced.unlock(&[&alpha, &beta])?;
    keys.start_requiring_interaction();

    // One approval batch for both projects.
    let reader = ScriptedReader::new(&["", "approve 4 policies"], true);
    let (code, out) = cli(&fresh(&fleet.with_reader(&reader)), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    assert_eq!(fleet.state("alpha")?, "staged");
    assert_eq!(fleet.state("beta")?, "staged");
    assert_eq!(enforced.verifier.calls(), 1, "{out}");

    // A single approval, then a run that delivers `API_KEY`: one each.
    enforced.verifier.reset();
    cli(&fresh(&alpha), &["policy", "add", "check", "--", "make", "test"])?;
    assert_eq!(enforced.verifier.calls(), 1, "the ApplyPolicy grant verifies once");
    enforced.verifier.reset();
    cli(&fresh(&alpha), &["policy", "allow", "check", "API_KEY"])?;
    enforced.verifier.reset();
    let (code, out) = cli(&fresh(&alpha), &["run", "check"])?;
    assert_eq!(code, 0, "{out}");
    // The `ResolveReference` grant verifies once; `RunPolicy` never does.
    assert_eq!(enforced.verifier.calls(), 1, "{out}");
    assert_eq!(audit_rows(&fleet.base, "RESOLVE_REFERENCE")?.len(), 1);
    assert_eq!(keys.prompted_loads(), 0, "no Keychain dialog");
    assert_eq!(enforced.live_grants()?, 0);

    // A declined verification approves nothing and writes no locket.toml.
    let gamma = fleet.project("gamma")?;
    enforced.unlock(&[&gamma])?;
    keys.start_requiring_interaction();
    let before = fs::read(gamma.cwd.join("locket.toml"))?;
    enforced.verifier.decline.store(true, Ordering::SeqCst);
    let reader = ScriptedReader::new(&["", "approve 2 policies"], true);
    let (result, out) =
        cli_result(&fresh(&fleet.with_reader(&reader)), &["policy", "setup", "--fleet"])?;
    assert!(result.is_err(), "{out}");
    assert!(out.contains("nothing was written"), "{out}");
    assert_eq!(fs::read(gamma.cwd.join("locket.toml"))?, before);
    assert_eq!(fleet.state("gamma")?, "needs_policy");
    assert_eq!(keys.prompted_loads(), 0, "no Keychain dialog");
    Ok(())
}

#[test]
fn parity_project_files_over_two_profiles_verifies_once() -> TestResult {
    let enforced = Enforced::new()?;
    let fleet = &enforced.fleet;
    let alpha = project_with_prod_file(fleet, "alpha")?;
    enforced.unlock(&[&alpha])?;

    let (code, out) = cli(&alpha, &["parity", "--project-files", "--json"])?;
    assert_eq!(code, 0, "{out}");
    let report: serde_json::Value = serde_json::from_str(&out)?;
    assert_eq!(report["route"], "agent", "{report}");
    let compared = report["files"]
        .as_array()
        .ok_or("files")?
        .iter()
        .filter(|file| file["status"] == "compared")
        .count();
    assert_eq!(compared, 2, "{report}");
    assert_eq!(enforced.verifier.calls(), 1, "one approval for every file: {out}");
    assert_eq!(enforced.live_grants()?, 0, "every comparison grant is spent or revoked");
    Ok(())
}

#[test]
fn reapprovals_and_never_approved_policies_share_one_verification() -> TestResult {
    use super::policy_digest_reapproval::approve_under_earlier_digest;

    let (enforced, keys) = enforced_requiring_interaction()?;
    let fleet = &enforced.fleet;
    let alpha = fleet.project("alpha")?;
    let beta = fleet.project("beta")?;
    enforced.unlock(&[&alpha, &beta])?;
    // Approved while keys still read silently, then made pending: `alpha`
    // only by the digest revision, `beta` as if the store were rebuilt.
    let reader = ScriptedReader::new(&["", "approve 4 policies"], true);
    let (code, out) = cli(&fresh(&fleet.with_reader(&reader)), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    approve_under_earlier_digest(&alpha)?;
    let beta_id = crate::require_project(&beta)?.config.project_id.to_string();
    locket_store::Store::open(&fleet.base.store_path)?
        .connection()
        .execute("DELETE FROM command_policies WHERE project_id = ?1", [&beta_id])?;
    assert_eq!(fleet.state("alpha")?, "pending_approval");
    assert_eq!(fleet.state("beta")?, "pending_approval");
    enforced.unlock(&[&alpha, &beta])?;
    keys.start_requiring_interaction();

    let reader = ScriptedReader::new(&["", "approve 4 policies"], true);
    let (code, out) = cli(&fresh(&fleet.with_reader(&reader)), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("re-approved: alpha (dev, test)"), "{out}");
    assert!(out.contains("approved: beta (dev, test) (never approved)"), "{out}");
    assert_eq!(enforced.verifier.calls(), 1, "one approval for both projects: {out}");
    assert_eq!(keys.prompted_loads(), 0, "no Keychain dialog");
    assert_eq!(grant_rows(&enforced, "ApplyPolicy")?, 2);
    assert_eq!(fleet.state("alpha")?, "staged");
    assert_eq!(fleet.state("beta")?, "staged");
    assert_eq!(enforced.live_grants()?, 0, "the batch must not outlive the command");
    Ok(())
}

/// `fleet verify` run as from a terminal (`interactive`) or not, answering
/// the unlock offer with `answers`.
fn verify_with(
    enforced: &Enforced,
    answers: &[&str],
    interactive: bool,
    extra: &[&str],
) -> TestResult<(Result<u8, String>, String, Vec<String>)> {
    let reader = ScriptedReader::new(answers, interactive);
    let args: Vec<&str> = ["fleet", "verify"].into_iter().chain(extra.iter().copied()).collect();
    let (result, out) = cli_result(&enforced.fleet.with_reader(&reader), &args)?;
    Ok((result, out, reader.prompts()))
}

/// Two staged projects the agent does not hold, and a third (not staged,
/// so not verified) project.
fn locked_fleet(enforced: &Enforced) -> TestResult<Vec<RuntimeContext>> {
    let fleet = &enforced.fleet;
    Ok(vec![ready_project(fleet, "alpha")?, ready_project(fleet, "beta")?, fleet.project("gamma")?])
}

fn project_id(context: &RuntimeContext) -> TestResult<String> {
    Ok(crate::require_project(context)?.config.project_id.as_str().to_owned())
}

#[test]
fn fleet_verify_without_a_terminal_explains_the_lock_and_unlocks_nothing() -> TestResult {
    let enforced = Enforced::new()?;
    locked_fleet(&enforced)?;
    for (interactive, extra) in [(false, &[][..]), (true, &["--json"][..])] {
        let (result, out, prompts) = verify_with(&enforced, &["y"], interactive, extra)?;
        let error = result.err().ok_or_else(|| format!("verify passed: {out}"))?;
        assert!(error.contains("the vaults are locked in the agent"), "{error}");
        assert!(
            error.contains(
                "fleet verify needs the vaults unlocked in the agent so it can observe runs and deliver values; run `locket unlock --all`"
            ),
            "{error}"
        );
        assert!(prompts.is_empty(), "offered an unlock: {prompts:?} {out}");
    }
    assert_eq!(audit_rows(&enforced.fleet.base, "UNLOCK")?.len(), 0, "an unlock was sent");
    assert_eq!(enforced.verifier.calls(), 0);
    assert_eq!(audit_rows(&enforced.fleet.base, "RUN_POLICY")?.len(), 0);
    Ok(())
}

#[test]
fn fleet_verify_names_the_ttl_expiry_the_agent_recorded() -> TestResult {
    let enforced = Enforced::new()?;
    let projects = locked_fleet(&enforced)?;
    enforced.unlock(&[&projects[0], &projects[1]])?;
    enforced.agent.as_ref().ok_or("agent")?.expire_all_unlocks()?;
    // The two vaults may unlock in different seconds; the message names the
    // most recent lock, so expect the later of the two records.
    let mut last_locks = Vec::new();
    for project in &projects[..2] {
        let snapshot = crate::commands::agent::request_project_status_snapshot(
            &crate::agent_socket_path(project),
            &project_id(project)?,
        )?;
        let last_lock = snapshot["last_lock"].clone();
        assert_eq!(last_lock["source"], "ttl_expired", "{snapshot}");
        last_locks.push(last_lock);
    }
    let last_lock = last_locks
        .iter()
        .max_by_key(|record| record["locked_at_unix"].as_i64().unwrap_or(i64::MIN))
        .ok_or("last_lock")?;
    let label = crate::commands::agent::local_time_label;
    let expired_at = label(last_lock["locked_at_unix"].as_i64().ok_or("locked_at")?);
    let unlocked_at = label(last_lock["unlocked_at_unix"].as_i64().ok_or("unlocked_at")?);

    let (result, out, _) = verify_with(&enforced, &[], false, &[])?;
    let error = result.err().ok_or_else(|| format!("verify passed: {out}"))?;
    assert!(
        error.starts_with(&format!(
            "the agent unlock expired at {expired_at} (unlocked at {unlocked_at} with --ttl 120); fleet verify needs"
        )),
        "{error}"
    );
    Ok(())
}

#[test]
fn fleet_verify_at_a_terminal_unlocks_exactly_the_needed_projects_in_one_batch() -> TestResult {
    let enforced = Enforced::new()?;
    let projects = locked_fleet(&enforced)?;
    let (result, out, prompts) = verify_with(&enforced, &["y"], true, &[])?;
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("Unlock the 2 projects verify needs now? [y/N] "), "{out}");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert!(out.contains("unlocked: 2"), "{out}");
    assert!(out.contains("unlocked_until: "), "{out}");

    let unlocks = audit_rows(&enforced.fleet.base, "UNLOCK")?;
    assert_eq!(unlocks.len(), 2, "{unlocks:?}");
    assert!(unlocks.iter().all(|(_, row)| row["batch_size"] == 2), "one batch: {unlocks:?}");
    let agent = enforced.agent.as_ref().ok_or("agent")?;
    assert!(agent.is_unlocked(&project_id(&projects[0])?)?);
    assert!(agent.is_unlocked(&project_id(&projects[1])?)?);
    assert!(!agent.is_unlocked(&project_id(&projects[2])?)?, "an unneeded vault was unlocked");
    // The runs then proceed and count.
    assert_eq!(audit_rows(&enforced.fleet.base, "RUN_POLICY")?.len(), 2, "{out}");
    for name in ["alpha", "beta"] {
        assert_eq!(enforced.fleet.state(name)?, "ready_to_archive", "{out}");
    }
    Ok(())
}

#[test]
fn fleet_verify_at_a_terminal_declined_unlocks_and_runs_nothing() -> TestResult {
    let enforced = Enforced::new()?;
    locked_fleet(&enforced)?;
    let (result, out, prompts) = verify_with(&enforced, &["n"], true, &[])?;
    let error = result.err().ok_or_else(|| format!("verify passed: {out}"))?;
    assert!(error.contains("run `locket unlock --all`"), "{error}");
    assert_eq!(prompts.len(), 1, "{prompts:?}");
    assert_eq!(audit_rows(&enforced.fleet.base, "UNLOCK")?.len(), 0);
    assert_eq!(enforced.verifier.calls(), 0);
    assert_eq!(audit_rows(&enforced.fleet.base, "RUN_POLICY")?.len(), 0);
    Ok(())
}

#[test]
fn import_verify_policy_without_a_terminal_explains_the_lock_and_unlocks_nothing() -> TestResult {
    let enforced = Enforced::new()?;
    let alpha = enforced.fleet.project("alpha")?;
    cli(&alpha, &["policy", "add", "test", "--", "make", "test"])?;
    cli(&alpha, &["policy", "allow", "test", "API_KEY"])?;
    fs::write(alpha.cwd.join(".env"), "FRESH_KEY=fresh-fixture-value\n")?;
    let reader = ScriptedReader::new(&["y"], false);
    let context = RuntimeContext { confirmation_reader: reader.clone(), ..alpha.clone() };
    let args = ["import", ".env", "--archive", "backups", "--verify-policy", "test"];
    let (result, out) = cli_result(&context, &args)?;
    let failure = format!("{result:?}\n{out}");
    assert!(failure.contains("the vaults are locked in the agent"), "{failure}");
    assert!(failure.contains("run `locket unlock --project alpha`"), "{failure}");
    assert!(result.is_err() || result.is_ok_and(|code| code != 0), "{failure}");
    assert_eq!(reader.prompts(), Vec::<String>::new());
    assert!(alpha.cwd.join(".env").exists(), "an unverified file was archived: {out}");
    assert_eq!(audit_rows(&alpha, "UNLOCK")?.len(), 0);
    assert_eq!(
        audit_rows(&alpha, "RUN_POLICY")?.iter().filter(|(status, _)| status == "SUCCESS").count(),
        0
    );
    Ok(())
}

#[test]
fn import_verify_policy_at_a_terminal_offers_one_unlock_before_writing() -> TestResult {
    let enforced = Enforced::new()?;
    let alpha = enforced.fleet.project("alpha")?;
    cli(&alpha, &["policy", "add", "test", "--", "make", "test"])?;
    cli(&alpha, &["policy", "allow", "test", "API_KEY"])?;
    let reader = ScriptedReader::new(&["y"], true);
    let context = RuntimeContext { confirmation_reader: reader.clone(), ..alpha.clone() };
    let args = [
        "import",
        ".env",
        "--archive",
        "backups",
        "--archive-if-matching",
        "--verify-policy",
        "test",
    ];
    let (result, out) = cli_result(&context, &args)?;
    assert_eq!(result, Ok(0), "{out}");
    assert!(out.contains("Unlock the 1 project the verification run needs now? [y/N] "), "{out}");
    assert_eq!(reader.prompts().len(), 1);
    assert_eq!(audit_rows(&alpha, "UNLOCK")?.len(), 1);
    assert!(!alpha.cwd.join(".env").exists(), "verified file should be archived: {out}");
    Ok(())
}
