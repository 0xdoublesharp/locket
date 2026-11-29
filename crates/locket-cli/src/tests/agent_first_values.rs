//! Agent-first value delivery and policy approval.
//!
//! A run or approval first tries its local keys with keychain prompts
//! disabled. When they load silently it decrypts and approves locally, at no
//! prompt. When a key would need a dialog and the agent holds the vault
//! unlocked, the run takes every value, `@shared` ones included, from the
//! agent, and approval writes its index rows and `POLICY_UPDATE` audit
//! through the agent, so no keychain dialog shows. Without an agent, both
//! keep the local path.
#![cfg(unix)]
#[allow(unused_imports)]
use super::*;

use super::agent_fixture::{FixtureAgent, RefusingKeyStore};
use super::fleet_batch::{Fleet, ScriptedReader, audit_rows, cli, cli_result};

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;

const API_VALUE: &str = "agent-first-run-value";
const SHARED_VALUE: &str = "agent-first-shared-value";

struct Fixture {
    project: tempfile::TempDir,
    _agent_dir: tempfile::TempDir,
    keys: Arc<RefusingKeyStore>,
    /// No agent: values are decrypted locally.
    local: RuntimeContext,
    /// Talks to the fixture agent.
    agent: RuntimeContext,
}

/// A project with an imported `API_KEY`, and contexts with and without an agent.
fn fixture() -> TestResult<Fixture> {
    use std::os::unix::fs::PermissionsExt;

    let project = tempdir()?;
    let keys = Arc::new(RefusingKeyStore::default());
    let local = test_context_with_key_store(&project, keys.clone());
    cli(&local, &["init", "--name", "app", "--profile", "dev", "--no-device", "--no-passkey"])?;
    fs::write(project.path().join(".env"), format!("API_KEY={API_VALUE}\n"))?;
    cli(&local, &["import", ".env", "--keep"])?;
    let agent_dir = tempfile::Builder::new().prefix("v").rand_bytes(4).tempdir()?;
    fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
    let agent = RuntimeContext { agent_data_dir: Some(agent_dir.path().into()), ..local.clone() };
    Ok(Fixture { project, _agent_dir: agent_dir, keys, local, agent })
}

/// `context` as a new process: no master key cached by earlier commands.
fn fresh(context: &RuntimeContext) -> RuntimeContext {
    RuntimeContext {
        master_key_cache: crate::runtime::context::MasterKeyCache::new(),
        ..context.clone()
    }
}

/// A script that writes each of `names` from its environment to `<name>.out`.
fn dump_script(dir: &Path, names: &[&str]) -> String {
    names
        .iter()
        .map(|name| {
            format!("printf %s \"${name}\" > '{}'", dir.join(format!("{name}.out")).display())
        })
        .collect::<Vec<_>>()
        .join("; ")
}

fn dumped(dir: &Path, name: &str) -> TestResult<String> {
    Ok(fs::read_to_string(dir.join(format!("{name}.out")))?)
}

/// Appends a `[commands.<name>]` table to the project's `locket.toml`.
fn append_policy(dir: &Path, name: &str, script: &str, extra: &str) -> TestResult {
    let argv = toml::Value::try_from(vec!["/bin/sh", "-c", script])?;
    let path = dir.join("locket.toml");
    let source = fs::read_to_string(&path)?;
    fs::write(&path, format!("{source}\n[commands.{name}]\nargv={argv}\n{extra}\n"))?;
    Ok(())
}

/// `POLICY_UPDATE` rows of approvals, without the agent's snapshot rows.
fn policy_update_rows(context: &RuntimeContext) -> TestResult<Vec<serde_json::Value>> {
    Ok(audit_rows(context, "POLICY_UPDATE")?
        .into_iter()
        .map(|(_, row)| row)
        .filter(|row| row["operation"] != "snapshot")
        .collect())
}

fn policy_index_names(context: &RuntimeContext) -> TestResult<Vec<String>> {
    let store = locket_store::Store::open(&context.store_path)?;
    let mut statement =
        store.connection().prepare("SELECT name FROM command_policies ORDER BY name")?;
    let names = statement.query_map([], |row| row.get(0))?.collect::<Result<Vec<_>, _>>()?;
    Ok(names)
}

#[test]
fn agent_unlocked_run_takes_values_from_the_agent_without_keychain_reads() -> TestResult {
    let fixture = fixture()?;
    let dir = fixture.project.path();
    let agent = FixtureAgent::start(&fixture.agent)?;
    FixtureAgent::unlock(&fixture.agent)?;
    fixture.keys.start_refusing();

    let flow = || -> TestResult<(u8, String)> {
        // Approval goes through the agent too.
        let script = dump_script(dir, &["API_KEY"]);
        cli(&fresh(&fixture.agent), &["policy", "add", "check", "--", "/bin/sh", "-c", &script])?;
        cli(&fresh(&fixture.agent), &["policy", "require", "check", "API_KEY"])?;
        cli(&fresh(&fixture.agent), &["run", "check"])
    };
    let result = flow();
    let prompted = fixture.keys.prompted_loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    // Each local key is tried silently first; the refused tries show no dialog.
    assert_eq!(prompted, 0, "an agent-unlocked run must show no keychain dialog");
    assert_eq!(dumped(dir, "API_KEY")?, API_VALUE);
    let resolved = audit_rows(&fixture.local, "RESOLVE_REFERENCE")?;
    assert_eq!(resolved.len(), 1, "the agent delivered the value: {resolved:?}");
    assert!(!output.contains(API_VALUE), "{output}");
    Ok(())
}

/// Stores `@shared/GLOBAL_TOKEN` and links it as `LINKED_TOKEN` in `dev`.
fn share_global_token(fixture: &Fixture) -> TestResult<String> {
    let writer = RuntimeContext {
        secret_value_reader: Arc::new(StaticSecretValueReader::new(SHARED_VALUE)),
        ..fixture.local.clone()
    };
    cli(&fixture.local, &["shared", "init"])?;
    cli(&writer, &["shared", "set", "GLOBAL_TOKEN"])?;
    cli(&fixture.local, &["link", "LINKED_TOKEN", "GLOBAL_TOKEN"])?;
    let store = crate::open_store(&fixture.local)?;
    Ok(crate::commands::secrets::links::shared_vault_target(&store)?.0.id)
}

#[test]
fn agent_unlocked_run_takes_shared_values_from_the_agent() -> TestResult {
    let fixture = fixture()?;
    let dir = fixture.project.path();
    let shared_id = share_global_token(&fixture)?;
    let names = ["API_KEY", "LINKED_TOKEN", "GLOBAL_TOKEN"];
    append_policy(
        dir,
        "check",
        &dump_script(dir, &names),
        "required_secrets=['API_KEY','LINKED_TOKEN']\nshared_secrets=['GLOBAL_TOKEN']",
    )?;
    let agent = FixtureAgent::start(&fixture.agent)?;
    FixtureAgent::unlock(&fixture.agent)?;
    FixtureAgent::unlock_vault(&fixture.agent, &shared_id)?;
    fixture.keys.start_refusing();

    let flow = || -> TestResult<(u8, String)> {
        super::approve_test_policy(&fresh(&fixture.agent), "check")?;
        cli(&fresh(&fixture.agent), &["run", "check"])
    };
    let result = flow();
    let prompted = fixture.keys.prompted_loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(prompted, 0, "`@shared` delivery through the agent must show no keychain dialog");
    assert_eq!(dumped(dir, "API_KEY")?, API_VALUE);
    assert_eq!(dumped(dir, "LINKED_TOKEN")?, SHARED_VALUE);
    assert_eq!(dumped(dir, "GLOBAL_TOKEN")?, SHARED_VALUE);
    let resolved = audit_rows(&fixture.local, "RESOLVE_REFERENCE")?;
    assert_eq!(resolved.len(), 3, "{resolved:?}");
    Ok(())
}

#[test]
fn a_locked_global_vault_is_named_before_any_value_is_read() -> TestResult {
    let fixture = fixture()?;
    let dir = fixture.project.path();
    share_global_token(&fixture)?;
    append_policy(
        dir,
        "check",
        &dump_script(dir, &["GLOBAL_TOKEN"]),
        "shared_secrets=['GLOBAL_TOKEN']",
    )?;
    let agent = FixtureAgent::start(&fixture.agent)?;
    FixtureAgent::unlock(&fixture.agent)?;
    super::approve_test_policy(&fixture.agent, "check")?;
    fixture.keys.start_refusing();

    let result = cli_result(&fresh(&fixture.agent), &["run", "check"]);
    let loads = fixture.keys.loads();
    agent.stop()?;
    let (result, output) = result?;
    let error = result.err().ok_or_else(|| format!("ran with @shared locked: {output}"))?;
    assert!(error.contains("locket unlock --shared"), "{error}");
    // No value is read. The one read is the refused run's local `RUN_POLICY`
    // denial row, which the agent does not write yet.
    assert_eq!(loads, 1);
    assert!(!dir.join("GLOBAL_TOKEN.out").exists());
    Ok(())
}

#[test]
fn without_an_agent_run_decrypts_values_locally() -> TestResult {
    let fixture = fixture()?;
    let dir = fixture.project.path();
    append_policy(dir, "check", &dump_script(dir, &["API_KEY"]), "required_secrets=['API_KEY']")?;
    super::approve_test_policy(&fixture.local, "check")?;
    let before = fixture.keys.loads();

    let (code, output) = cli(&fresh(&fixture.local), &["run", "check"])?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(dumped(dir, "API_KEY")?, API_VALUE);
    assert!(fixture.keys.loads() > before, "the local path reads the keychain");
    assert_eq!(audit_rows(&fixture.local, "RESOLVE_REFERENCE")?.len(), 0);
    Ok(())
}

/// A fleet whose keyring refuses and counts reads, with a running agent.
struct AgentFleet {
    fleet: Fleet,
    keys: Arc<RefusingKeyStore>,
    agent: Option<FixtureAgent>,
    _agent_dir: tempfile::TempDir,
}

impl AgentFleet {
    fn new() -> TestResult<Self> {
        use std::os::unix::fs::PermissionsExt;

        let workspace = tempdir()?;
        let keys = Arc::new(RefusingKeyStore::default());
        let agent_dir = tempfile::Builder::new().prefix("a").rand_bytes(4).tempdir()?;
        fs::set_permissions(agent_dir.path(), fs::Permissions::from_mode(0o700))?;
        let base = RuntimeContext {
            agent_data_dir: Some(agent_dir.path().into()),
            ..test_context_with_key_store(&workspace, keys.clone())
        };
        let fleet = Fleet { workspace, base };
        let agent = FixtureAgent::start(&fleet.base)?;
        Ok(Self { fleet, keys, agent: Some(agent), _agent_dir: agent_dir })
    }

    fn reader(&self, answers: &[&str]) -> RuntimeContext {
        fresh(&self.fleet.with_reader(&ScriptedReader::new(answers, true)))
    }

    fn live_grants(&self) -> TestResult<usize> {
        self.agent.as_ref().ok_or("agent stopped")?.live_grant_count()
    }
}

impl Drop for AgentFleet {
    fn drop(&mut self) {
        if let Some(agent) = self.agent.take() {
            let _ignored = agent.stop();
        }
    }
}

#[test]
fn agent_unlocked_policy_setup_fleet_approves_without_keychain_reads() -> TestResult {
    let fleet = AgentFleet::new()?;
    let alpha = fleet.fleet.project("alpha")?;
    let beta = fleet.fleet.project("beta")?;
    FixtureAgent::unlock(&alpha)?;
    FixtureAgent::unlock(&beta)?;
    let before = fs::read(alpha.cwd.join("locket.toml"))?;
    let audited = policy_update_rows(&fleet.fleet.base)?.len();
    fleet.keys.start_refusing();

    // A declined confirmation writes nothing and asks the agent for nothing.
    let declined = fleet.reader(&["", "approve", "yes", "no"]);
    let (result, out) = cli_result(&declined, &["policy", "setup", "--fleet"])?;
    assert!(result.is_err(), "{out}");
    assert!(out.contains("nothing was written"), "{out}");
    assert_eq!(fs::read(alpha.cwd.join("locket.toml"))?, before);
    assert_eq!(policy_index_names(&alpha)?, Vec::<String>::new());
    assert_eq!(policy_update_rows(&fleet.fleet.base)?.len(), audited);
    assert_eq!(fleet.live_grants()?, 0);

    let (code, out) =
        cli(&fleet.reader(&["", "approve 4 policies"]), &["policy", "setup", "--fleet"])?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("approved_policies: 4"), "{out}");
    assert_eq!(fleet.keys.prompted_loads(), 0, "agent approval must show no keychain dialog");
    assert_eq!(fleet.fleet.state("alpha")?, "staged");
    assert_eq!(fleet.fleet.state("beta")?, "staged");
    assert_eq!(policy_index_names(&alpha)?, ["dev", "dev", "test", "test"]);
    let rows = policy_update_rows(&fleet.fleet.base)?;
    assert_eq!(rows.len(), audited + 4, "{rows:?}");
    assert!(rows[audited..].iter().all(|row| row["operation"] == "add"), "{rows:?}");
    assert_eq!(fleet.live_grants()?, 0, "approval grants are revoked");
    // The agent-approved policies are runnable.
    let (code, out) = cli(&fresh(&beta), &["run", "test"])?;
    assert_eq!(code, 0, "{out}");
    assert_eq!(fleet.keys.prompted_loads(), 0);
    Ok(())
}

#[test]
fn agent_unlocked_policy_refresh_all_approves_without_keychain_reads() -> TestResult {
    let fleet = AgentFleet::new()?;
    let alpha = fleet.fleet.project("alpha")?;
    FixtureAgent::unlock(&alpha)?;
    append_policy(&alpha.cwd, "check", "test -n \"$API_KEY\"", "required_secrets=['API_KEY']")?;
    let audited = policy_update_rows(&fleet.fleet.base)?.len();
    fleet.keys.start_refusing();

    let declined = RuntimeContext { cwd: alpha.cwd.clone(), ..fleet.reader(&["no", "no", "no"]) };
    let (result, out) = cli_result(&declined, &["policy", "refresh", "--all"])?;
    assert!(result.is_err(), "{out}");
    assert_eq!(policy_index_names(&alpha)?, Vec::<String>::new());
    assert_eq!(policy_update_rows(&fleet.fleet.base)?.len(), audited);
    assert_eq!(fleet.live_grants()?, 0);

    let confirmed =
        RuntimeContext { cwd: alpha.cwd.clone(), ..fleet.reader(&["approve 1 policy"]) };
    let (code, out) = cli(&confirmed, &["policy", "refresh", "--all"])?;
    assert_eq!(code, 0, "{out}");
    assert!(out.contains("approved_policies: 1"), "{out}");
    assert_eq!(fleet.keys.prompted_loads(), 0, "agent approval must show no keychain dialog");
    assert_eq!(policy_index_names(&alpha)?, ["check"]);
    let rows = policy_update_rows(&fleet.fleet.base)?;
    assert_eq!(rows.len(), audited + 1, "{rows:?}");
    assert_eq!(rows[audited]["operation"], "refresh");
    assert_eq!(rows[audited]["policy"], "check");
    assert_eq!(fleet.live_grants()?, 0);
    let (code, out) = cli(&fresh(&alpha), &["run", "check"])?;
    assert_eq!(code, 0, "{out}");
    assert_eq!(fleet.keys.prompted_loads(), 0);
    Ok(())
}

#[test]
fn agent_approval_refuses_a_source_changed_after_review() -> TestResult {
    let fixture = fixture()?;
    let dir = fixture.project.path();
    append_policy(dir, "check", "true", "")?;
    let agent = FixtureAgent::start(&fixture.agent)?;
    FixtureAgent::unlock(&fixture.agent)?;
    let resolved = crate::require_project(&fixture.agent)?;
    let store = crate::open_store(&fixture.agent)?;
    let profile = store
        .get_profile_by_name(resolved.config.project_id.as_str(), "dev")?
        .ok_or("dev profile")?;
    drop(store);
    let process = locket_platform::current_process_binding()?;
    let binding = locket_agent::GrantBinding::new(process.pid, process.process_start_time);
    let grant: serde_json::Value = crate::commands::exec::run::agent_invoke(
        &fixture.agent,
        locket_agent::AgentMethod::RequestGrant,
        &locket_agent::RequestGrantPayload {
            project_id: resolved.config.project_id.to_string(),
            profile_id: profile.id.clone(),
            policy_name: None,
            action: locket_agent::GrantAction::ApplyPolicy,
            confirm_dangerous: false,
            ttl_seconds: 60,
            binding: binding.clone(),
        },
        "approval grant for test",
    )?;
    let request = |digest: &str| locket_agent::ApproveCommandPoliciesRequest {
        scope: locket_agent::MutationScope {
            store_path: fixture.agent.store_path.clone(),
            project_root: resolved.root.clone(),
            project_id: resolved.config.project_id.to_string(),
            profile_id: profile.id.clone(),
            grant_id: grant["grant_id"].as_str().map(str::to_owned),
            binding: Some(binding.clone()),
            allow_explicit_profile: false,
        },
        operation: locket_agent::PolicyApprovalOperation::Refresh,
        policies: vec![locket_agent::PolicyApproval {
            name: "check".to_owned(),
            source_digest: digest.to_owned(),
            script_sha256: None,
        }],
    };
    let approve = |digest: &str| -> Result<serde_json::Value, crate::CliError> {
        crate::commands::exec::run::agent_invoke(
            &fixture.agent,
            locket_agent::AgentMethod::ApproveCommandPolicies,
            &request(digest),
            "approval for test",
        )
    };
    let stale = approve(&"0".repeat(64)).map_err(|error| error.to_string());
    let stale_index = policy_index_names(&fixture.local);
    // The same grant and scope with the reviewed digest approves.
    let source: toml::Value = toml::from_str(&fs::read_to_string(dir.join("locket.toml"))?)?;
    let digest = locket_core::policy::policy_source_digest(&source, "check")?;
    let current = approve(&digest);
    let mut setup = request(&digest);
    setup.operation = locket_agent::PolicyApprovalOperation::SetupSimple;
    let script_hash = "a".repeat(64);
    setup.policies[0].script_sha256 = Some(script_hash.clone());
    let mut without_grant = setup.clone();
    without_grant.scope.grant_id = None;
    let invoke_setup = |request: &locket_agent::ApproveCommandPoliciesRequest| {
        crate::commands::exec::run::agent_invoke::<_, serde_json::Value>(
            &fixture.agent,
            locket_agent::AgentMethod::ApproveCommandPolicies,
            request,
            "approval for test",
        )
    };
    assert!(invoke_setup(&without_grant).is_err());
    assert_eq!(invoke_setup(&setup)?["approved"], json!(["check"]));
    let rows = policy_update_rows(&fixture.local)?;
    let setup_audit = rows.last().ok_or("setup approval was not audited")?;
    assert_eq!(setup_audit["approval"], "setup_simple");
    assert_eq!(setup_audit["script_sha256"], script_hash);
    let index = policy_index_names(&fixture.local);
    agent.stop()?;
    let stale = stale.err().ok_or("a digest other than the current source was approved")?;
    assert!(stale.contains("changed during approval"), "{stale}");
    assert_eq!(stale_index?, Vec::<String>::new());
    assert_eq!(current?["approved"], json!(["check"]));
    assert_eq!(index?, ["check"]);
    Ok(())
}

#[test]
fn a_silently_readable_keychain_keeps_run_and_approval_local() -> TestResult {
    let fixture = fixture()?;
    let dir = fixture.project.path();
    let agent = FixtureAgent::start(&fixture.agent)?;
    FixtureAgent::unlock(&fixture.agent)?;
    fixture.keys.reset_counts();
    let flow = || -> TestResult<(u8, String)> {
        let script = dump_script(dir, &["API_KEY"]);
        cli(&fresh(&fixture.agent), &["policy", "add", "check", "--", "/bin/sh", "-c", &script])?;
        cli(&fresh(&fixture.agent), &["policy", "require", "check", "API_KEY"])?;
        cli(&fresh(&fixture.agent), &["run", "check"])
    };
    let result = flow();
    let prompted = fixture.keys.prompted_loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(dumped(dir, "API_KEY")?, API_VALUE);
    // The local keys loaded silently, so the agent delivered no value.
    assert_eq!(audit_rows(&fixture.local, "RESOLVE_REFERENCE")?.len(), 0);
    let rows = policy_update_rows(&fixture.local)?;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(prompted, 0, "every key loaded without a dialog");
    Ok(())
}

#[test]
fn a_keychain_that_requires_interaction_uses_the_agent_without_a_dialog() -> TestResult {
    let fixture = fixture()?;
    let dir = fixture.project.path();
    let agent = FixtureAgent::start(&fixture.agent)?;
    FixtureAgent::unlock(&fixture.agent)?;
    fixture.keys.start_requiring_interaction();
    let flow = || -> TestResult<(u8, String)> {
        let script = dump_script(dir, &["API_KEY"]);
        cli(&fresh(&fixture.agent), &["policy", "add", "check", "--", "/bin/sh", "-c", &script])?;
        cli(&fresh(&fixture.agent), &["policy", "require", "check", "API_KEY"])?;
        cli(&fresh(&fixture.agent), &["run", "check"])
    };
    let result = flow();
    let prompted = fixture.keys.prompted_loads();
    agent.stop()?;
    let (code, output) = result?;
    assert_eq!(code, 0, "{output}");
    assert_eq!(prompted, 0, "a dialog-requiring keychain must not show a dialog");
    assert_eq!(dumped(dir, "API_KEY")?, API_VALUE);
    // The keys refuse silent reads and no read prompted, so the agent
    // delivered the value and wrote both approvals.
    assert_eq!(audit_rows(&fixture.local, "RESOLVE_REFERENCE")?.len(), 1);
    assert_eq!(policy_update_rows(&fixture.local)?.len(), 2);
    Ok(())
}
