//! Agent RPC and grant-table regressions for scoped execution.
#![allow(unused_crate_dependencies, clippy::multiple_crate_versions)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use locket_agent::{
    AgentMethod, AgentSocketState, CommandPolicySnapshot, GrantAction, GrantBinding, GrantRecord,
    GrantRecordFields, GrantTable, GrantValidation, PolicyDoctorResponse, RequestEnvelope,
    ResponseEnvelope, UnlockEntry, UnlockMethod, dispatch,
};
use locket_core::PolicyDocument;
use serde_json::{Value, json};

const PROJECT: &str = "lk_proj_fixture";
const MASTER: [u8; 32] = [7; 32];

#[test]
fn grants_enforce_each_scope_and_count_every_project_revocation() {
    use GrantValidation::{Expired, ProcessMismatch, Valid};

    let binding = GrantBinding::new(40, "start");
    let another_binding = GrantBinding::new(40, "new-start");
    let mut grants = GrantTable::default();
    for (id, project) in
        [("prepare-a", "project-a"), ("prepare-b", "project-a"), ("other", "project-b")]
    {
        let mut record = GrantRecord::new(GrantRecordFields {
            grant_id: id.into(),
            project_id: project.into(),
            profile_id: "dev".into(),
            action: GrantAction::PrepareExec,
            binding: binding.clone(),
            issued_at_unix_nanos: 10,
            expires_at_unix_nanos: 20,
            ttl_seconds: 10,
        });
        record.policy_name = Some("build".into());
        grants.insert(record);
    }
    let validate = |project, profile, action, policy, now, binding| {
        grants.validate_any_for_policy(
            "prepare-a",
            project,
            profile,
            &[action],
            policy,
            now,
            binding,
        )
    };
    for (project, profile, action, policy, now, binding, expected) in [
        ("project-a", "dev", GrantAction::PrepareExec, "build", 19, Some(&binding), Valid),
        (
            "project-b",
            "dev",
            GrantAction::PrepareExec,
            "build",
            19,
            Some(&binding),
            ProcessMismatch,
        ),
        (
            "project-a",
            "prod",
            GrantAction::PrepareExec,
            "build",
            19,
            Some(&binding),
            ProcessMismatch,
        ),
        ("project-a", "dev", GrantAction::Reveal, "build", 19, Some(&binding), ProcessMismatch),
        (
            "project-a",
            "dev",
            GrantAction::PrepareExec,
            "deploy",
            19,
            Some(&binding),
            ProcessMismatch,
        ),
        (
            "project-a",
            "dev",
            GrantAction::PrepareExec,
            "build",
            19,
            Some(&another_binding),
            ProcessMismatch,
        ),
        ("project-a", "dev", GrantAction::PrepareExec, "build", 19, None, ProcessMismatch),
        ("project-a", "dev", GrantAction::PrepareExec, "build", 20, Some(&binding), Expired),
    ] {
        assert_eq!(validate(project, profile, action, policy, now, binding), expected);
    }
    assert_eq!(grants.count_for_project("project-a"), 2);
    assert_eq!(grants.revoke_for_project("project-a"), 2);
    assert_eq!(grants.count_for_project("project-a"), 0);
    assert_eq!(grants.count_for_project("project-b"), 1);
    assert!(grants.get("other").is_some());
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
#[tokio::test]
async fn a_peer_can_revoke_only_its_own_grant_or_a_prepare_exec_handoff()
-> Result<(), Box<dyn std::error::Error>> {
    use locket_agent::{PeerIdentity, current_process_uid, dispatch_with_peer};

    let state = AgentSocketState::locked("test");
    let pid = std::process::id();
    let live = locket_platform::process_binding_for_pid(pid)?;
    let binding = GrantBinding::new(pid, live.process_start_time);
    let issuer = pid.wrapping_add(1);
    let peer = PeerIdentity::new(current_process_uid(), Some(pid), 2);
    for (id, action, issued_by, allowed) in [
        ("owned", GrantAction::ResolveReference, pid, true),
        ("unrelated", GrantAction::ResolveReference, issuer, false),
        ("handoff", GrantAction::PrepareExec, issuer, true),
    ] {
        let mut record = GrantRecord::new(GrantRecordFields {
            grant_id: id.into(),
            project_id: PROJECT.into(),
            profile_id: "lk_prof_dev".into(),
            action,
            binding: binding.clone(),
            issued_at_unix_nanos: 1,
            expires_at_unix_nanos: i128::MAX,
            ttl_seconds: 60,
        });
        record.observed_peer_pid = Some(issued_by);
        record.observed_connection_id = Some(1);
        state.grants.lock().await.insert(record);
        let revoke =
            RequestEnvelope::new("revoke", AgentMethod::RevokeGrant, json!({"grant_id": id}));
        let response = dispatch_with_peer(&revoke, &state, Some(peer)).await;
        if allowed {
            assert!(matches!(response, ResponseEnvelope::Success(_)), "{id}: {response:?}");
        } else {
            assert!(
                matches!(&response, ResponseEnvelope::Error(error) if error.error == "GrantRequired"),
                "{id}: {response:?}"
            );
        }
        assert_eq!(state.grants.lock().await.get(id).is_none(), allowed, "{id}");
    }
    Ok(())
}

#[tokio::test]
async fn prepare_exec_selects_both_the_project_and_named_policy()
-> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest as _, Sha256};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    let app_commands = r#"
        [commands.deploy]
        argv = ["tool", "deploy"]
        required_secrets = ["DEPLOY_TOKEN"]
        ttl = "15m"
        [commands.preview]
        shell = "tool preview"
        optional_secrets = ["PREVIEW_TOKEN"]
        ttl = "10m"
        "#;
    let other_commands = r#"
        [commands.deploy]
        shell = "other-tool deploy"
        required_secrets = ["OTHER_DEPLOY_TOKEN"]
        ttl = "5m"
        "#;
    for (project, commands) in [("other", other_commands), ("app", app_commands)] {
        store.insert_project_if_absent(project, project, 1)?;
        store.insert_profile_if_absent(
            &format!("profile-{project}-dev"),
            project,
            "dev",
            false,
            1,
        )?;
        let root = directory.path().join(project);
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        let root_hash = Sha256::digest(root.to_string_lossy().as_bytes()).into();
        store.trust_project_root(project, &root_hash, root.to_str(), 1)?;
        let config = root.join("locket.toml");
        let source = format!(
            "schema_version = 1\nproject_id = '{project}'\ndefault_profile = 'dev'\n{commands}"
        );
        std::fs::write(&config, &source)?;
        let document: toml::Value = toml::from_str(&source)?;
        let policies = document["commands"].as_table().ok_or("fixture command policies")?;
        for (name, policy) in policies {
            store.upsert_command_policy_index(
                project,
                name,
                &serde_json::to_value(policy)?,
                &json!({
                    "source_path": config,
                    "source_digest": locket_core::policy::policy_source_digest(&document, name)?,
                }),
                1,
                None,
            )?;
        }
    }
    drop(store);
    let state = AgentSocketState::locked("test").with_canonical_store_path(store_path);
    unlock_project(&state, "app").await?;
    unlock_project(&state, "other").await?;

    let request = |project, policy| {
        RequestEnvelope::new(
            "prepare",
            AgentMethod::PrepareExec,
            json!({
                "project_id": project,
                "policy_name": policy,
                "profile_id": format!("profile-{project}-dev"),
            }),
        )
    };
    let peer = locket_agent::PeerIdentity::new(state.daemon_uid, Some(std::process::id()), 1);
    let payload = success_payload(
        locket_agent::dispatch_with_peer(&request("app", "deploy"), &state, Some(peer)).await,
    )?;
    assert_eq!(payload["command_kind"], "argv");
    assert_eq!(payload["ttl_seconds"], 900);
    assert_eq!(payload["allowed_env_names"], json!(["DEPLOY_TOKEN"]));
    let id = payload["grant_id"].as_str().ok_or("no grant id")?;
    let table = state.grants.lock().await;
    let grant = table.get(id).ok_or("grant was not recorded")?;
    assert_eq!(grant.project_id, "app");
    assert_eq!(grant.policy_name.as_deref(), Some("deploy"));
    assert_eq!(grant.binding.pid, std::process::id());
    drop(table);

    for (project, policy) in [("app", "unknown"), ("other", "preview")] {
        let response =
            locket_agent::dispatch_with_peer(&request(project, policy), &state, Some(peer)).await;
        assert!(
            matches!(&response, ResponseEnvelope::Error(error) if error.error == "PolicyNotFound"),
            "{project}/{policy}: {response:?}"
        );
    }
    assert_eq!(state.grants.lock().await.len(), 1);
    Ok(())
}

#[test]
fn policy_doctor_scans_fully_quoted_references_and_respects_explicit_inputs()
-> Result<(), Box<dyn std::error::Error>> {
    let (finished, completion) = std::sync::mpsc::channel();
    let _worker = std::thread::spawn(move || {
        let result = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|error| error.to_string())
            .and_then(|runtime| {
                runtime
                    .block_on(check_policy_doctor_references())
                    .map_err(|error| error.to_string())
            });
        let _ = finished.send(result);
    });
    completion
        .recv_timeout(Duration::from_secs(10))
        .map_err(|error| format!("policy doctor did not complete: {error}"))??;
    Ok(())
}

async fn check_policy_doctor_references() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("app", "app", 1)?;
    store.insert_profile_if_absent("profile-dev", "app", "dev", false, 1)?;
    drop(store);

    let state = AgentSocketState::locked("test");
    unlock_project(&state, "app").await?;
    let document = PolicyDocument::from_toml_str(
        r#"
        schema_version = 1
        [commands.run]
        shell = "'lk://dev/FIRST' \"lk://dev/SECOND\" `lk://dev/THIRD` lk://dev/FOURTH"
        required_secrets = ["UNREFERENCED", "FIRST"]
        "#,
    )?;
    let policy = CommandPolicySnapshot::from_policy("app", &document.commands["run"], 1);
    let mut request = RequestEnvelope::new(
        "doctor",
        AgentMethod::PolicyDoctor,
        json!({"project_id":"app", "profile_id":"profile-dev", "store_path":path, "policy":policy}),
    );
    let inferred: PolicyDoctorResponse =
        serde_json::from_value(success_payload(dispatch(&request, &state).await)?)?;
    assert_eq!(inferred.status, "fail");
    assert_eq!(
        inferred.references_failed,
        ["lk://dev/FIRST", "lk://dev/SECOND", "lk://dev/THIRD", "lk://dev/FOURTH"]
    );
    assert_eq!(inferred.env_mode_denied, ["FOURTH", "SECOND", "THIRD"]);
    assert_eq!(inferred.env_mode_passthrough, ["UNREFERENCED"]);

    request.payload["references"] = json!(["lk://dev/EXPLICIT"]);
    let explicit: PolicyDoctorResponse =
        serde_json::from_value(success_payload(dispatch(&request, &state).await)?)?;
    assert_eq!(explicit.references_failed, ["lk://dev/EXPLICIT"]);
    assert_eq!(explicit.env_mode_denied, ["EXPLICIT"]);
    assert_eq!(explicit.env_mode_passthrough, ["FIRST", "UNREFERENCED"]);
    Ok(())
}

async fn unlock_project(
    state: &AgentSocketState,
    project: &str,
) -> Result<(), std::time::SystemTimeError> {
    let timestamp = now_nanos()?;
    state.unlock_cache.lock().await.insert(
        project.into(),
        UnlockEntry::new(
            MASTER.to_vec(),
            timestamp,
            Duration::from_secs(60),
            UnlockMethod::OsKeychain,
        ),
    );
    Ok(())
}

fn now_nanos() -> Result<i128, std::time::SystemTimeError> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?;
    Ok(i128::from(now.as_secs()) * 1_000_000_000 + i128::from(now.subsec_nanos()))
}

fn success_payload(response: ResponseEnvelope) -> Result<Value, Box<dyn std::error::Error>> {
    match response {
        ResponseEnvelope::Success(success) => Ok(success.payload),
        ResponseEnvelope::Error(error) => Err(format!("{}: {}", error.error, error.message).into()),
    }
}

/// Re-runs every test in this binary with `HOME` and the XDG directories in an
/// empty sandbox and fails if any of them created Locket state there, which
/// would mean they write the host's real dev-instance app data.
#[cfg(unix)]
#[test]
fn agent_fixtures_leave_host_locket_state_untouched() -> Result<(), Box<dyn std::error::Error>> {
    if locket_platform::test_isolation::in_host_sandbox() {
        return Ok(());
    }
    let sandbox = tempfile::tempdir()?;
    locket_platform::test_isolation::run_tests_in_host_sandbox(
        sandbox.path(),
        "agent_fixtures_leave_host_locket_state_untouched",
        &[],
    )?;
    Ok(())
}
