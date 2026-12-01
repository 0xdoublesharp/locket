#![allow(clippy::unwrap_used, clippy::panic, clippy::too_many_lines)]
use super::*;

#[cfg(unix)]
#[test]
fn dotenv_import_rejects_symlinked_source() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut request = fixture.import("TOKEN=value\n", false);
    let source = request.env_path.canonicalize()?;
    request.env_path = source.with_file_name(".env.link");
    std::os::unix::fs::symlink(&source, &request.env_path)?;

    assert_eq!(
        import_dotenv_with_master(&request, &MASTER, 1).unwrap_err().code,
        "MetadataInvalid"
    );
    Ok(())
}
use crate::{AgentMethod, GrantRecord, GrantRecordFields, UnlockEntry, UnlockMethod};
use locket_crypto::{
    HkdfWrapInfo, KeyPurpose, KeyWrapAad, KeyWrapPurpose, derive_wrapping_key_v1, key_wrap_aad_v1,
    wrap_key_material_v1,
};
use std::time::Duration;

const PROJECT: &str = "lk_proj_mutation";
const SHARED_PROJECT: &str = "lk_proj_shared_mutation";
const PROFILE: &str = "lk_prof_actual";
const NOW: i128 = 1_000;
const MASTER: KeyBytes = [7; 32];
const AUDIT: KeyBytes = [10; 32];
const CANARY: &str = "input-canary-never-return";
struct Fixture {
    directory: tempfile::TempDir,
    scope: MutationScope,
}
impl Fixture {
    fn new() -> Result<Self, Box<dyn std::error::Error>> {
        Self::for_project(PROJECT, "fixture", "dev")
    }
    fn for_project(
        project: &str,
        project_name: &str,
        profile_name: &str,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let root = dir.path().join("project");
        std::fs::create_dir(&root)?;
        let root = root.canonicalize()?;
        std::fs::write(
            root.join("locket.toml"),
            format!(
                "# keep notes\nschema_version=1\nproject_id='{project}'\nname='{project_name}'\ndefault_profile='{profile_name}'\n[commands.dev]\nargv=['node','a b.js'] # keep argv\nrequire_agent=true\ninherit_env=['PATH']\nexternal_env_sources=['ide']\n"
            ),
        )?;
        let scope = MutationScope {
            store_path: dir.path().join("store.db"),
            project_root: root,
            project_id: project.into(),
            profile_id: PROFILE.into(),
            grant_id: Some("lk_grant_mutation".into()),
            binding: Some(GrantBinding::new(std::process::id(), "test-start")),
            allow_explicit_profile: false,
        };
        let mut store = Store::open(&scope.store_path)?;
        store.initialize_schema()?;
        store.insert_project_if_absent(project, project_name, 1)?;
        store.insert_profile_if_absent(PROFILE, project, profile_name, false, 1)?;
        store.trust_project_root(
            project,
            &Sha256::digest(scope.project_root.to_string_lossy().as_bytes()).into(),
            scope.project_root.to_str(),
            1,
        )?;
        insert_wrapped_keys(&store, project, PROFILE, &MASTER, &AUDIT)?;
        Ok(Self { directory: dir, scope })
    }
    fn import(&self, text: &str, overwrite: bool) -> ImportDotenvRequest {
        let path = self.scope.project_root.join(".env");
        std::fs::write(&path, text).unwrap();
        ImportDotenvRequest {
            scope: self.scope.clone(),
            env_path: path,
            overwrite,
            literal: false,
            confirmation: None,
            target_confirmation: None,
            target_grant_id: None,
            dry_run: false,
            link_to_shared: std::collections::BTreeMap::new(),
            promote_to_shared: std::collections::BTreeMap::new(),
            only: Vec::new(),
            exclude: Vec::new(),
            source: None,
            verify_skipped: false,
            verify_written: false,
        }
    }
    fn policy(&self) -> ApplyPolicyRequest {
        let parsed = PolicyDocument::from_toml_str(
            &std::fs::read_to_string(self.scope.project_root.join("locket.toml")).unwrap(),
        )
        .unwrap();
        let mut policy =
            CommandPolicySnapshot::from_policy(&self.scope.project_id, &parsed.commands["dev"], 1);
        policy.required_secrets = vec!["TOKEN".into()];
        policy.allowed_secrets = policy.required_secrets.clone();
        ApplyPolicyRequest {
            scope: self.scope.clone(),
            mode: "edit".into(),
            original_name: "dev".into(),
            policy,
            confirmation: None,
        }
    }
    async fn state(&self, action: GrantAction) -> crate::AgentSocketState {
        let state = crate::AgentSocketState::locked("test");
        unlock_fixture(&state, &self.scope.project_id, &MASTER).await;
        self.grant(&state, action).await;
        state
    }
    async fn grant(&self, state: &crate::AgentSocketState, action: GrantAction) {
        grant_scope(state, &self.scope, action).await;
    }
    fn store(&self) -> Store {
        Store::open(&self.scope.store_path).unwrap()
    }
}
async fn grant_scope(state: &crate::AgentSocketState, scope: &MutationScope, action: GrantAction) {
    let record = GrantRecord::new(GrantRecordFields {
        grant_id: scope.grant_id.clone().unwrap(),
        project_id: scope.project_id.clone(),
        profile_id: scope.profile_id.clone(),
        action,
        binding: scope.binding.clone().unwrap(),
        issued_at_unix_nanos: 0,
        ttl_seconds: 30,
        expires_at_unix_nanos: 30_000_000_000,
    });
    if action == GrantAction::ResolveReference {
        let store = Store::open(&scope.store_path).unwrap();
        let approved = crate::resolve::approved_policy_document(&store, &scope.project_id, "dev")
            .unwrap_or_else(|_| panic!("approve the fixture policy before issuing its grant"));
        state.grants.lock().await.insert_policy_grant_for_tests(record, approved.revision);
    } else {
        state.grants.lock().await.insert(record);
    }
}

fn insert_wrapped_keys(
    store: &Store,
    project: &str,
    profile_id: &str,
    master: &KeyBytes,
    audit: &KeyBytes,
) -> Result<(), Box<dyn std::error::Error>> {
    for (purpose, profile, material) in [
        (KeyPurpose::Audit, None, audit),
        (KeyPurpose::ProfileSecret, Some(profile_id), &[8; 32]),
        (KeyPurpose::ProfileFingerprint, Some(profile_id), &[9; 32]),
    ] {
        let id = format!("lk_key_{project}_{}", purpose.as_str());
        let wrap = derive_wrapping_key_v1(master, &HkdfWrapInfo::new(project, profile, purpose))?;
        let aad = key_wrap_aad_v1(&KeyWrapAad::new(
            project,
            &id,
            profile,
            0,
            KeyWrapPurpose::from(purpose),
        ))?;
        let wrapped = wrap_key_material_v1(&wrap, material, &aad)?;
        store.insert_key(&locket_store::KeyRecord {
            id,
            project_id: project.into(),
            profile_id: profile.map(str::to_owned),
            purpose: purpose.as_str().into(),
            wrapped_material: wrapped.ciphertext,
            nonce: wrapped.nonce,
            created_at: 1,
        })?;
    }
    Ok(())
}

async fn unlock_fixture(state: &crate::AgentSocketState, project: &str, master: &KeyBytes) {
    state.unlock_cache.lock().await.insert(
        project.into(),
        UnlockEntry::new(master.to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase),
    );
}
async fn unlock_pinned(
    state: &crate::AgentSocketState,
    scope: &MutationScope,
    master: &KeyBytes,
) -> Result<(), Box<dyn std::error::Error>> {
    let mut entry =
        UnlockEntry::new(master.to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase);
    entry.store_identity = Some(crate::keys::StoreFileIdentity::capture(&scope.store_path)?.1);
    state.unlock_cache.lock().await.insert(scope.project_id.clone(), entry);
    Ok(())
}

fn code(response: ResponseEnvelope) -> String {
    match response {
        ResponseEnvelope::Error(e) => e.error,
        ResponseEnvelope::Success(_) => panic!("expected error"),
    }
}
fn envelope<T: Serialize>(method: crate::AgentMethod, request: &T) -> RequestEnvelope {
    RequestEnvelope::new("test", method, serde_json::to_value(request).unwrap())
}

#[tokio::test]
async fn passphrase_cache_import_accepts_empty_multiline_and_preserves_original()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let text = format!("TOKEN={CANARY}\nEMPTY=\nMULTI='a\nb'\nTOKEN=last\n");
    let request = fixture.import(&text, false);
    let state = fixture.state(GrantAction::ImportDotenv).await;
    let response =
        handle_import_dotenv(&envelope(crate::AgentMethod::ImportDotenv, &request), &state, NOW)
            .await;
    let ResponseEnvelope::Success(success) = response else {
        panic!("import failed: {response:?}")
    };
    assert_eq!(success.payload["imported"], 3);
    assert!(!success.payload.to_string().contains(CANARY));
    assert_eq!(std::fs::read_to_string(&request.env_path)?, text);
    let store = fixture.store();
    assert!(store.get_secret_by_source(PROJECT, PROFILE, "EMPTY", "user-local")?.is_some());
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    Ok(())
}

#[tokio::test]
async fn grants_cache_and_profile_fence_precede_import_mutation()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let request = fixture.import(&format!("TOKEN={CANARY}\n"), false);
    let state = fixture.state(GrantAction::ApplyPolicy).await;
    assert_eq!(
        code(
            handle_import_dotenv(
                &envelope(crate::AgentMethod::ImportDotenv, &request),
                &state,
                NOW
            )
            .await
        ),
        "GrantRequired"
    );
    let state = fixture.state(GrantAction::ImportDotenv).await;
    state.unlock_cache.lock().await.clear();
    assert_eq!(
        code(
            handle_import_dotenv(
                &envelope(crate::AgentMethod::ImportDotenv, &request),
                &state,
                NOW
            )
            .await
        ),
        "UnlockRequired"
    );
    let mut wrong_profile = request.clone();
    wrong_profile.scope.profile_id = "dev".into();
    assert_eq!(
        import_dotenv_with_master(&wrong_profile, &MASTER, 1).unwrap_err().code,
        "ProfileNotFound"
    );
    assert!(
        fixture.store().get_secret_by_source(PROJECT, PROFILE, "TOKEN", "user-local")?.is_none()
    );
    Ok(())
}

#[test]
fn import_rejects_invalid_final_line_and_rolls_back_late_tombstone()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let bad = fixture.import(&format!("TOKEN={CANARY}\nbad line\n"), false);
    let error = import_dotenv_with_master(&bad, &MASTER, 1).unwrap_err();
    assert!(!error.to_string().contains(CANARY));
    assert!(
        fixture.store().get_secret_by_source(PROJECT, PROFILE, "TOKEN", "user-local")?.is_none()
    );
    import_dotenv_with_master(&fixture.import("LAST=old\n", false), &MASTER, 1)?;
    fixture
        .store()
        .connection()
        .execute("UPDATE secrets SET state='deleted' WHERE name='LAST'", [])?;
    assert_eq!(
        import_dotenv_with_master(&fixture.import("FIRST=new\nLAST=again\n", true), &MASTER, 2)
            .unwrap_err()
            .code,
        "SecretDeleted"
    );
    assert!(
        fixture.store().get_secret_by_source(PROJECT, PROFILE, "FIRST", "user-local")?.is_none()
    );
    Ok(())
}

#[tokio::test]
async fn durable_policy_edit_uses_derived_audit_key_and_preserves_gates()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let request = fixture.policy();
    let state = fixture.state(GrantAction::ApplyPolicy).await;
    let response =
        handle_apply_policy(&envelope(crate::AgentMethod::ApplyPolicy, &request), &state, NOW)
            .await;
    assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
    let text = std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?;
    assert!(text.contains("# keep notes"));
    assert!(text.contains("# keep argv"));
    let parsed = PolicyDocument::from_toml_str(&text)?;
    assert_eq!(
        parsed.commands["dev"].command,
        CommandSpec::Argv(vec!["node".into(), "a b.js".into()])
    );
    assert!(parsed.commands["dev"].require_agent);
    assert_eq!(parsed.commands["dev"].inherit_env, ["PATH"]);
    assert_eq!(parsed.commands["dev"].external_env_sources, [locket_core::ExternalEnvSource::Ide]);
    let store = fixture.store();
    assert!(store.get_command_policy_index(PROJECT, "dev")?.is_some());
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    assert_eq!(state.command_policies.lock().await.len(), 1);
    Ok(())
}

#[test]
fn policy_audit_failure_leaves_source_and_index_unchanged() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = Fixture::new()?;
    let source = std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?;
    fixture.store().connection().execute_batch("CREATE TRIGGER fail_audit BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT, 'fixture'); END;")?;
    assert!(apply_policy_with_master(&fixture.policy(), &MASTER, 2).is_err());
    assert_eq!(std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?, source);
    assert!(fixture.store().get_command_policy_index(PROJECT, "dev")?.is_none());
    Ok(())
}

#[test]
fn dangerous_policy_and_overwrite_require_actual_profile_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    fixture
        .store()
        .connection()
        .execute("UPDATE profiles SET dangerous=1 WHERE id=?1", [PROFILE])?;
    assert_eq!(
        apply_policy_with_master(&fixture.policy(), &MASTER, 2).unwrap_err().code,
        "ConfirmationFailed"
    );
    let request = fixture.import("TOKEN=value\n", true);
    assert_eq!(
        import_dotenv_with_master(&request, &MASTER, 2).unwrap_err().code,
        "ConfirmationFailed"
    );
    let mut confirmed = request;
    confirmed.confirmation = Some("dev".into());
    assert_eq!(import_dotenv_with_master(&confirmed, &MASTER, 2)?.imported, 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn real_passphrase_unlock_then_dispatch_import_and_policy_without_keychain()
-> Result<(), Box<dyn std::error::Error>> {
    use std::sync::Arc;
    let fixture = Fixture::new()?;
    let passphrases = Arc::new(locket_platform::PassphraseFallbackMasterKeyStore::new(
        fixture.directory.path().join("passphrases"),
    ));
    passphrases.store_master_key(PROJECT, &MASTER, b"fixture passphrase only", 1)?;
    let state = crate::AgentSocketState::with_stores(
        "fixture",
        crate::current_process_uid(),
        Arc::new(locket_platform::MemoryMasterKeyStore::default()),
        passphrases,
    );
    let unlock = RequestEnvelope::new(
        "unlock",
        crate::AgentMethod::Unlock,
        json!({"project_id":PROJECT,"passphrase":"fixture passphrase only","ttl_seconds":60,"audit":{"store_path":fixture.scope.store_path,"profile_id":PROFILE}}),
    );
    assert!(matches!(crate::dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));
    assert_eq!(
        state.unlock_cache.lock().await.lookup(PROJECT).map(UnlockEntry::method),
        Some(UnlockMethod::Passphrase)
    );
    for action in [GrantAction::ImportDotenv, GrantAction::ApplyPolicy] {
        let request = crate::RequestGrantPayload {
            project_id: PROJECT.into(),
            profile_id: PROFILE.into(),
            policy_name: None,
            action,
            confirm_dangerous: false,
            ttl_seconds: 30,
            binding: crate::tests::test_process_binding(),
        };
        let ResponseEnvelope::Success(grant) = crate::tests::dispatch_as_current_process(
            &envelope(crate::AgentMethod::RequestGrant, &request),
            &state,
        )
        .await
        else {
            panic!("grant failed")
        };
        let id = grant.payload["grant_id"].as_str().unwrap().to_owned();
        let request = if action == GrantAction::ImportDotenv {
            let mut request = fixture.import(&format!("TOKEN={CANARY}\n"), false);
            request.scope.grant_id = Some(id);
            request.scope.binding = Some(crate::tests::test_process_binding());
            envelope(crate::AgentMethod::ImportDotenv, &request)
        } else {
            let mut request = fixture.policy();
            request.scope.grant_id = Some(id);
            request.scope.binding = Some(crate::tests::test_process_binding());
            envelope(crate::AgentMethod::ApplyPolicy, &request)
        };
        let response = crate::tests::dispatch_as_current_process(&request, &state).await;
        assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
        assert!(!serde_json::to_string(&response)?.contains(CANARY));
    }
    assert!(fixture.store().verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    let lock = RequestEnvelope::new("lock", crate::AgentMethod::Lock, Value::Null);
    // Lock's structured payload is optional in JSON object form.
    let mut lock = lock;
    lock.payload = json!({});
    assert!(matches!(crate::dispatch(&lock, &state).await, ResponseEnvelope::Success(_)));
    assert_eq!(state.unlock_cache.lock().await.lookup(PROJECT).map(UnlockEntry::method), None);
    Ok(())
}

#[test]
fn deferred_database_commit_failure_restores_exact_original_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let source = std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?;
    fixture.store().connection().execute_batch("CREATE TABLE parent_fixture(id INTEGER PRIMARY KEY); CREATE TABLE deferred_fixture(id INTEGER REFERENCES parent_fixture(id) DEFERRABLE INITIALLY DEFERRED); CREATE TRIGGER fail_commit AFTER INSERT ON audit_log BEGIN INSERT INTO deferred_fixture VALUES(42); END;")?;
    assert!(apply_policy_with_master(&fixture.policy(), &MASTER, 2).is_err());
    assert_eq!(std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?, source);
    assert!(fixture.store().get_command_policy_index(PROJECT, "dev")?.is_none());
    assert_eq!(
        fixture
            .store()
            .connection()
            .query_row("SELECT COUNT(*) FROM audit_log", [], |row| row.get::<_, i64>(0))?,
        0
    );
    Ok(())
}

#[test]
fn policy_rename_and_delete_change_file_index_and_audit_together()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    apply_policy_with_master(&fixture.policy(), &MASTER, 2)?;
    let mut rename = fixture.policy();
    rename.policy.name = "server".into();
    apply_policy_with_master(&rename, &MASTER, 3)?;
    assert!(fixture.store().get_command_policy_index(PROJECT, "dev")?.is_none());
    assert!(fixture.store().get_command_policy_index(PROJECT, "server")?.is_some());
    rename.mode = "delete".into();
    rename.original_name = "server".into();
    apply_policy_with_master(&rename, &MASTER, 4)?;
    assert!(fixture.store().get_command_policy_index(PROJECT, "server")?.is_none());
    let saved = std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?;
    assert!(PolicyDocument::from_toml_str(&saved)?.commands.is_empty());
    assert!(fixture.store().verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    Ok(())
}

#[test]
fn overwrite_rotates_and_late_version_overflow_rolls_back_earlier_writes()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    import_dotenv_with_master(&fixture.import("TOKEN=first\n", false), &MASTER, 1)?;
    let result = import_dotenv_with_master(&fixture.import("TOKEN=second\n", true), &MASTER, 2)?;
    assert_eq!(result.overwritten, 1);
    assert_eq!(
        fixture
            .store()
            .get_secret_by_source(PROJECT, PROFILE, "TOKEN", "user-local")?
            .unwrap()
            .current_version,
        2
    );
    fixture
        .store()
        .connection()
        .execute("UPDATE secrets SET current_version=?1 WHERE name='TOKEN'", [u32::MAX])?;
    assert_eq!(
        import_dotenv_with_master(&fixture.import("FIRST=new\nTOKEN=overflow\n", true), &MASTER, 3)
            .unwrap_err()
            .code,
        "SecretVersionOverflow"
    );
    assert!(
        fixture.store().get_secret_by_source(PROJECT, PROFILE, "FIRST", "user-local")?.is_none()
    );
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn lock_waits_for_authorized_policy_commit_and_snapshot_publication()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::ApplyPolicy).await;
    let snapshots = state.command_policies.lock().await;
    let request = envelope(crate::AgentMethod::ApplyPolicy, &fixture.policy());
    let writer_state = state.clone();
    let writer =
        tokio::spawn(async move { handle_apply_policy(&request, &writer_state, NOW).await });
    tokio::task::yield_now().await;
    assert!(state.unlock_cache.try_lock().is_err());
    let lock_state = state.clone();
    let mut lock = tokio::spawn(async move {
        crate::dispatch(
            &RequestEnvelope::new("lock", crate::AgentMethod::Lock, json!({})),
            &lock_state,
        )
        .await
    });
    assert!(tokio::time::timeout(Duration::from_millis(10), &mut lock).await.is_err());
    drop(snapshots);
    assert!(matches!(writer.await?, ResponseEnvelope::Success(_)));
    assert!(matches!(lock.await?, ResponseEnvelope::Success(_)));
    assert!(state.unlock_cache.lock().await.lookup(PROJECT).is_none());
    Ok(())
}

#[test]
#[cfg(unix)]
fn import_refuses_fifo_and_oversized_input_before_writes() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = Fixture::new()?;
    let mut request = fixture.import("TOKEN=unused\n", false);
    let fifo = fixture.scope.project_root.join("fifo");
    assert!(std::process::Command::new("mkfifo").arg(&fifo).status()?.success());
    request.env_path = fifo;
    assert_eq!(
        import_dotenv_with_master(&request, &MASTER, 1).unwrap_err().code,
        "MetadataInvalid"
    );
    request.env_path = fixture.scope.project_root.join("large.env");
    std::fs::write(&request.env_path, vec![b'x'; usize::try_from(MAX_ENV_BYTES)? + 1])?;
    assert_eq!(
        import_dotenv_with_master(&request, &MASTER, 1).unwrap_err().code,
        "MetadataInvalid"
    );
    assert_eq!(fixture.store().list_active_secrets_by_profile(PROJECT, PROFILE)?, Vec::new());
    Ok(())
}

#[tokio::test]
async fn snapshot_registration_uses_project_scoped_audit() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = Fixture::new()?;
    let source = std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?;
    crate::prepare_exec::install_approved_policy_fixture(
        &mut fixture.store(),
        &fixture.scope.project_root,
        &source,
    )?;
    let state = fixture.state(GrantAction::ApplyPolicy).await;
    let request = json!({
        "project_id": PROJECT,
        "policies": [fixture.policy().policy],
        "store_path": fixture.scope.store_path,
        "audit_profile_id": PROFILE,
    });
    let response = crate::policies::handle_register_command_policies(
        &envelope(crate::AgentMethod::RegisterCommandPolicies, &request),
        &state,
        NOW,
    )
    .await;
    assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
    assert_eq!(state.command_policies.lock().await.len(), 1);
    let store = fixture.store();
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    let rows = store.list_exportable_audit_rows(PROJECT)?;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].action, "POLICY_UPDATE");
    assert_eq!(rows[0].profile_id, None);
    Ok(())
}

#[tokio::test]
async fn snapshot_registration_audit_failure_does_not_publish_memory()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::ApplyPolicy).await;
    let source = std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?;
    crate::prepare_exec::install_approved_policy_fixture(
        &mut fixture.store(),
        &fixture.scope.project_root,
        &source,
    )?;
    fixture.store().connection().execute_batch("CREATE TRIGGER fail_snapshot BEFORE INSERT ON audit_log BEGIN SELECT RAISE(ABORT,'fixture'); END;")?;
    let request = crate::RegisterCommandPoliciesRequest {
        project_id: PROJECT.into(),
        policies: vec![fixture.policy().policy],
        store_path: fixture.scope.store_path.clone(),
        audit_profile_id: None,
    };
    let response = crate::policies::handle_register_command_policies(
        &envelope(crate::AgentMethod::RegisterCommandPolicies, &request),
        &state,
        NOW,
    )
    .await;
    assert!(matches!(response, ResponseEnvelope::Error(_)));
    assert!(state.command_policies.lock().await.is_empty());
    Ok(())
}

#[test]
fn relative_import_and_policy_request_limit_are_enforced_by_real_services()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut request = fixture.import("TOKEN=relative\n", false);
    request.env_path = PathBuf::from(".env");
    assert_eq!(import_dotenv_with_master(&request, &MASTER, 1)?.imported, 1);
    let source = std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?;
    let mut policy = fixture.policy();
    policy.policy.command_preview = "x".repeat(MAX_POLICY_BYTES);
    assert_eq!(apply_policy_with_master(&policy, &MASTER, 2).unwrap_err().code, "MetadataInvalid");
    assert_eq!(std::fs::read_to_string(fixture.scope.project_root.join("locket.toml"))?, source);
    Ok(())
}

#[test]
fn shared_vault_import_accepts_absolute_paths_without_editing_ignores()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::for_project(SHARED_PROJECT, "@shared", "default")?;
    let ignore = fixture.scope.project_root.join(".gitignore");
    let original = "# keep notes\n";
    std::fs::write(&ignore, original)?;
    let mut request = fixture.import("TOKEN=shared\n", false);
    request.scope.project_root = PathBuf::new();

    let result = import_dotenv_with_master(&request, &MASTER, i64::try_from(NOW)?)?;
    assert_eq!(result.imported, 1);
    assert!(result.original_preserved);
    assert!(result.maintenance_warning.is_none());
    assert_eq!(std::fs::read_to_string(&request.env_path)?, "TOKEN=shared\n");
    assert_eq!(std::fs::read_to_string(ignore)?, original);
    assert!(
        fixture
            .store()
            .get_secret_by_source(SHARED_PROJECT, PROFILE, "TOKEN", "user-local")?
            .is_some()
    );
    Ok(())
}

#[test]
fn shared_vault_import_rejects_relative_paths_even_with_a_trusted_folder()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::for_project(SHARED_PROJECT, "@shared", "default")?;
    let mut request = fixture.import("TOKEN=shared\n", false);
    request.env_path = PathBuf::from(".env");

    let failure = import_dotenv_with_master(&request, &MASTER, i64::try_from(NOW)?).unwrap_err();
    assert_eq!(failure.code, "MetadataInvalid");
    assert!(failure.message.contains("absolute env file path"));
    assert!(
        fixture
            .store()
            .get_secret_by_source(SHARED_PROJECT, PROFILE, "TOKEN", "user-local")?
            .is_none()
    );
    Ok(())
}

#[test]
fn shared_vault_policy_edit_requires_a_folder_backed_project_before_reading_keys()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::for_project(SHARED_PROJECT, "@shared", "default")?;
    let config = fixture.scope.project_root.join("locket.toml");
    let source = std::fs::read(&config)?;
    let mut request = fixture.policy();
    for root in [PathBuf::new(), fixture.scope.project_root] {
        request.scope.project_root = root;
        let failure =
            apply_policy_with_master(&request, &[42; 32], i64::try_from(NOW)?).unwrap_err();
        assert_eq!(failure.code, "MetadataInvalid");
        assert!(failure.message.contains("project folder"));
        assert_eq!(std::fs::read(&config)?, source);
    }
    Ok(())
}

#[tokio::test]
async fn shared_vault_profile_switch_rejects_folder_config()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::for_project(SHARED_PROJECT, "@shared", "default")?;
    let state = crate::AgentSocketState::locked("test");
    let request = crate::SetActiveProfileRequest {
        config_path: fixture.scope.project_root.join("locket.toml"),
        store_path: fixture.scope.store_path,
        project_id: SHARED_PROJECT.into(),
        profile_name: "other".into(),
        confirmation: None,
        privacy_redact_names: false,
        root_hash: None,
    };
    let response = super::super::profile::handle_set_active_profile(
        &envelope(crate::AgentMethod::SetActiveProfile, &request),
        &state,
        NOW,
        Some(crate::tests::test_peer(&state)),
    )
    .await;
    assert_eq!(code(response), "MetadataInvalid");
    Ok(())
}

#[test]
fn import_preserves_ignore_rules_and_reports_post_commit_maintenance_failures()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let ignore = fixture.scope.project_root.join(".gitignore");
    std::fs::write(&ignore, "# keep notes\ncustom-rule\n")?;
    let result = import_dotenv_with_master(&fixture.import("TOKEN=one\n", false), &MASTER, 1)?;
    assert!(result.maintenance_warning.is_none());
    let contents = std::fs::read_to_string(&ignore)?;
    assert!(contents.contains("# keep notes\ncustom-rule\n"));
    assert!(contents.lines().any(|line| line == ".env"));
    std::fs::remove_file(&ignore)?;
    std::fs::create_dir(&ignore)?;
    let result = import_dotenv_with_master(&fixture.import("SECOND=two\n", false), &MASTER, 2)?;
    assert_eq!(result.imported, 1);
    assert!(result.maintenance_warning.is_some());
    assert!(
        fixture.store().get_secret_by_source(PROJECT, PROFILE, "SECOND", "user-local")?.is_some()
    );
    Ok(())
}

#[tokio::test]
async fn import_grant_scope_binding_and_expiry_fail_before_opening_env()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut request = fixture.import("TOKEN=unused\n", false);
    request.env_path = fixture.scope.project_root.join("does-not-exist");
    let state = fixture.state(GrantAction::ImportDotenv).await;
    let mut missing = request.clone();
    missing.scope.grant_id = None;
    let mut no_binding = request.clone();
    no_binding.scope.binding = None;
    let mut other_project = request.clone();
    other_project.scope.project_id = "other".into();
    let mut other_profile = request.clone();
    other_profile.scope.profile_id = "dev".into();
    let mut wrong_process = request.clone();
    wrong_process.scope.binding = Some(GrantBinding::new(std::process::id(), "forged-start"));
    for denied in [missing, no_binding, other_project, other_profile, wrong_process] {
        assert_eq!(
            code(
                handle_import_dotenv(
                    &envelope(crate::AgentMethod::ImportDotenv, &denied),
                    &state,
                    NOW
                )
                .await
            ),
            "GrantRequired"
        );
    }
    assert_eq!(
        code(
            handle_import_dotenv(
                &envelope(crate::AgentMethod::ImportDotenv, &request),
                &state,
                30_000_000_000
            )
            .await
        ),
        "GrantRequired"
    );
    assert_eq!(fixture.store().list_active_secrets_by_profile(PROJECT, PROFILE)?, Vec::new());
    Ok(())
}

fn crud_request(
    method: crate::AgentMethod,
    scope: &MutationScope,
    fields: Value,
) -> RequestEnvelope {
    let mut payload = serde_json::to_value(scope).unwrap();
    let Value::Object(fields) = fields else { panic!("expected request fields") };
    payload.as_object_mut().unwrap().extend(fields);
    RequestEnvelope::new("desktop-crud", method, payload)
}

async fn call_crud(state: &crate::AgentSocketState, request: &RequestEnvelope) -> ResponseEnvelope {
    let response = handle_desktop_crud(request.method().unwrap(), request, state, NOW).await;
    assert!(!serde_json::to_string(&response).unwrap().contains(CANARY));
    response
}

fn success(response: ResponseEnvelope) -> Value {
    match response {
        ResponseEnvelope::Success(s) => s.payload,
        ResponseEnvelope::Error(e) => panic!("unexpected CRUD error: {e:?}"),
    }
}

#[tokio::test]
async fn create_profile_initializes_wrapped_keys_and_audits_once()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let db = fixture.store();
    let state = fixture.state(GrantAction::CreateProfile).await;
    let method = crate::AgentMethod::CreateProfile;
    let config_path = fixture.scope.project_root.join("locket.toml");
    let original_config = std::fs::read(&config_path)?;
    let valid = crud_request(method, &fixture.scope, json!({"profile_name":"staging"}));
    let invalid = crud_request(method, &fixture.scope, json!({"profile_name":"/invalid"}));
    assert_eq!(code(call_crud(&state, &invalid).await), "InvalidProfileName");
    assert!(state.grants.lock().await.is_empty());
    assert_eq!(code(call_crud(&state, &valid).await), "GrantRequired");

    fixture.grant(&state, GrantAction::CreateProfile).await;
    let result = success(call_crud(&state, &valid).await);
    let profile = db.get_profile_by_name(PROJECT, "staging")?.ok_or("profile")?;
    assert_eq!(
        result,
        json!({
            "profile_id": profile.id, "profile_name": "staging", "dangerous": false, "created": true,
        })
    );
    for purpose in [KeyPurpose::ProfileSecret, KeyPurpose::ProfileFingerprint] {
        crate::keys::unwrap_profile_key_with_master(&db, PROJECT, &profile.id, &MASTER, purpose)?;
    }
    assert_eq!(std::fs::read(config_path)?, original_config);
    fixture.grant(&state, GrantAction::CreateProfile).await;
    assert_eq!(code(call_crud(&state, &valid).await), "SecretAlreadyExists");
    let audit = db.list_audit_rows_since(PROJECT, &profile.id, 0)?;
    assert_eq!(audit.len(), 1);
    assert_eq!(audit[0].action, "PROFILE_CREATE");
    assert!(db.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    Ok(())
}

#[tokio::test]
async fn create_profile_rejects_locked_rootless_and_rolls_back_on_audit_failure()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let method = crate::AgentMethod::CreateProfile;
    let state = fixture.state(GrantAction::CreateProfile).await;
    let valid = crud_request(method, &fixture.scope, json!({"profile_name":"staging"}));
    state.unlock_cache.lock().await.evict(PROJECT);
    assert_eq!(code(call_crud(&state, &valid).await), "UnlockRequired");
    assert!(state.grants.lock().await.is_empty());
    unlock_fixture(&state, PROJECT, &MASTER).await;
    let mut rootless = fixture.scope.clone();
    rootless.project_root = PathBuf::new();
    fixture.grant(&state, GrantAction::CreateProfile).await;
    let request = crud_request(method, &rootless, json!({"profile_name":"staging"}));
    assert_eq!(code(call_crud(&state, &request).await), "MetadataInvalid");

    let shared = Fixture::for_project(SHARED_PROJECT, "@shared", "default")?;
    let shared_state = shared.state(GrantAction::CreateProfile).await;
    let request = crud_request(method, &shared.scope, json!({"profile_name":"staging"}));
    assert_eq!(code(call_crud(&shared_state, &request).await), "MetadataInvalid");

    let db = fixture.store();
    db.connection().execute_batch(
        "CREATE TRIGGER refuse_profile_audit BEFORE INSERT ON audit_log
         WHEN NEW.action = 'PROFILE_CREATE' BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
    )?;
    fixture.grant(&state, GrantAction::CreateProfile).await;
    assert_eq!(code(call_crud(&state, &valid).await), "CorruptDb");
    assert!(db.get_profile_by_name(PROJECT, "staging")?.is_none());
    assert_eq!(
        db.connection().query_row("SELECT count(*) FROM keys", [], |row| row.get::<_, u32>(0))?,
        3
    );
    Ok(())
}

#[tokio::test]
async fn delete_secret_requires_exact_confirmation_and_one_grant_in_both_vault_types()
-> Result<(), Box<dyn std::error::Error>> {
    for (project, project_name, profile) in
        [(PROJECT, "fixture", "dev"), (SHARED_PROJECT, "@shared", "default")]
    {
        let fixture = Fixture::for_project(project, project_name, profile)?;
        let mut import = fixture.import(&format!("TOKEN={CANARY}\n"), false);
        let mut scope = fixture.scope.clone();
        if project == SHARED_PROJECT {
            scope.project_root = PathBuf::new();
            import.scope = scope.clone();
        }
        import_dotenv_with_master(&import, &MASTER, 1)?;
        let db = fixture.store();
        db.set_profile_dangerous(project, profile, true)?;
        let method = crate::AgentMethod::DeleteSecret;
        let invalid = crud_request(
            method,
            &scope,
            json!({
                "secret_name": "TOKEN", "source": "user-local", "confirmation": CANARY,
            }),
        );
        let valid = crud_request(
            method,
            &scope,
            json!({
                "secret_name": "TOKEN", "source": "user-local", "confirmation": profile,
            }),
        );
        let state = fixture.state(GrantAction::CopySecretToShared).await;
        assert_eq!(code(call_crud(&state, &valid).await), "GrantRequired");
        fixture.grant(&state, GrantAction::DeleteSecret).await;
        assert_eq!(code(call_crud(&state, &invalid).await), "ConfirmationFailed");
        assert!(db.get_active_secret(project, PROFILE, "TOKEN", "user-local")?.is_some());
        assert!(state.grants.lock().await.is_empty());
        assert_eq!(code(call_crud(&state, &valid).await), "GrantRequired");

        fixture.grant(&state, GrantAction::DeleteSecret).await;
        assert_eq!(
            success(call_crud(&state, &valid).await),
            json!({
                "secret_name": "TOKEN", "source": "user-local", "version": 1, "deleted": true,
            })
        );
        assert!(state.grants.lock().await.is_empty());
        let secret =
            db.get_secret_by_source(project, PROFILE, "TOKEN", "user-local")?.ok_or("tombstone")?;
        assert_eq!(secret.state, "deleted");
        assert!(db.get_blob(&secret.id, 1)?.is_some());
        fixture.grant(&state, GrantAction::DeleteSecret).await;
        assert_eq!(code(call_crud(&state, &valid).await), "SecretNotFound");
        let audit = db.list_audit_rows_since(project, PROFILE, 0)?;
        assert_eq!(audit.iter().filter(|row| row.action == "DELETE").count(), 1);
        assert!(db.connection().query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM audit_log WHERE instr(metadata_json, ?1) > 0)",
            [CANARY],
            |row| row.get::<_, bool>(0),
        )?);
        assert!(db.verify_audit_chain_read_only(project, &AUDIT)?.hmac_ok);
    }
    Ok(())
}

#[tokio::test]
async fn copy_to_shared_requires_both_unlocks_and_rotates_only_with_explicit_overwrite()
-> Result<(), Box<dyn std::error::Error>> {
    const DEST_PROFILE: &str = "lk_prof_global_default";
    const DEST_MASTER: KeyBytes = [22; 32];
    const DEST_AUDIT: KeyBytes = [23; 32];
    let fixture = Fixture::new()?;
    let method = crate::AgentMethod::CopySecretToShared;
    let db = fixture.store();
    db.insert_project_if_absent(SHARED_PROJECT, "@shared", 1)?;
    db.insert_profile_if_absent(DEST_PROFILE, SHARED_PROJECT, "default", false, 1)?;
    insert_wrapped_keys(&db, SHARED_PROJECT, DEST_PROFILE, &DEST_MASTER, &DEST_AUDIT)?;
    import_dotenv_with_master(&fixture.import(&format!("TOKEN={CANARY}\n"), false), &MASTER, 2)?;
    db.set_profile_dangerous(PROJECT, "dev", true)?;
    let unconfirmed = crud_request(method, &fixture.scope, json!({"secret_name":"TOKEN"}));
    let create = crud_request(
        method,
        &fixture.scope,
        json!({
            "secret_name": "TOKEN", "confirmation": "dev",
        }),
    );
    let rotate = crud_request(
        method,
        &fixture.scope,
        json!({
            "secret_name": "TOKEN", "source": "user-local", "overwrite": true, "confirmation": "dev",
        }),
    );
    let state = fixture.state(GrantAction::CopySecretToShared).await;

    let locked = call_crud(&state, &create).await;
    assert!(
        matches!(locked, ResponseEnvelope::Error(e) if e.error == "UnlockRequired" && e.message.contains("unlock the Global Vault"))
    );
    assert!(state.grants.lock().await.is_empty());
    assert!(
        db.get_secret_by_source(SHARED_PROJECT, DEST_PROFILE, "TOKEN", "user-local")?.is_none()
    );
    state.unlock_cache.lock().await.evict(PROJECT);
    unlock_fixture(&state, SHARED_PROJECT, &DEST_MASTER).await;
    fixture.grant(&state, GrantAction::CopySecretToShared).await;
    let locked = call_crud(&state, &create).await;
    assert!(
        matches!(locked, ResponseEnvelope::Error(e) if e.error == "UnlockRequired" && e.message.contains("unlock the source vault"))
    );
    unlock_fixture(&state, PROJECT, &MASTER).await;
    fixture.grant(&state, GrantAction::CopySecretToShared).await;
    assert_eq!(code(call_crud(&state, &unconfirmed).await), "ConfirmationFailed");
    fixture.grant(&state, GrantAction::CopySecretToShared).await;
    assert_eq!(
        success(call_crud(&state, &create).await),
        json!({
            "target_project_id": SHARED_PROJECT, "target_profile_id": DEST_PROFILE,
            "secret_name": "TOKEN", "version": 1, "action": "create",
        })
    );
    assert!(state.grants.lock().await.is_empty());
    fixture.grant(&state, GrantAction::CopySecretToShared).await;
    assert_eq!(code(call_crud(&state, &create).await), "SecretAlreadyExists");
    db.connection().execute_batch(
        "CREATE TRIGGER refuse_source_copy_audit BEFORE INSERT ON audit_log
         WHEN NEW.action = 'SECRET_COPY' AND NEW.project_id = 'lk_proj_mutation'
         BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
    )?;
    fixture.grant(&state, GrantAction::CopySecretToShared).await;
    assert_eq!(code(call_crud(&state, &rotate).await), "CorruptDb");
    let retained = db
        .get_active_secret(SHARED_PROJECT, DEST_PROFILE, "TOKEN", "user-local")?
        .ok_or("target after audit rollback")?;
    assert_eq!(retained.current_version, 1);
    assert!(db.get_secret_version(&retained.id, 2)?.is_none());
    db.connection().execute_batch("DROP TRIGGER refuse_source_copy_audit")?;
    fixture.grant(&state, GrantAction::CopySecretToShared).await;
    assert_eq!(success(call_crud(&state, &rotate).await)["action"], "rotate");
    assert!(state.grants.lock().await.is_empty());
    let target = db
        .get_active_secret(SHARED_PROJECT, DEST_PROFILE, "TOKEN", "user-local")?
        .ok_or("target")?;
    assert_eq!(target.current_version, 2);
    assert_eq!(db.get_secret_version(&target.id, 1)?.ok_or("previous")?.state, "deprecated");
    let value =
        crate::reveal::decrypt_secret(&db, SHARED_PROJECT, DEST_PROFILE, &target, 2, &DEST_MASTER)?;
    assert_eq!(value.as_str(), CANARY);
    let source = db.get_active_secret(PROJECT, PROFILE, "TOKEN", "user-local")?.ok_or("source")?;
    assert_eq!(source.current_version, 1);
    for (project, profile, audit_key) in
        [(PROJECT, PROFILE, AUDIT), (SHARED_PROJECT, DEST_PROFILE, DEST_AUDIT)]
    {
        let audit = db.list_audit_rows_since(project, profile, 0)?;
        assert_eq!(audit.iter().filter(|row| row.action == "SECRET_COPY").count(), 2);
        assert!(db.connection().query_row(
            "SELECT NOT EXISTS (SELECT 1 FROM audit_log WHERE instr(metadata_json, ?1) > 0)",
            [CANARY],
            |row| row.get::<_, bool>(0),
        )?);
        assert!(db.verify_audit_chain_read_only(project, &audit_key)?.hmac_ok);
    }
    Ok(())
}

#[tokio::test]
async fn copy_to_shared_rejects_stale_sources_and_invalid_destinations_without_writes()
-> Result<(), Box<dyn std::error::Error>> {
    const TARGET: &str = "lk_prof_global_default";
    let fixture = Fixture::new()?;
    let db = fixture.store();
    let action = GrantAction::CopySecretToShared;
    let state = fixture.state(action).await;
    let method = crate::AgentMethod::CopySecretToShared;
    let request = crud_request(method, &fixture.scope, json!({"secret_name":"TOKEN"}));
    import_dotenv_with_master(&fixture.import(&format!("TOKEN={CANARY}\n"), false), &MASTER, 2)?;
    let original = db
        .get_active_secret(PROJECT, PROFILE, "TOKEN", "user-local")?
        .ok_or("source not stored")?;
    assert_eq!(code(call_crud(&state, &request).await), "SharedVaultNotInitialized");
    db.insert_project_if_absent(SHARED_PROJECT, "@shared", 1)?;
    unlock_fixture(&state, SHARED_PROJECT, &MASTER).await;

    fixture.grant(&state, action).await;
    assert_eq!(code(call_crud(&state, &request).await), "ProfileNotFound");
    db.insert_profile_if_absent(TARGET, SHARED_PROJECT, "default", true, 1)?;
    insert_wrapped_keys(&db, SHARED_PROJECT, TARGET, &MASTER, &AUDIT)?;
    fixture.grant(&state, action).await;
    assert_eq!(code(call_crud(&state, &request).await), "ConfirmationFailed");
    db.set_profile_dangerous(SHARED_PROJECT, "default", false)?;

    let foreign = fixture.directory.path().join("different.db");
    let _foreign_store = Store::open(&foreign)?;
    let mut pinned =
        UnlockEntry::new(MASTER.to_vec(), 0, Duration::from_secs(60), UnlockMethod::Passphrase);
    pinned.store_identity = Some(crate::keys::StoreFileIdentity::capture(&foreign)?.1);
    state.unlock_cache.lock().await.insert(SHARED_PROJECT.to_owned(), pinned);
    fixture.grant(&state, action).await;
    assert_eq!(code(call_crud(&state, &request).await), "AccessDenied");
    unlock_fixture(&state, SHARED_PROJECT, &MASTER).await;

    for (field, value, expected) in [
        ("source", json!(CANARY), "InvalidReference"),
        ("source", json!("team-managed"), "SecretNotFound"),
        ("secret_name", json!("invalid name"), "InvalidSecretName"),
    ] {
        let mut request = request.clone();
        request.payload[field] = value;
        fixture.grant(&state, action).await;
        assert_eq!(code(call_crud(&state, &request).await), expected);
        assert!(state.grants.lock().await.is_empty());
    }

    db.set_secret_expiry_policy(
        &original.id,
        locket_store::SecretExpiryPolicy { expires_at: Some(5), rotate_after_days: None },
        original.updated_at,
    )?;
    fixture.grant(&state, action).await;
    assert_eq!(code(call_crud(&state, &request).await), "MetadataInvalid");
    db.set_secret_expiry_policy(
        &original.id,
        locket_store::SecretExpiryPolicy { expires_at: None, rotate_after_days: None },
        original.updated_at,
    )?;
    db.connection().execute(
        "UPDATE secret_versions SET state = 'deprecated', deprecated_at = 5 WHERE secret_id = ?1",
        [&original.id],
    )?;
    fixture.grant(&state, action).await;
    assert_eq!(code(call_crud(&state, &request).await), "SecretVersionExpired");
    db.connection().execute(
        "UPDATE secret_versions SET state = 'current', deprecated_at = NULL WHERE secret_id = ?1",
        [&original.id],
    )?;
    db.connection().execute(
        "INSERT INTO secrets(id,project_id,profile_id,name,source,origin,required,current_version,state,created_at,updated_at,deleted_at)
         VALUES ('target-tombstone',?1,?2,'TOKEN','user-local','manual',0,1,'deleted',1,1,1)",
        [SHARED_PROJECT, TARGET],
    )?;
    let mut overwrite = request.clone();
    overwrite.payload["overwrite"] = json!(true);
    fixture.grant(&state, action).await;
    assert_eq!(code(call_crud(&state, &overwrite).await), "SecretDeleted");
    assert_eq!(
        db.get_secret_by_source(SHARED_PROJECT, TARGET, "TOKEN", "user-local")?
            .ok_or("tombstone was lost")?
            .state,
        "deleted"
    );
    assert!(db.get_active_secret(SHARED_PROJECT, TARGET, "TOKEN", "user-local")?.is_none());
    assert_eq!(db.list_recent_audit_actions(SHARED_PROJECT, 5)?, Vec::<String>::new());
    assert_eq!(db.get_active_secret(PROJECT, PROFILE, "TOKEN", "user-local")?, Some(original));
    Ok(())
}

#[tokio::test]
async fn policy_create_rename_delete_keep_grant_snapshots_in_sync_with_durable_authority()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let path = fixture.scope.project_root.join("locket.toml");
    let original = std::fs::read(&path)?;
    let action = GrantAction::ApplyPolicy;
    let method = crate::AgentMethod::ApplyPolicy;
    let state = fixture.state(action).await;
    let store = fixture.store();
    let mut request = fixture.policy();
    request.mode = "create".into();
    request.original_name.clear();
    assert_eq!(
        code(handle_apply_policy(&envelope(method, &request), &state, NOW).await),
        "SecretAlreadyExists"
    );
    request.mode = "edit".into();
    request.original_name = "missing".into();
    assert_eq!(
        code(handle_apply_policy(&envelope(method, &request), &state, NOW).await),
        "PolicyNotFound"
    );
    request.original_name = "dev".into();
    request.policy.optional_secrets = request.policy.required_secrets.clone();
    assert_eq!(
        code(handle_apply_policy(&envelope(method, &request), &state, NOW).await),
        "MetadataInvalid"
    );
    assert!(state.command_policies.lock().await.is_empty());
    assert_eq!(std::fs::read(&path)?, original);
    assert!(store.get_command_policy_index(PROJECT, "dev")?.is_none());

    let mut raw = String::from_utf8(original)?;
    raw = raw.replace("['ide']", "['parent', { file = '.env' }, 'compose', 'ide']");
    std::fs::write(&path, raw)?;
    request.policy.optional_secrets.clear();
    request.policy.allowed_secrets.push("SECOND_TOKEN".into());
    request.policy.command_kind = "shell".into();
    request.policy.command_preview = "printf 'fixture'".into();
    assert!(matches!(
        handle_apply_policy(&envelope(method, &request), &state, NOW).await,
        ResponseEnvelope::Success(_)
    ));
    let patched = PolicyDocument::from_toml_str(&std::fs::read_to_string(&path)?)?;
    assert_eq!(
        patched.commands["dev"].optional_secrets.iter().map(SecretName::as_str).collect::<Vec<_>>(),
        ["SECOND_TOKEN"]
    );
    assert_eq!(patched.commands["dev"].external_env_sources.len(), 4);

    request.policy.name = "renamed".into();
    assert!(matches!(
        handle_apply_policy(&envelope(method, &request), &state, NOW + 1).await,
        ResponseEnvelope::Success(_)
    ));
    let snapshots = state.command_policies.lock().await;
    assert_eq!(snapshots.len(), 1);
    assert_eq!(snapshots[0].name, "renamed");
    assert_eq!(snapshots[0].command_kind, "shell");
    drop(snapshots);
    assert!(store.get_command_policy_index(PROJECT, "dev")?.is_none());
    assert!(store.get_command_policy_index(PROJECT, "renamed")?.is_some());

    request.mode = "delete".into();
    request.original_name.clear();
    assert!(matches!(
        handle_apply_policy(&envelope(method, &request), &state, NOW + 2).await,
        ResponseEnvelope::Success(_)
    ));
    assert!(state.command_policies.lock().await.is_empty());
    assert!(store.get_command_policy_index(PROJECT, "renamed")?.is_none());
    assert!(PolicyDocument::from_toml_str(&std::fs::read_to_string(path)?)?.commands.is_empty());
    assert_eq!(store.list_recent_audit_actions(PROJECT, 10)?, vec!["POLICY_UPDATE"; 3]);
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    Ok(())
}

#[test]
fn dotenv_no_overwrite_keeps_prior_ciphertext_and_only_audits_new_names()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    import_dotenv_with_master(&fixture.import(&format!("TOKEN={CANARY}\n"), false), &MASTER, 1)?;
    let store = fixture.store();
    let original = store
        .get_active_secret(PROJECT, PROFILE, "TOKEN", "user-local")?
        .ok_or("original source missing")?;
    let blob = store.get_blob(&original.id, 1)?.ok_or("original ciphertext missing")?;
    let import = fixture.import("TOKEN=unexpected\nNEW_TOKEN=new\n", false);
    let applied = import_dotenv_with_master(&import, &MASTER, 2)?;
    assert_eq!((applied.imported, applied.skipped, applied.overwritten), (1, 1, 0));
    assert_eq!(store.get_active_secret(PROJECT, PROFILE, "TOKEN", "user-local")?, Some(original));
    assert_eq!(store.get_blob(&blob.secret_id, 1)?, Some(blob));
    let rows = store.list_audit_rows_since(PROJECT, PROFILE, 0)?;
    assert!(rows.iter().all(|row| row.action == "IMPORT"));
    let names: Vec<_> = rows.iter().filter_map(|row| row.secret_name.as_deref()).collect();
    assert_eq!(names, ["TOKEN", "NEW_TOKEN"]);
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    Ok(())
}

#[tokio::test]
async fn promote_links_under_alias_detects_import_duplicates_and_warns_before_shared_delete()
-> Result<(), Box<dyn std::error::Error>> {
    const DEST_PROFILE: &str = "lk_prof_global_default";
    const DEST_MASTER: KeyBytes = [22; 32];
    const DEST_AUDIT: KeyBytes = [23; 32];
    let fixture = Fixture::new()?;
    let db = fixture.store();
    db.insert_project_if_absent(SHARED_PROJECT, "@shared", 1)?;
    db.insert_profile_if_absent(DEST_PROFILE, SHARED_PROJECT, "default", false, 1)?;
    insert_wrapped_keys(&db, SHARED_PROJECT, DEST_PROFILE, &DEST_MASTER, &DEST_AUDIT)?;
    let state = fixture.state(GrantAction::ImportDotenv).await;
    unlock_fixture(&state, SHARED_PROJECT, &DEST_MASTER).await;

    // Import RPC_URL into project with @shared unlocked so local dedup tag is recorded.
    let rpc_url = "https://eth-mainnet.example.invalid/v2/shared-rpc-canary";
    let import_req = fixture.import(&format!("RPC_URL={rpc_url}\n"), false);
    assert!(matches!(
        handle_import_dotenv(&envelope(crate::AgentMethod::ImportDotenv, &import_req), &state, NOW)
            .await,
        ResponseEnvelope::Success(_)
    ));

    // Promote RPC_URL -> @shared/ALCHEMY_MAINNET_RPC with replace_with_link=true.
    fixture.grant(&state, GrantAction::CopySecretToShared).await;
    let promote = crud_request(
        crate::AgentMethod::CopySecretToShared,
        &fixture.scope,
        json!({
            "secret_name": "RPC_URL",
            "target_name": "ALCHEMY_MAINNET_RPC",
            "replace_with_link": true,
        }),
    );
    let promoted = success(call_crud(&state, &promote).await);
    assert_eq!(promoted["secret_name"], "ALCHEMY_MAINNET_RPC");
    assert_eq!(promoted["linked"], true);

    // Project local user-local copy is tombstoned and replaced by active shared-link.
    let store = fixture.store();
    assert!(store.get_active_secret(PROJECT, PROFILE, "RPC_URL", "user-local")?.is_none());
    let list_rows = store.list_active_secret_metadata_by_profile(PROJECT, PROFILE)?;
    assert_eq!(list_rows.len(), 1);
    assert_eq!(list_rows[0].name, "RPC_URL");
    assert_eq!(list_rows[0].source, "shared-link");
    assert_eq!(list_rows[0].linked_target_name.as_deref(), Some("ALCHEMY_MAINNET_RPC"));

    // Reveal through the project follows the live link to @shared.
    fixture.grant(&state, GrantAction::Reveal).await;
    let reveal_req = RequestEnvelope::new(
        "rev-link",
        crate::AgentMethod::Reveal,
        json!({
            "store_path": fixture.scope.store_path,
            "project_id": PROJECT,
            "profile_id": PROFILE,
            "secret_name": "RPC_URL",
            "grant_id": fixture.scope.grant_id,
            "binding": fixture.scope.binding,
        }),
    );
    let revealed = success(crate::reveal::handle_reveal(&reveal_req, &state, NOW).await);
    assert_eq!(revealed["value"], rpc_url);

    // Dry-run import of the same URL under a different variable name flags the @shared match.
    fixture.grant(&state, GrantAction::ImportDotenv).await;
    let mut preview = fixture.import(&format!("MAINNET_RPC_URL={rpc_url}\n"), false);
    preview.dry_run = true;
    let preview_res = success(
        handle_import_dotenv(&envelope(crate::AgentMethod::ImportDotenv, &preview), &state, NOW)
            .await,
    );
    let matches = preview_res["duplicate_matches"].as_array().ok_or("no matches")?;
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["local_name"], "MAINNET_RPC_URL");
    assert_eq!(matches[0]["match_kind"], "shared");
    assert_eq!(matches[0]["matched_secret_name"], "ALCHEMY_MAINNET_RPC");

    // Deleting @shared/ALCHEMY_MAINNET_RPC without unlink_all fails with LinkedSecretInUse.
    let shared_secret = store
        .get_active_secret(SHARED_PROJECT, DEST_PROFILE, "ALCHEMY_MAINNET_RPC", "user-local")?
        .ok_or("shared secret missing")?;
    assert_eq!(store.list_shared_secret_usages(&shared_secret.id)?.len(), 1);
    let shared_scope = MutationScope {
        store_path: fixture.scope.store_path.clone(),
        project_root: PathBuf::new(),
        project_id: SHARED_PROJECT.into(),
        profile_id: DEST_PROFILE.into(),
        grant_id: fixture.scope.grant_id.clone(),
        binding: fixture.scope.binding.clone(),
        allow_explicit_profile: false,
    };
    unlock_pinned(&state, &fixture.scope, &MASTER).await?;
    let shared_fixture = Fixture { directory: fixture.directory, scope: shared_scope.clone() };
    shared_fixture.grant(&state, GrantAction::DeleteSecret).await;
    let blocked_req = crud_request(
        crate::AgentMethod::DeleteSecret,
        &shared_scope,
        json!({ "secret_name": "ALCHEMY_MAINNET_RPC", "source": "user-local" }),
    );
    assert_eq!(code(call_crud(&state, &blocked_req).await), "LinkedSecretInUse");

    // Deleting with unlink_all=true atomically tombstones @shared and removes all links.
    shared_fixture.grant(&state, GrantAction::DeleteSecret).await;
    let allow_req = crud_request(
        crate::AgentMethod::DeleteSecret,
        &shared_scope,
        json!({ "secret_name": "ALCHEMY_MAINNET_RPC", "source": "user-local", "unlink_all": true }),
    );
    let deleted = success(call_crud(&state, &allow_req).await);
    assert_eq!(deleted["unlinked_count"], 1);
    assert_eq!(store.list_active_secret_metadata_by_profile(PROJECT, PROFILE)?.len(), 0);
    Ok(())
}

async fn seed_shared_vault(
    fixture: &Fixture,
    state: &crate::AgentSocketState,
) -> Result<MutationScope, Box<dyn std::error::Error>> {
    let scope = MutationScope {
        project_root: PathBuf::new(),
        project_id: SHARED_PROJECT.into(),
        profile_id: "lk_prof_global_default".into(),
        ..fixture.scope.clone()
    };
    let store = fixture.store();
    store.insert_project_if_absent(SHARED_PROJECT, "@shared", 1)?;
    store.insert_profile_if_absent(&scope.profile_id, SHARED_PROJECT, "default", false, 1)?;
    insert_wrapped_keys(&store, SHARED_PROJECT, &scope.profile_id, &MASTER, &AUDIT)?;
    unlock_fixture(state, SHARED_PROJECT, &MASTER).await;
    Ok(scope)
}

async fn set_link_fixture_value(
    state: &crate::AgentSocketState,
    scope: &MutationScope,
    name: &str,
    source: &str,
    value: &str,
) -> Value {
    use crate::set_secret::handle_set_secret;

    grant_scope(state, scope, GrantAction::SetSecret).await;
    let request = crud_request(
        AgentMethod::SetSecret,
        scope,
        json!({"secret_name": name, "source": source, "value": value}),
    );
    let result = success(handle_set_secret(&request, state, NOW).await);
    assert!(!result.to_string().contains(value));
    result
}

async fn link_fixture_token(state: &crate::AgentSocketState, fixture: &Fixture) -> Value {
    fixture.grant(state, GrantAction::LinkSecret).await;
    let request = crud_request(
        AgentMethod::LinkSecret,
        &fixture.scope,
        json!({"local_name":"TOKEN", "target_secret_name":"GLOBAL_TOKEN", "confirmation":"dev"}),
    );
    success(call_crud(state, &request).await)
}

#[tokio::test]
async fn shared_link_mutations_list_metadata_and_enforce_dangerous_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::shared_links::{handle_list_duplicates, handle_list_shared_usages};
    use locket_core::privacy_alias;

    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::LinkSecret).await;
    let missing_vault = crud_request(
        AgentMethod::LinkSecret,
        &fixture.scope,
        json!({"local_name":"TOKEN", "target_secret_name":"GLOBAL_TOKEN"}),
    );
    assert_eq!(code(call_crud(&state, &missing_vault).await), "SharedVaultNotInitialized");
    let shared = seed_shared_vault(&fixture, &state).await?;
    let target =
        set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", CANARY).await;
    let local =
        set_link_fixture_value(&state, &fixture.scope, "REPEAT_TOKEN", "user-local", CANARY).await;
    let store = fixture.store();
    store.set_profile_dangerous(PROJECT, "dev", true)?;

    let link = link_fixture_token(&state, &fixture).await;
    assert_eq!(link["local_name"], "TOKEN");
    assert_eq!(link["target_secret_id"], target["secret_id"]);

    let usages = |redact_names| {
        let request = envelope(
            AgentMethod::ListSharedUsages,
            &json!({
                "store_path": fixture.scope.store_path,
                "target_secret_id": target["secret_id"],
                "redact_names": redact_names,
            }),
        );
        let result = success(handle_list_shared_usages(&request, &state));
        assert!(!result.to_string().contains(CANARY));
        result
    };
    let visible = usages(false);
    assert_eq!(visible["usages"][0]["link_id"], link["link_id"]);
    assert_eq!(visible["usages"][0]["project_name"], "fixture");
    assert_eq!(visible["usages"][0]["profile_name"], "dev");
    assert_eq!(visible["usages"][0]["local_name"], "TOKEN");
    assert_eq!(visible["usages"][0]["target_secret_name"], "GLOBAL_TOKEN");
    let redacted = usages(true);
    let usage = &redacted["usages"][0];
    assert_eq!(usage["project_name"], privacy_alias("project", "fixture"));
    assert_eq!(usage["profile_name"], privacy_alias("profile", "dev"));
    assert_eq!(usage["local_name"], privacy_alias("secret", "TOKEN"));
    assert_eq!(usage["target_secret_name"], privacy_alias("secret", "GLOBAL_TOKEN"));

    for redact_names in [false, true] {
        let request = envelope(
            AgentMethod::ListDuplicates,
            &json!({"store_path": fixture.scope.store_path, "redact_names": redact_names}),
        );
        let result = success(handle_list_duplicates(&request, &state));
        let serialized = result.to_string();
        assert!(!serialized.contains(CANARY));
        assert!(!serialized.contains("dedup_tag"));
        assert_eq!(result["groups"].as_array().unwrap().len(), 1);
        let members = result["groups"][0]["members"].as_array().unwrap();
        assert_eq!(members.len(), 2);
        assert!(members.iter().any(|member| member["secret_id"] == target["secret_id"]));
        let local_member = members.iter().find(|m| m["secret_id"] == local["secret_id"]).unwrap();
        for (field, kind, name) in [
            ("project_name", "project", "fixture"),
            ("profile_name", "profile", "dev"),
            ("name", "secret", "REPEAT_TOKEN"),
        ] {
            let expected = if redact_names { privacy_alias(kind, name) } else { name.into() };
            assert_eq!(local_member[field], expected);
        }
    }

    for confirmation in [None, Some("default"), Some("dev")] {
        fixture.grant(&state, GrantAction::UnlinkSecret).await;
        let request = crud_request(
            AgentMethod::UnlinkSecret,
            &fixture.scope,
            json!({"local_name":"TOKEN", "confirmation":confirmation}),
        );
        let response = call_crud(&state, &request).await;
        if confirmation == Some("dev") {
            assert_eq!(success(response)["unlinked"], true);
        } else {
            assert_eq!(code(response), "ConfirmationFailed");
            assert!(store.resolve_active_secret_link(PROJECT, PROFILE, "TOKEN")?.is_some());
        }
    }
    assert_eq!(usages(false)["usages"], json!([]));

    link_fixture_token(&state, &fixture).await;
    unlock_pinned(&state, &fixture.scope, &MASTER).await?;
    for (unlink_all, confirmation, expected_error) in [
        (false, None, Some("LinkedSecretInUse")),
        (true, None, Some("ConfirmationFailed")),
        (true, Some("default"), Some("ConfirmationFailed")),
        (true, Some("dev"), None),
    ] {
        grant_scope(&state, &shared, GrantAction::DeleteSecret).await;
        let request = crud_request(
            AgentMethod::DeleteSecret,
            &shared,
            json!({
                "secret_name":"GLOBAL_TOKEN", "source":"user-local",
                "unlink_all":unlink_all, "confirmation":confirmation,
            }),
        );
        let deletion = call_crud(&state, &request).await;
        if let Some(error) = expected_error {
            assert_eq!(code(deletion), error);
            assert!(store.resolve_active_secret_link(PROJECT, PROFILE, "TOKEN")?.is_some());
        } else {
            assert_eq!(success(deletion)["unlinked_count"], 1);
        }
    }
    assert_eq!(usages(false)["usages"], json!([]));
    assert!(store.get_secret_link(PROJECT, PROFILE, "TOKEN")?.is_none());
    assert!(
        store
            .get_active_secret(SHARED_PROJECT, &shared.profile_id, "GLOBAL_TOKEN", "user-local")?
            .is_none()
    );
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn resolve_reference_obeys_shared_link_precedence_and_global_vault_lock()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::resolve::handle_resolve;

    let fixture = Fixture::new()?;
    apply_policy_with_master(&fixture.policy(), &MASTER, 1)?;
    let state = fixture
        .state(GrantAction::SetSecret)
        .await
        .with_canonical_store_path(fixture.scope.store_path.clone());
    let shared = seed_shared_vault(&fixture, &state).await?;
    set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", CANARY).await;
    link_fixture_token(&state, &fixture).await;
    let store = fixture.store();
    for (source, value) in [
        ("team-managed", "team-fixture"),
        ("user-local", "personal-fixture"),
        ("machine-local", "machine-fixture"),
    ] {
        set_link_fixture_value(&state, &fixture.scope, "TOKEN", source, value).await;
    }
    fixture.grant(&state, GrantAction::ResolveReference).await;
    let resolve = crud_request(
        AgentMethod::ResolveReference,
        &fixture.scope,
        json!({"reference":"lk://dev/TOKEN", "policy_name":"dev"}),
    );
    for (source, expected) in
        [("machine-local", "machine-fixture"), ("user-local", "personal-fixture")]
    {
        let result = success(handle_resolve(&resolve, &state, NOW).await);
        assert_eq!(result["value"], expected);
        let secret = store.get_active_secret(PROJECT, PROFILE, "TOKEN", source)?.unwrap();
        store.tombstone_secret(&secret.id, 2_000)?;
    }
    let live = locket_platform::current_process_binding()?;
    let binding = crate::GrantBinding::new(live.pid, live.process_start_time);
    let peer = crate::PeerIdentity::new(state.daemon_uid, Some(binding.pid), 0);
    for id in [PROJECT, SHARED_PROJECT] {
        let master = state.unlock_cache.lock().await.lookup(id).unwrap().key_bytes().to_vec();
        state.unlock_cache.lock().await.insert(
            id.into(),
            UnlockEntry::new_zeroizing(
                zeroize::Zeroizing::new(master),
                0,
                Duration::from_secs(60),
                Some(Duration::from_secs(10)),
                UnlockMethod::Passphrase,
            ),
        );
    }
    let now = crate::server::current_unix_nanos();
    let grant = RequestEnvelope::new(
        "grant",
        AgentMethod::RequestGrant,
        json!({
            "project_id": PROJECT, "profile_id": PROFILE, "action": "ResolveReference",
            "ttl_seconds": 45, "binding": binding, "policy_name": "dev",
        }),
    );
    tokio::time::advance(Duration::from_secs(6)).await;
    let grant = success(crate::dispatch_with_peer(&grant, &state, Some(peer)).await);
    let mut valid_resolve = resolve.clone();
    valid_resolve.payload["grant_id"] = grant["grant_id"].clone();
    valid_resolve.payload["binding"] = json!(binding);
    for id in [PROJECT, SHARED_PROJECT] {
        let status = state.status_snapshot_for_project(id, now).await;
        assert_eq!(
            status.unlock_ttl_seconds,
            Some(4),
            "grant and status must leave {id} unchanged"
        );
    }
    let linked = success(crate::dispatch_with_peer(&valid_resolve, &state, Some(peer)).await);
    assert_eq!(linked["value"], CANARY);
    for id in [PROJECT, SHARED_PROJECT] {
        let status = state.status_snapshot_for_project(id, now).await;
        assert_eq!(status.unlock_ttl_seconds, Some(10), "linked delivery must renew {id}");
    }

    state.unlock_cache.lock().await.evict(SHARED_PROJECT);
    let locked = handle_resolve(&resolve, &state, NOW).await;
    assert!(!serde_json::to_string(&locked)?.contains(CANARY));
    assert_eq!(code(locked), "UnlockRequired");

    fixture.grant(&state, GrantAction::UnlinkSecret).await;
    let unlink =
        crud_request(AgentMethod::UnlinkSecret, &fixture.scope, json!({"local_name":"TOKEN"}));
    assert_eq!(success(call_crud(&state, &unlink).await)["unlinked"], true);
    fixture.grant(&state, GrantAction::ResolveReference).await;
    let team = success(handle_resolve(&resolve, &state, NOW).await);
    assert_eq!(team["value"], "team-fixture");
    Ok(())
}

/// Reads `TOKEN` through `ResolveReference` and `Reveal`, each with a fresh
/// grant, as a value or an error code.
async fn read_token_both_ways(
    state: &crate::AgentSocketState,
    fixture: &Fixture,
) -> [Result<String, String>; 2] {
    let outcome = |response: ResponseEnvelope| match response {
        ResponseEnvelope::Success(success) => Ok(success.payload["value"].as_str().unwrap().into()),
        ResponseEnvelope::Error(error) => Err(error.error),
    };
    fixture.grant(state, GrantAction::ResolveReference).await;
    let resolve = crud_request(
        AgentMethod::ResolveReference,
        &fixture.scope,
        json!({"reference":"lk://dev/TOKEN", "policy_name":"dev"}),
    );
    let resolved = outcome(crate::resolve::handle_resolve(&resolve, state, NOW).await);
    fixture.grant(state, GrantAction::Reveal).await;
    let reveal = crud_request(AgentMethod::Reveal, &fixture.scope, json!({"secret_name":"TOKEN"}));
    let revealed = outcome(crate::reveal::handle_reveal(&reveal, state, NOW).await);
    [resolved, revealed]
}

#[tokio::test]
async fn reveal_resolve_and_the_store_resolver_pick_the_same_winner_across_sources()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    apply_policy_with_master(&fixture.policy(), &MASTER, 1)?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let shared = seed_shared_vault(&fixture, &state).await?;
    set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", "shared-fixture").await;
    link_fixture_token(&state, &fixture).await;
    let values = [
        ("team-managed", "team-fixture"),
        ("user-local", "personal-fixture"),
        ("machine-local", "machine-fixture"),
    ];
    for (source, value) in values {
        set_link_fixture_value(&state, &fixture.scope, "TOKEN", source, value).await;
    }
    let store = fixture.store();
    let link_target = store.get_active_secret(
        SHARED_PROJECT,
        &shared.profile_id,
        "GLOBAL_TOKEN",
        "user-local",
    )?;
    let link_target = link_target.unwrap();
    // The store resolver is what the CLI's value access and both import
    // paths use, and `locket run`'s batch selection is held to it by a CLI
    // test; its winner names the value every path serves.
    let store_winner = |store: &Store| -> Result<(String, String), Box<dyn std::error::Error>> {
        let winner = store.resolve_effective_secret(PROJECT, PROFILE, "TOKEN")?.unwrap();
        let value = if winner.linked {
            "shared-fixture"
        } else {
            values.iter().find(|(source, _)| *source == winner.secret.source).unwrap().1
        };
        Ok((winner.secret.id, value.to_owned()))
    };
    let set_expiry = |id: &str, expires_at: Option<i64>| {
        store.set_secret_expiry_policy(
            id,
            locket_store::SecretExpiryPolicy { expires_at, rotate_after_days: None },
            2_000,
        )
    };

    for (expected, next) in [
        ("machine-fixture", Some("machine-local")),
        ("personal-fixture", Some("user-local")),
        ("shared-fixture", None),
    ] {
        let (winner_id, winner_value) = store_winner(&store)?;
        assert_eq!(winner_value, expected);
        let both = read_token_both_ways(&state, &fixture).await;
        assert_eq!(both, [Ok(expected.to_owned()), Ok(expected.to_owned())], "{expected}");

        // An expired winner is refused, as `locket run` refuses it; no path
        // falls back to a live lower source.
        set_expiry(&winner_id, Some(5))?;
        let both = read_token_both_ways(&state, &fixture).await;
        assert_eq!(both, [Err("MetadataInvalid".into()), Err("MetadataInvalid".into())]);
        set_expiry(&winner_id, None)?;

        if let Some(source) = next {
            let secret = store.get_active_secret(PROJECT, PROFILE, "TOKEN", source)?.unwrap();
            store.tombstone_secret(&secret.id, 2_000)?;
        }
    }
    assert_eq!(store_winner(&store)?.0, link_target.id);

    fixture.grant(&state, GrantAction::UnlinkSecret).await;
    let unlink =
        crud_request(AgentMethod::UnlinkSecret, &fixture.scope, json!({"local_name":"TOKEN"}));
    assert_eq!(success(call_crud(&state, &unlink).await)["unlinked"], true);
    assert_eq!(store_winner(&store)?.1, "team-fixture");
    let both = read_token_both_ways(&state, &fixture).await;
    assert_eq!(both, [Ok("team-fixture".to_owned()), Ok("team-fixture".to_owned())]);
    Ok(())
}

#[tokio::test]
async fn dotenv_promotion_requires_both_grants_pinned_unlocks_and_target_confirmation()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::ImportDotenv).await;
    let mut request = fixture.import("ORDINARY=ordinary\nTOKEN=first\n", false);
    request.promote_to_shared.insert("TOKEN".into(), "GLOBAL_TOKEN".into());
    let call = |request: &ImportDotenvRequest| {
        let rpc = envelope(AgentMethod::ImportDotenv, request);
        let state = state.clone();
        async move { handle_import_dotenv(&rpc, &state, NOW).await }
    };
    assert_eq!(code(call(&request).await), "SharedVaultNotInitialized");

    let mut shared = seed_shared_vault(&fixture, &state).await?;
    shared.grant_id = Some("lk_grant_import_target".into());
    let store = fixture.store();
    store.set_profile_dangerous(SHARED_PROJECT, "default", true)?;
    unlock_pinned(&state, &fixture.scope, &MASTER).await?;

    request.dry_run = true;
    let preview = success(call(&request).await);
    assert_eq!(preview["promoted"], 1);
    assert_eq!(preview["imported"], 1);
    request.dry_run = false;
    assert_eq!(code(call(&request).await), "GrantRequired");

    request.target_grant_id.clone_from(&shared.grant_id);
    grant_scope(&state, &shared, GrantAction::CopySecretToShared).await;
    assert_eq!(code(call(&request).await), "UnlockRequired");
    unlock_pinned(&state, &shared, &MASTER).await?;
    grant_scope(&state, &shared, GrantAction::CopySecretToShared).await;
    assert_eq!(code(call(&request).await), "ConfirmationFailed");

    request.target_confirmation = Some("dev".into());
    grant_scope(&state, &shared, GrantAction::CopySecretToShared).await;
    assert_eq!(code(call(&request).await), "ConfirmationFailed");
    assert_eq!(store.list_active_secrets_by_profile(PROJECT, PROFILE)?, []);
    assert_eq!(store.list_active_secrets_by_profile(SHARED_PROJECT, &shared.profile_id)?, []);
    assert!(store.get_secret_link(PROJECT, PROFILE, "TOKEN")?.is_none());

    // A grant is scoped to one promotion attempt.
    request.target_confirmation = Some("default".into());
    assert_eq!(code(call(&request).await), "GrantRequired");
    grant_scope(&state, &shared, GrantAction::CopySecretToShared).await;
    let applied = success(call(&request).await);
    for key in ["imported", "overwritten", "skipped", "linked", "promoted"] {
        assert_eq!(applied[key], preview[key], "{key}");
    }

    // The source confirmation also works as a fallback for older clients.
    request.target_confirmation = None;
    request.confirmation = Some("default".into());
    grant_scope(&state, &shared, GrantAction::CopySecretToShared).await;
    assert_eq!(success(call(&request).await)["promoted"], 1);

    std::fs::write(&request.env_path, "TOKEN=second\n")?;
    grant_scope(&state, &shared, GrantAction::CopySecretToShared).await;
    assert_eq!(code(call(&request).await), "SecretAlreadyExists");
    request.overwrite = true;
    grant_scope(&state, &shared, GrantAction::CopySecretToShared).await;
    assert_eq!(success(call(&request).await)["promoted"], 1);
    assert_promotion_audits(
        &store,
        &shared.profile_id,
        "GLOBAL_TOKEN",
        &["create", "reuse", "rotate"],
    )?;
    Ok(())
}

#[tokio::test]
async fn copy_and_link_audits_created_reused_and_rotated_targets()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let shared = seed_shared_vault(&fixture, &state).await?;
    for (name, value, operation) in
        [("FIRST", "first", "create"), ("SECOND", "first", "reuse"), ("THIRD", "changed", "rotate")]
    {
        set_link_fixture_value(&state, &fixture.scope, name, "user-local", value).await;
        fixture.grant(&state, GrantAction::CopySecretToShared).await;
        let request = crud_request(
            AgentMethod::CopySecretToShared,
            &fixture.scope,
            json!({
                "secret_name": name, "target_name": "GLOBAL_TOKEN",
                "replace_with_link": true, "overwrite": operation == "rotate",
            }),
        );
        assert_eq!(success(call_crud(&state, &request).await)["action"], operation);
    }
    assert_promotion_audits(
        &fixture.store(),
        &shared.profile_id,
        "GLOBAL_TOKEN",
        &["create", "reuse", "rotate"],
    )?;
    Ok(())
}

fn assert_promotion_audits(
    store: &Store,
    target_profile: &str,
    target_name: &str,
    operations: &[&str],
) -> Result<(), Box<dyn std::error::Error>> {
    for (project_id, profile_id) in [(PROJECT, PROFILE), (SHARED_PROJECT, target_profile)] {
        assert!(store.verify_audit_chain_read_only(project_id, &AUDIT)?.hmac_ok);
        let rows: Vec<_> = store
            .list_exportable_audit_rows(project_id)?
            .into_iter()
            .filter(|row| row.action == "SECRET_PROMOTE")
            .collect();
        assert_eq!(rows.len(), operations.len());
        for (row, operation) in rows.iter().zip(operations) {
            let metadata: Value = serde_json::from_str(&row.metadata_json)?;
            assert_eq!(row.profile_id.as_deref(), Some(profile_id));
            assert_eq!(metadata["secret_name"], target_name);
            assert_eq!(metadata["operation"], *operation);
            assert_eq!(metadata["from_project_id"], PROJECT);
            assert_eq!(metadata["from_profile_id"], PROFILE);
            assert_eq!(metadata["to_project_id"], SHARED_PROJECT);
            assert_eq!(metadata["to_profile_id"], target_profile);
            assert_eq!(metadata["target_version"], if *operation == "rotate" { 2 } else { 1 });
        }
    }
    Ok(())
}

#[tokio::test]
async fn shared_cascade_rejects_stale_review_and_locked_consumer_before_audited_deletion()
-> Result<(), Box<dyn std::error::Error>> {
    const OTHER: &str = "lk_proj_other_consumer";
    const OTHER_PROFILE: &str = "lk_prof_other_consumer";
    const OTHER_AUDIT: KeyBytes = [18; 32];
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let shared = seed_shared_vault(&fixture, &state).await?;
    unlock_pinned(&state, &fixture.scope, &MASTER).await?;
    let target =
        set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", CANARY).await;
    let target_id = target["secret_id"].as_str().ok_or("missing target ID")?;
    let first_link = link_fixture_token(&state, &fixture).await;
    let store = fixture.store();
    let mut other_store = fixture.store();
    store.insert_project_if_absent(OTHER, "second consumer", 1)?;
    store.insert_profile_if_absent(OTHER_PROFILE, OTHER, "dev", false, 1)?;
    insert_wrapped_keys(&store, OTHER, OTHER_PROFILE, &MASTER, &OTHER_AUDIT)?;
    let other = MutationScope {
        project_id: OTHER.into(),
        profile_id: OTHER_PROFILE.into(),
        ..fixture.scope.clone()
    };
    let mut reviewed = vec![first_link["link_id"].as_str().ok_or("missing first link ID")?];
    // The second consumer linked the secret after Desktop reviewed the list.
    other_store.upsert_secret_link_with_audit(
        &SecretLinkRecord {
            id: "lk_link_second_consumer".into(),
            project_id: OTHER.into(),
            profile_id: OTHER_PROFILE.into(),
            local_name: "SECOND_TOKEN".into(),
            target_project_id: SHARED_PROJECT.into(),
            target_profile_id: shared.profile_id.clone(),
            target_secret_id: target_id.into(),
            created_at: 1,
            updated_at: 1,
        },
        None,
    )?;
    let delete = |ids: &[&str]| {
        let request = crud_request(
            AgentMethod::DeleteSecret,
            &shared,
            json!({
                "secret_name": "GLOBAL_TOKEN", "source": "user-local",
                "unlink_all": true, "expected_link_ids": ids,
            }),
        );
        let state = &state;
        let shared = &shared;
        async move {
            grant_scope(state, shared, GrantAction::DeleteSecret).await;
            call_crud(state, &request).await
        }
    };
    assert_eq!(code(delete(&reviewed).await), "LinkSetChanged");
    reviewed.push("lk_link_second_consumer");
    let ResponseEnvelope::Error(error) = delete(&reviewed).await else {
        return Err("locked consumer allowed deletion".into());
    };
    assert_eq!(error.error, "UnlockRequired");
    assert!(error.message.contains("second consumer"));
    assert_eq!(store.get_secret_by_id(target_id)?.ok_or("missing secret")?.state, "active");
    assert_eq!(store.list_shared_secret_usages(target_id)?.len(), 2);
    for project in [PROJECT, OTHER] {
        assert!(
            !store.list_recent_audit_actions(project, 10)?.iter().any(|a| a == "SECRET_UNLINK")
        );
    }

    unlock_pinned(&state, &other, &MASTER).await?;
    assert_eq!(success(delete(&reviewed).await)["unlinked_count"], 2);
    assert_eq!(store.list_shared_secret_usages(target_id)?, []);
    assert_eq!(store.get_secret_by_id(target_id)?.ok_or("missing secret")?.state, "deleted");
    for (project, key, local_name) in
        [(PROJECT, AUDIT, "TOKEN"), (OTHER, OTHER_AUDIT, "SECOND_TOKEN")]
    {
        assert!(store.verify_audit_chain_read_only(project, &key)?.hmac_ok);
        let rows = store.list_exportable_audit_rows(project)?;
        assert_eq!(rows.last().ok_or("missing unlink audit")?.action, "SECRET_UNLINK");
        assert_eq!(rows.last().and_then(|row| row.secret_name.as_deref()), Some(local_name));
    }
    Ok(())
}

#[tokio::test]
async fn dotenv_explicit_link_preview_matches_application() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let shared = seed_shared_vault(&fixture, &state).await?;
    set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", CANARY).await;
    fixture.grant(&state, GrantAction::ImportDotenv).await;
    let mut request = fixture.import("TOKEN=any-value\n", false);
    request.link_to_shared.insert("TOKEN".into(), "GLOBAL_TOKEN".into());
    request.dry_run = true;
    let preview = success(
        handle_import_dotenv(&envelope(AgentMethod::ImportDotenv, &request), &state, NOW).await,
    );
    assert_eq!(preview["linked"], 1);
    assert_eq!(preview["imported"], 0);
    assert!(fixture.store().get_secret_link(PROJECT, PROFILE, "TOKEN")?.is_none());
    request.dry_run = false;
    let applied = success(
        handle_import_dotenv(&envelope(AgentMethod::ImportDotenv, &request), &state, NOW).await,
    );
    for key in ["imported", "overwritten", "skipped", "linked", "promoted"] {
        assert_eq!(applied[key], preview[key], "{key}");
    }
    assert!(fixture.store().get_secret_link(PROJECT, PROFILE, "TOKEN")?.is_some());
    Ok(())
}

#[tokio::test]
async fn dotenv_link_skips_a_team_managed_value_without_overwrite()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let shared = seed_shared_vault(&fixture, &state).await?;
    set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", CANARY).await;
    set_link_fixture_value(&state, &fixture.scope, "TOKEN", "team-managed", "team-fixture").await;
    let mut request = fixture.import(&format!("TOKEN={CANARY}\n"), false);
    request.link_to_shared.insert("TOKEN".into(), "GLOBAL_TOKEN".into());
    for dry_run in [true, false] {
        request.dry_run = dry_run;
        let skipped = success(import_with_fresh_grant(&fixture, &state, &request).await);
        assert_eq!(skipped["skipped_names"], json!(["TOKEN"]), "{skipped}");
        assert!(skipped.get("linked").is_none_or(|linked| linked == 0), "{skipped}");
        assert!(fixture.store().get_secret_link(PROJECT, PROFILE, "TOKEN")?.is_none());
    }
    request.overwrite = true;
    let linked = success(import_with_fresh_grant(&fixture, &state, &request).await);
    assert_eq!(linked["linked"], 1, "{linked}");
    assert!(fixture.store().get_secret_link(PROJECT, PROFILE, "TOKEN")?.is_some());
    Ok(())
}

#[tokio::test]
async fn dotenv_link_under_verify_written_reports_a_differing_target_as_unserved()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let shared = seed_shared_vault(&fixture, &state).await?;
    set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", "global-fixture").await;
    set_link_fixture_value(&state, &shared, "GLOBAL_SAME", "user-local", CANARY).await;
    let mut request = fixture.import(&format!("TOKEN={CANARY}\nSAME={CANARY}\n"), false);
    request.link_to_shared.insert("TOKEN".into(), "GLOBAL_TOKEN".into());
    request.link_to_shared.insert("SAME".into(), "GLOBAL_SAME".into());
    request.verify_written = true;
    for dry_run in [true, false] {
        request.dry_run = dry_run;
        let outcome = success(import_with_fresh_grant(&fixture, &state, &request).await);
        assert_eq!(outcome["linked"], 2, "{outcome}");
        assert_eq!(outcome["unserved_names"], json!(["TOKEN"]), "{outcome}");
    }
    Ok(())
}

#[tokio::test]
async fn dotenv_link_overwrite_is_atomic_with_all_shadow_tombstones()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let shared = seed_shared_vault(&fixture, &state).await?;
    let global =
        set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", CANARY).await;
    let shadows = ["machine-local", "user-local", "team-managed"];
    for source in shadows {
        set_link_fixture_value(&state, &fixture.scope, "TOKEN", source, CANARY).await;
    }
    fixture.grant(&state, GrantAction::ImportDotenv).await;
    let mut request = fixture.import("TOKEN=unused\n", false);
    request.link_to_shared.insert("TOKEN".into(), "GLOBAL_TOKEN".into());
    let import = |request: &ImportDotenvRequest| {
        let rpc = envelope(AgentMethod::ImportDotenv, request);
        let state = &state;
        async move { handle_import_dotenv(&rpc, state, NOW).await }
    };
    assert_eq!(success(import(&request).await)["skipped"], 1);
    let store = fixture.store();
    assert!(store.get_secret_link(PROJECT, PROFILE, "TOKEN")?.is_none());
    store.connection().execute_batch(
        "CREATE TRIGGER reject_shadow_delete BEFORE INSERT ON audit_log
         WHEN NEW.action = 'DELETE' BEGIN SELECT RAISE(ABORT, 'fixture'); END;",
    )?;
    request.overwrite = true;
    assert_eq!(code(import(&request).await), "CorruptDb");
    assert!(store.get_secret_link(PROJECT, PROFILE, "TOKEN")?.is_none());
    for source in shadows {
        assert!(store.get_active_secret(PROJECT, PROFILE, "TOKEN", source)?.is_some());
    }
    assert_eq!(store.list_exportable_audit_rows(PROJECT)?.len(), 3);

    store.connection().execute_batch("DROP TRIGGER reject_shadow_delete;")?;
    assert_eq!(success(import(&request).await)["linked"], 1);
    let link = store.get_secret_link(PROJECT, PROFILE, "TOKEN")?.ok_or("missing link")?;
    assert_eq!(link.target_secret_id, global["secret_id"].as_str().ok_or("missing target")?);
    for source in shadows {
        let row = store
            .get_secret_by_source(PROJECT, PROFILE, "TOKEN", source)?
            .ok_or("missing secret")?;
        assert_eq!(row.state, if source == "team-managed" { "active" } else { "deleted" });
    }
    let audit = store.verify_audit_chain_read_only(PROJECT, &AUDIT)?;
    assert!(audit.hmac_ok);
    assert_eq!(audit.rows_verified, 6);
    Ok(())
}

#[tokio::test]
async fn regression_promotion_preserves_local_values_when_global_target_has_expired()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let mut shared = seed_shared_vault(&fixture, &state).await?;
    let target =
        set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", CANARY).await;
    let target_id = target["secret_id"].as_str().ok_or("missing target ID")?;
    let local = set_link_fixture_value(&state, &fixture.scope, "TOKEN", "user-local", CANARY).await;
    let local_id = local["secret_id"].as_str().ok_or("missing source ID")?;
    let store = fixture.store();
    let timestamp = i64::try_from(NOW)?;
    store.set_secret_expiry_policy(
        target_id,
        locket_store::SecretExpiryPolicy { expires_at: Some(timestamp), rotate_after_days: None },
        timestamp,
    )?;
    let source_audit = store.list_exportable_audit_rows(PROJECT)?.len();
    let target_audit = store.list_exportable_audit_rows(SHARED_PROJECT)?.len();

    fixture.grant(&state, GrantAction::CopySecretToShared).await;
    let copy = crud_request(
        AgentMethod::CopySecretToShared,
        &fixture.scope,
        json!({"secret_name":"TOKEN", "target_name":"GLOBAL_TOKEN", "replace_with_link":true}),
    );
    assert_eq!(code(call_crud(&state, &copy).await), "MetadataInvalid");

    shared.grant_id = Some("lk_grant_expired_promotion_target".into());
    unlock_pinned(&state, &fixture.scope, &MASTER).await?;
    unlock_pinned(&state, &shared, &MASTER).await?;
    let mut import = fixture.import(&format!("ORDINARY=new\nTOKEN={CANARY}\n"), true);
    import.promote_to_shared.insert("TOKEN".into(), "GLOBAL_TOKEN".into());
    import.target_grant_id.clone_from(&shared.grant_id);
    fixture.grant(&state, GrantAction::ImportDotenv).await;
    grant_scope(&state, &shared, GrantAction::CopySecretToShared).await;
    assert_eq!(
        code(
            handle_import_dotenv(&envelope(AgentMethod::ImportDotenv, &import), &state, NOW).await
        ),
        "MetadataInvalid",
    );
    import.dry_run = true;
    import.promote_to_shared.clear();
    import.link_to_shared.insert("TOKEN".into(), "GLOBAL_TOKEN".into());
    assert_eq!(
        code(
            handle_import_dotenv(&envelope(AgentMethod::ImportDotenv, &import), &state, NOW).await
        ),
        "MetadataInvalid",
    );
    import.dry_run = false;
    assert_eq!(
        code(
            handle_import_dotenv(&envelope(AgentMethod::ImportDotenv, &import), &state, NOW).await
        ),
        "MetadataInvalid",
    );

    assert_eq!(store.get_secret_by_id(local_id)?.ok_or("missing local secret")?.state, "active");
    assert_eq!(
        store.get_secret_by_id(target_id)?.ok_or("missing target secret")?.current_version,
        1,
    );
    assert!(store.get_secret_link(PROJECT, PROFILE, "TOKEN")?.is_none());
    assert!(store.get_active_secret(PROJECT, PROFILE, "ORDINARY", "user-local")?.is_none());
    assert_eq!(store.list_exportable_audit_rows(PROJECT)?.len(), source_audit);
    assert_eq!(store.list_exportable_audit_rows(SHARED_PROJECT)?.len(), target_audit);
    Ok(())
}

#[tokio::test]
async fn regression_consolidation_replaces_live_unlocked_duplicates_and_preserves_expired_copies()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let shared = seed_shared_vault(&fixture, &state).await?;
    let store = fixture.store();
    let duplicates = [
        ("lk_proj_consolidate_live", "lk_prof_consolidate_live", false, "live"),
        ("lk_proj_consolidate_expired", "lk_prof_consolidate_expired", false, "expired"),
        ("lk_proj_consolidate_rotation", "lk_prof_consolidate_rotation", false, "rotation-policy"),
        ("lk_proj_consolidate_locked", "lk_prof_consolidate_locked", false, "locked"),
        ("lk_proj_consolidate_danger", "lk_prof_consolidate_danger", true, "dangerous"),
        ("lk_proj_consolidate_foreign", "lk_prof_consolidate_foreign", false, "foreign"),
        ("lk_proj_consolidate_bad_key", "lk_prof_consolidate_bad_key", false, "bad-key"),
        ("lk_proj_consolidate_wrong_key", "lk_prof_consolidate_wrong_key", false, "wrong-key"),
    ];
    let foreign = fixture.directory.path().join("foreign-consolidation.db");
    let _foreign_store = Store::open(&foreign)?;
    let mut ids = Vec::new();
    let timestamp = i64::try_from(NOW)?;
    for (project_id, profile_id, dangerous, status) in duplicates {
        store.insert_project_if_absent(project_id, status, 1)?;
        store.insert_profile_if_absent(profile_id, project_id, "dev", dangerous, 1)?;
        insert_wrapped_keys(&store, project_id, profile_id, &MASTER, &AUDIT)?;
        let scope = MutationScope {
            project_id: project_id.into(),
            profile_id: profile_id.into(),
            ..fixture.scope.clone()
        };
        unlock_pinned(&state, &scope, &MASTER).await?;
        let duplicate =
            set_link_fixture_value(&state, &scope, "DUPLICATE", "user-local", CANARY).await;
        let id = duplicate["secret_id"].as_str().ok_or("missing duplicate ID")?.to_owned();
        match status {
            "expired" => {
                store.set_secret_expiry_policy(
                    &id,
                    locket_store::SecretExpiryPolicy {
                        expires_at: Some(timestamp),
                        rotate_after_days: None,
                    },
                    timestamp,
                )?;
            }
            "rotation-policy" => {
                store.set_secret_expiry_policy(
                    &id,
                    locket_store::SecretExpiryPolicy {
                        expires_at: None,
                        rotate_after_days: Some(7),
                    },
                    timestamp,
                )?;
            }
            "locked" => {
                state.unlock_cache.lock().await.evict(project_id);
            }
            "foreign" => {
                let mut foreign_scope = scope;
                foreign_scope.store_path.clone_from(&foreign);
                unlock_pinned(&state, &foreign_scope, &MASTER).await?;
            }
            "bad-key" => state.unlock_cache.lock().await.insert(
                project_id.into(),
                UnlockEntry::new(vec![1], 0, Duration::from_secs(60), UnlockMethod::Passphrase),
            ),
            "wrong-key" => unlock_fixture(&state, project_id, &[0; 32]).await,
            _ => {}
        }
        ids.push(id);
    }
    set_link_fixture_value(&state, &fixture.scope, "TOKEN", "user-local", CANARY).await;
    set_link_fixture_value(&state, &fixture.scope, "MACHINE", "machine-local", CANARY).await;
    fixture.grant(&state, GrantAction::CopySecretToShared).await;
    let request = crud_request(
        AgentMethod::CopySecretToShared,
        &fixture.scope,
        json!({"secret_name":"TOKEN", "consolidate_duplicates":true}),
    );
    let result = success(call_crud(&state, &request).await);
    assert_eq!(result["consolidated_count"], 1);
    assert_eq!(result["skipped_locked_count"], 5);
    let target = store
        .get_active_secret(SHARED_PROJECT, &shared.profile_id, "TOKEN", "user-local")?
        .ok_or("missing promoted secret")?;
    for ((project, profile, _, status), id) in duplicates.into_iter().zip(ids) {
        let active = store.get_active_secret(project, profile, "DUPLICATE", "user-local")?;
        let link = store.get_secret_link(project, profile, "DUPLICATE")?;
        let audit = store.verify_audit_chain_read_only(project, &AUDIT)?;
        assert!(audit.hmac_ok);
        if status == "live" {
            assert!(active.is_none());
            assert_eq!(link.ok_or("missing consolidated link")?.target_secret_id, target.id);
            assert_eq!(store.get_secret_by_id(&id)?.ok_or("missing tombstone")?.state, "deleted");
            assert_eq!(audit.rows_verified, 3);
        } else {
            assert_eq!(active.ok_or("missing skipped duplicate")?.id, id);
            assert!(link.is_none());
            assert_eq!(audit.rows_verified, 1);
        }
    }
    assert!(store.get_secret_link(PROJECT, PROFILE, "MACHINE")?.is_none());
    Ok(())
}

#[tokio::test]
async fn regression_writes_reject_grants_revoked_while_waiting_for_the_vault()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let requests = [
        (
            GrantAction::SetSecret,
            crud_request(
                AgentMethod::SetSecret,
                &fixture.scope,
                json!({"secret_name":"SET_TOKEN", "value":CANARY}),
            ),
        ),
        (
            GrantAction::ImportDotenv,
            envelope(AgentMethod::ImportDotenv, &fixture.import("IMPORT_TOKEN=fixture\n", false)),
        ),
        (
            GrantAction::CreateProfile,
            crud_request(AgentMethod::CreateProfile, &fixture.scope, json!({"profile_name":"new"})),
        ),
    ];
    for (action, request) in requests {
        fixture.grant(&state, action).await;
        let cache = state.unlock_cache.lock().await;
        let write = async {
            match action {
                GrantAction::SetSecret => {
                    crate::set_secret::handle_set_secret(&request, &state, NOW).await
                }
                GrantAction::ImportDotenv => handle_import_dotenv(&request, &state, NOW).await,
                _ => call_crud(&state, &request).await,
            }
        };
        let mut write = std::pin::pin!(write);
        // Poll the write against the held vault cache before revoking its grant.
        tokio::select! {
            biased;
            result = &mut write => panic!("write completed while the vault was held: {result:?}"),
            () = async {} => {}
        }
        state.grants.lock().await.revoke(fixture.scope.grant_id.as_deref().unwrap());
        drop(cache);
        assert_eq!(code(write.await), "GrantRequired");
    }
    let store = fixture.store();
    assert_eq!(store.list_active_secrets_by_profile(PROJECT, PROFILE)?, []);
    assert!(store.get_profile_by_name(PROJECT, "new")?.is_none());
    assert_eq!(store.list_exportable_audit_rows(PROJECT)?, []);
    Ok(())
}

#[tokio::test]
async fn shared_metadata_rpcs_return_redacted_errors_for_invalid_or_unreadable_requests()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = crate::AgentSocketState::locked("test")
        .with_canonical_store_path(fixture.scope.store_path.clone());
    let foreign = fixture.directory.path().join(CANARY);
    let mut other = Store::open(&foreign)?;
    other.initialize_schema()?;
    let store = fixture.store();
    store
        .connection()
        .execute_batch("DROP TABLE secret_links; DROP TABLE local_value_fingerprints;")?;

    for method in [AgentMethod::ListDuplicates, AgentMethod::ListSharedUsages] {
        for (payload, expected) in [
            (json!(CANARY), "MetadataInvalid"),
            (json!({"store_path":foreign, "target_secret_id":"fixture"}), "AccessDenied"),
            (
                json!({"store_path":fixture.scope.store_path, "target_secret_id":"fixture"}),
                "CorruptDb",
            ),
        ] {
            let request = RequestEnvelope::new("shared-metadata", method, payload);
            let response = crate::dispatch(&request, &state).await;
            assert!(!serde_json::to_string(&response)?.contains(CANARY));
            assert_eq!(code(response), expected);
        }
    }
    Ok(())
}

#[tokio::test]
async fn reads_reject_grants_revoked_while_waiting_for_the_vault()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    set_link_fixture_value(&state, &fixture.scope, "TOKEN", "user-local", CANARY).await;
    apply_policy_with_master(&fixture.policy(), &MASTER, 1)?;
    for (method, action, fields) in [
        (AgentMethod::Reveal, GrantAction::Reveal, json!({"secret_name":"TOKEN"})),
        (AgentMethod::Copy, GrantAction::Copy, json!({"secret_name":"TOKEN"})),
        (
            AgentMethod::ResolveReference,
            GrantAction::ResolveReference,
            json!({"reference":"lk://dev/TOKEN", "policy_name":"dev"}),
        ),
        (
            AgentMethod::ScanKnownValues,
            GrantAction::ScanKnownValues,
            json!({"inputs":[{"path":"fixture.txt","text":CANARY}],"require_known":true}),
        ),
    ] {
        fixture.grant(&state, action).await;
        let request = crud_request(method, &fixture.scope, fields);
        let cache = state.unlock_cache.lock().await;
        let read = async {
            match method {
                AgentMethod::Reveal => crate::reveal::handle_reveal(&request, &state, NOW).await,
                AgentMethod::Copy => crate::reveal::handle_copy(&request, &state, NOW).await,
                AgentMethod::ResolveReference => {
                    crate::resolve::handle_resolve(&request, &state, NOW).await
                }
                _ => crate::scan::handle_scan(&request, &state, NOW).await,
            }
        };
        let mut read = std::pin::pin!(read);
        tokio::select! {
            biased;
            _ = &mut read => panic!("request completed while waiting for the vault: {method:?}"),
            () = async {} => {}
        }
        state.grants.lock().await.revoke(fixture.scope.grant_id.as_deref().unwrap());
        drop(cache);
        let response = read.await;
        assert!(!serde_json::to_string(&response)?.contains(CANARY), "{method:?}");
        assert_eq!(code(response), "GrantRequired", "{method:?}");
    }
    let store = fixture.store();
    let rows = store.list_exportable_audit_rows(PROJECT)?;
    assert_eq!(rows.iter().filter(|row| row.status == "DENIED").count(), 4);
    assert!(rows.iter().all(|row| !row.metadata_json.contains(CANARY)));
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    Ok(())
}

#[tokio::test]
async fn explicit_profile_import_verify_skipped_and_orphan_profile_repair_work_in_agent()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::CreateProfile).await;
    let store = fixture.store();

    // Seed an orphan prod profile with no keys, then repair via CreateProfile.
    let prod_id = "lk_prof_orphan_prod";
    store.insert_profile_if_absent(prod_id, PROJECT, "prod", true, 1)?;
    let repair_req =
        crud_request(AgentMethod::CreateProfile, &fixture.scope, json!({ "profile_name": "prod" }));
    let repaired = success(call_crud(&state, &repair_req).await);
    assert_eq!(repaired["profile_id"], prod_id);
    assert_eq!(repaired["created"], false);

    // Import into the non-default `prod` profile with allow_explicit_profile = true.
    let mut prod_scope = fixture.scope.clone();
    prod_scope.profile_id = prod_id.into();
    prod_scope.allow_explicit_profile = true;
    grant_scope(&state, &prod_scope, GrantAction::ImportDotenv).await;
    let env_path = prod_scope.project_root.join(".env.production");
    std::fs::write(&env_path, "PROD_A=alpha\nPROD_B=beta\nSKIP_ME=gamma\n")?;
    let mut req = ImportDotenvRequest {
        scope: prod_scope.clone(),
        env_path,
        overwrite: false,
        literal: false,
        confirmation: None,
        target_confirmation: None,
        target_grant_id: None,
        dry_run: false,
        link_to_shared: std::collections::BTreeMap::new(),
        promote_to_shared: std::collections::BTreeMap::new(),
        only: Vec::new(),
        exclude: vec!["SKIP_ME".into()],
        source: Some("user-local".into()),
        verify_skipped: false,
        verify_written: false,
    };
    let first = success(
        handle_import_dotenv(&envelope(AgentMethod::ImportDotenv, &req), &state, NOW).await,
    );
    assert_eq!(first["imported"], 2);
    assert_eq!(first["filtered_out_names"], json!(["SKIP_ME"]));

    // Second import with verify_skipped=true detects matching vs mismatched values inside agent without exposing values.
    std::fs::write(&req.env_path, "PROD_A=alpha\nPROD_B=CHANGED\n")?;
    req.exclude.clear();
    req.verify_skipped = true;
    grant_scope(&state, &prod_scope, GrantAction::ImportDotenv).await;
    let second = success(
        handle_import_dotenv(&envelope(AgentMethod::ImportDotenv, &req), &state, NOW).await,
    );
    assert_eq!(second["skipped"], 2);
    assert_eq!(second["verified_matching_names"], json!(["PROD_A"]));
    assert_eq!(second["mismatched_names"], json!(["PROD_B"]));
    let serialized = serde_json::to_string(&second)?;
    assert!(!serialized.contains("alpha") && !serialized.contains("CHANGED"));
    Ok(())
}

#[tokio::test]
async fn record_env_archive_builds_two_phase_rows_and_holds_the_grant_for_one_terminal_row()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut request = RecordEnvArchiveRequest {
        scope: fixture.scope.clone(),
        source_file: ".env.production".into(),
        verified_policy: Some("check".into()),
        archive_without_verify: false,
        archive_despite_consumers: false,
        outcome: EnvArchiveOutcome::Pending,
        operation_id: "lk_archive_fixture".into(),
        archive_path: None,
    };
    let call = |state: &crate::AgentSocketState, request: &RecordEnvArchiveRequest| {
        let envelope = envelope(AgentMethod::RecordEnvArchive, request);
        let state = state.clone();
        async move { handle_record_env_archive(&envelope, &state, NOW).await }
    };
    let rows = |store: &Store| -> Result<Vec<(String, Value)>, Box<dyn std::error::Error>> {
        let mut statement = store.connection().prepare(
            "SELECT status, metadata_json FROM audit_log WHERE action = 'ENV_ARCHIVE'
             ORDER BY sequence",
        )?;
        let rows = statement
            .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows
            .into_iter()
            .map(|(status, metadata)| Ok((status, serde_json::from_str(&metadata)?)))
            .collect::<Result<_, serde_json::Error>>()?)
    };
    let state = fixture.state(GrantAction::ApplyPolicy).await;
    assert_eq!(code(call(&state, &request).await), "GrantRequired");

    let state = fixture.state(GrantAction::ImportDotenv).await;
    for bad in ["", ".", "..", "../.env", "nested/.env", "nested\\.env", "a\nb"] {
        request.source_file = bad.into();
        assert_eq!(code(call(&state, &request).await), "MetadataInvalid", "{bad:?}");
    }
    request.source_file = ".env.production".into();
    request.verified_policy = Some("check\u{1b}[2J".into());
    assert_eq!(code(call(&state, &request).await), "MetadataInvalid");
    request.verified_policy = Some("check".into());
    for bad in ["", "lk_archive_", "archive_x", "lk_archive_a/b", "lk_archive_a\nb"] {
        request.operation_id = bad.into();
        assert_eq!(code(call(&state, &request).await), "MetadataInvalid", "{bad:?}");
    }
    request.operation_id = "lk_archive_fixture".into();

    // A terminal row before the operation's PENDING row is refused.
    request.outcome = EnvArchiveOutcome::Archived;
    assert_eq!(code(call(&state, &request).await), "GrantRequired");
    request.outcome = EnvArchiveOutcome::Pending;
    let ResponseEnvelope::Success(success) = call(&state, &request).await else {
        panic!("pending record failed")
    };
    assert_eq!(success.payload["recorded"], true);
    // The grant is now held for the terminal row: no second PENDING row.
    assert_eq!(code(call(&state, &request).await), "GrantRequired", "grant must be single-use");
    // A second PENDING row for the same operation is refused by the store.
    let second = fixture.state(GrantAction::ImportDotenv).await;
    assert!(matches!(call(&second, &request).await, ResponseEnvelope::Error(_)));

    let store = fixture.store();
    let pending = rows(&store)?;
    assert_eq!(pending.len(), 1);
    assert_eq!(pending[0].0, "PENDING");
    assert_eq!(
        pending[0].1,
        json!({
            "schema_version": 1,
            "action": "ENV_ARCHIVE",
            "status": "PENDING",
            "command": "import",
            "profile_id": PROFILE,
            "profile_name": "dev",
            "source_file": ".env.production",
            "verified_policy": "check",
            "archive_without_verify": false,
            "operation_id": "lk_archive_fixture",
        })
    );
    assert_eq!(
        store.audit_operation_state(PROJECT, "ENV_ARCHIVE", "lk_archive_fixture")?,
        locket_store::AuditOperationState::Incomplete,
        "a PENDING row alone records no archive"
    );
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);

    // A fresh grant cannot end an archive it did not start.
    request.outcome = EnvArchiveOutcome::Archived;
    let fresh = fixture.state(GrantAction::ImportDotenv).await;
    assert_eq!(code(call(&fresh, &request).await), "GrantRequired");
    // The PENDING row's grant records one terminal row, rebuilt from the
    // fields and operation id the PENDING row recorded, not the ones resent.
    request.source_file = ".env.spoofed".into();
    request.archive_without_verify = true;
    request.operation_id = "lk_archive_spoofed".into();
    let ResponseEnvelope::Success(_) = call(&state, &request).await else {
        panic!("archive record failed")
    };
    assert_eq!(code(call(&state, &request).await), "GrantRequired", "one terminal row per archive");
    let done = rows(&store)?;
    assert_eq!(done.len(), 2);
    assert_eq!(done[1].0, "SUCCESS");
    assert_eq!(done[1].1["operation_id"], "lk_archive_fixture");
    assert_eq!(done[1].1["source_file"], ".env.production");
    assert_eq!(done[1].1["archive_without_verify"], false);
    assert_eq!(done[1].1.get("rolled_back"), None);
    assert_eq!(
        store.audit_operation_state(PROJECT, "ENV_ARCHIVE", "lk_archive_fixture")?,
        locket_store::AuditOperationState::Succeeded
    );
    // The store refuses any row after a terminal row.
    let late = EnvArchiveFields {
        profile_id: PROFILE,
        profile_name: "dev",
        source_file: ".env.production",
        verified_policy: Some("check"),
        archive_without_verify: false,
        archive_despite_consumers: false,
        outcome: EnvArchiveOutcome::RolledBackUnlinkFailed,
        operation_id: "lk_archive_fixture",
        archive_path: None,
    }
    .metadata_json();
    let late_row = AuditWrite {
        project_id: PROJECT,
        profile_id: Some(PROFILE),
        action: "ENV_ARCHIVE",
        status: "FAILED",
        secret_name: None,
        command: Some("import"),
        metadata_json: &late,
        timestamp: 2,
    };
    assert!(fixture.store().append_audit_phase(&AUDIT, &late_row, "lk_archive_fixture").is_err());
    assert_eq!(rows(&store)?.len(), 2);
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);

    // A rollback is a typed terminal outcome, recorded as FAILED.
    request.source_file = ".env.production".into();
    request.archive_without_verify = false;
    request.operation_id = "lk_archive_rollback".into();
    let state = fixture.state(GrantAction::ImportDotenv).await;
    for outcome in [EnvArchiveOutcome::Pending, EnvArchiveOutcome::RolledBackCopyFailed] {
        request.outcome = outcome;
        let ResponseEnvelope::Success(_) = call(&state, &request).await else {
            panic!("{outcome:?} record failed")
        };
    }
    let all = rows(&store)?;
    let (status, metadata) = &all[3];
    assert_eq!(status, "FAILED");
    assert_eq!(metadata["status"], "FAILED");
    assert_eq!(metadata["rolled_back"], true);
    assert_eq!(metadata["failure_reason"], "copy_failed");
    assert_eq!(metadata["operation_id"], "lk_archive_rollback");
    assert_eq!(
        store.audit_operation_state(PROJECT, "ENV_ARCHIVE", "lk_archive_rollback")?,
        locket_store::AuditOperationState::Failed
    );
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    Ok(())
}

#[tokio::test]
async fn an_archive_despite_consumers_is_recorded_on_both_rows()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let mut request = RecordEnvArchiveRequest {
        scope: fixture.scope.clone(),
        source_file: ".env".into(),
        verified_policy: None,
        archive_without_verify: true,
        archive_despite_consumers: true,
        outcome: EnvArchiveOutcome::Pending,
        operation_id: "lk_archive_despite".into(),
        archive_path: None,
    };
    let state = fixture.state(GrantAction::ImportDotenv).await;
    for outcome in [EnvArchiveOutcome::Pending, EnvArchiveOutcome::Archived] {
        request.outcome = outcome;
        let envelope = envelope(AgentMethod::RecordEnvArchive, &request);
        let ResponseEnvelope::Success(_) = handle_record_env_archive(&envelope, &state, NOW).await
        else {
            panic!("{outcome:?} record failed")
        };
        // The terminal row repeats the PENDING row's fields, not the resent ones.
        request.archive_despite_consumers = false;
    }
    let store = fixture.store();
    let mut statement = store.connection().prepare(
        "SELECT metadata_json FROM audit_log WHERE action = 'ENV_ARCHIVE' ORDER BY sequence",
    )?;
    let rows =
        statement.query_map([], |row| row.get::<_, String>(0))?.collect::<Result<Vec<_>, _>>()?;
    assert_eq!(rows.len(), 2);
    for row in rows {
        let metadata: Value = serde_json::from_str(&row)?;
        assert_eq!(metadata["archive_despite_consumers"], true, "{metadata}");
    }
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    Ok(())
}

#[tokio::test]
async fn a_concurrent_archive_request_on_the_same_grant_cannot_slip_in_before_the_hold()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::ImportDotenv).await;
    let request = |operation_id: &str| RecordEnvArchiveRequest {
        scope: fixture.scope.clone(),
        source_file: ".env".into(),
        verified_policy: None,
        archive_without_verify: true,
        archive_despite_consumers: false,
        outcome: EnvArchiveOutcome::Pending,
        operation_id: operation_id.into(),
        archive_path: None,
    };
    let spawn = |request: RecordEnvArchiveRequest| {
        let envelope = envelope(AgentMethod::RecordEnvArchive, &request);
        let state = state.clone();
        tokio::spawn(async move { handle_record_env_archive(&envelope, &state, NOW).await })
    };
    // Distinct operation ids, so the store's one-PENDING-row-per-operation
    // rule cannot be what refuses the second request.
    let pause = super::archive_seam::pause("lk_archive_concurrent_first");
    let first = spawn(request("lk_archive_concurrent_first"));
    pause.reached.notified().await;
    let second = spawn(request("lk_archive_concurrent_second"));
    for _ in 0..20 {
        tokio::task::yield_now().await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    assert!(!second.is_finished(), "the second request ran while the first held the unlock cache");
    pause.release.notify_one();

    let ResponseEnvelope::Success(recorded) = first.await? else {
        panic!("the first PENDING row failed")
    };
    assert_eq!(recorded.payload["recorded"], true);
    assert_eq!(code(second.await?), "GrantRequired");
    let pending: Vec<String> = fixture
        .store()
        .connection()
        .prepare("SELECT metadata_json FROM audit_log WHERE action = 'ENV_ARCHIVE'")?
        .query_map([], |row| row.get(0))?
        .collect::<Result<_, _>>()?;
    assert_eq!(pending.len(), 1, "{pending:?}");
    assert!(pending[0].contains("lk_archive_concurrent_first"));
    Ok(())
}

#[tokio::test]
async fn a_repeated_terminal_archive_row_returns_the_recorded_outcome_without_a_second_row()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let archive_path = fixture
        .scope
        .project_root
        .with_file_name("archive")
        .join("app-1-fixture-.env")
        .to_string_lossy()
        .into_owned();
    let mut request = RecordEnvArchiveRequest {
        scope: fixture.scope.clone(),
        source_file: ".env".into(),
        verified_policy: None,
        archive_without_verify: true,
        archive_despite_consumers: false,
        outcome: EnvArchiveOutcome::Pending,
        operation_id: "lk_archive_repeat".into(),
        archive_path: Some("relative/path".into()),
    };
    let call = |state: &crate::AgentSocketState, request: &RecordEnvArchiveRequest| {
        let envelope = envelope(AgentMethod::RecordEnvArchive, request);
        let state = state.clone();
        async move { handle_record_env_archive(&envelope, &state, NOW).await }
    };
    let state = fixture.state(GrantAction::ImportDotenv).await;
    assert_eq!(code(call(&state, &request).await), "MetadataInvalid");
    request.archive_path = Some(archive_path.clone());
    let pending = call(&state, &request).await;
    let ResponseEnvelope::Success(_) = pending else {
        panic!("pending record failed: {pending:?}")
    };
    // A rollback cannot claim an operation that is still PENDING.
    request.outcome = EnvArchiveOutcome::RolledBackCopyFailed;
    let other = fixture.state(GrantAction::ImportDotenv).await;
    assert_eq!(code(call(&other, &request).await), "GrantRequired");

    request.outcome = EnvArchiveOutcome::Archived;
    request.archive_path =
        Some(fixture.scope.project_root.with_file_name("spoofed").to_string_lossy().into_owned());
    let ResponseEnvelope::Success(first) = call(&state, &request).await else {
        panic!("archive record failed")
    };
    assert_eq!(first.payload["recorded"], true);
    assert_eq!(first.payload.get("already_recorded"), None);
    // The reply is lost and the CLI asks again: the same outcome comes back.
    let ResponseEnvelope::Success(repeat) = call(&state, &request).await else {
        panic!("a repeated terminal row must return the recorded outcome")
    };
    assert_eq!(repeat.payload["already_recorded"], true);
    // A different terminal outcome is refused, as is another operation.
    request.outcome = EnvArchiveOutcome::RolledBackUnlinkFailed;
    assert_eq!(code(call(&state, &request).await), "GrantRequired");
    request.outcome = EnvArchiveOutcome::Archived;
    request.operation_id = "lk_archive_unknown".into();
    assert_eq!(code(call(&state, &request).await), "GrantRequired");

    let store = fixture.store();
    let mut statement = store.connection().prepare(
        "SELECT status, metadata_json FROM audit_log WHERE action = 'ENV_ARCHIVE' ORDER BY sequence",
    )?;
    let rows = statement
        .query_map([], |row| Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?)))?
        .collect::<Result<Vec<_>, _>>()?;
    assert_eq!(rows.len(), 2, "{rows:?}");
    assert_eq!(rows[0].0, "PENDING");
    assert_eq!(rows[1].0, "SUCCESS");
    for (_, metadata) in &rows {
        let metadata: Value = serde_json::from_str(metadata)?;
        assert_eq!(metadata["archive_path"], archive_path, "{metadata}");
    }
    assert!(store.verify_audit_chain_read_only(PROJECT, &AUDIT)?.hmac_ok);
    Ok(())
}

fn run_audit_fields(policy: &str) -> RunPolicyAudit {
    RunPolicyAudit {
        run_id: "lk_run_fixture".into(),
        policy_digest: None,
        status: RunPolicyAuditStatus::Success,
        policy: policy.into(),
        command_type: RunCommandType::Argv,
        env_mode: "strict".into(),
        override_behavior: "locket".into(),
        override_explicit: false,
        secret_names: vec!["TOKEN".into()],
        secrets: Vec::new(),
        allowed_secret_names: Vec::new(),
        required_secret_names: vec!["TOKEN".into()],
        external_env_sources: Vec::new(),
        external_env_names: Vec::new(),
        confirmation_source: None,
        user_verification: RunUserVerificationAudit {
            required: false,
            satisfied: false,
            method: None,
        },
        child_exit: Some(0),
        insecure_argv: false,
        run_end: Some(RunEndAuditFields {
            ended_by: RunEndedBy::Exit,
            uptime_ms: 1_200,
            ready_after_ms: None,
        }),
        grant: None,
        failure_reason: None,
        ready_when: None,
        verification: None,
        env_probe: None,
    }
}

/// Records the current `locket.toml` revision of `name` as approved, as
/// `locket policy add` does, and returns the approved digest.
fn approve_policy(fixture: &Fixture, name: &str) -> Result<String, Box<dyn std::error::Error>> {
    let path = fixture.scope.project_root.join("locket.toml");
    let document: toml::Value = toml::from_str(&std::fs::read_to_string(&path)?)?;
    let digest = locket_core::policy::policy_source_digest(&document, name)?;
    let policy_json = serde_json::to_value(&document["commands"][name])?;
    fixture.store().upsert_command_policy_index(
        &fixture.scope.project_id,
        name,
        &policy_json,
        &json!({"source_path": path.to_str(), "source_digest": digest}),
        1,
        None,
    )?;
    Ok(digest)
}

/// Inserts a live `RunPolicy` grant for `policy` under `profile_id`, bound to
/// this test process and the project root.
async fn run_policy_grant(
    state: &crate::AgentSocketState,
    grant_id: &str,
    profile_id: &str,
    policy: &str,
    binding: &GrantBinding,
) {
    let mut record = GrantRecord::new(GrantRecordFields {
        grant_id: grant_id.into(),
        project_id: PROJECT.into(),
        profile_id: profile_id.into(),
        action: GrantAction::RunPolicy,
        binding: binding.clone(),
        issued_at_unix_nanos: 0,
        ttl_seconds: 30,
        expires_at_unix_nanos: 30_000_000_000,
    });
    record.policy_name = Some(policy.into());
    state.grants.lock().await.insert(record);
}

struct RunAuditCalls {
    peer: Option<crate::peer_cred::PeerIdentity>,
    process: GrantBinding,
    root: std::path::PathBuf,
    fixture_store: std::path::PathBuf,
}

impl RunAuditCalls {
    fn new(fixture: &Fixture) -> Result<Self, Box<dyn std::error::Error>> {
        let process = locket_platform::current_process_binding()?;
        Ok(Self {
            peer: Some(crate::peer_cred::PeerIdentity::new(
                crate::peer_cred::current_process_uid(),
                Some(process.pid),
                1,
            )),
            process: GrantBinding::new(process.pid, process.process_start_time),
            root: fixture.scope.project_root.clone(),
            fixture_store: fixture.scope.store_path.clone(),
        })
    }

    fn binding(&self, policy: &str) -> GrantBinding {
        self.process.clone().with_execution(policy, self.root.clone())
    }

    fn request(&self, profile_id: &str, policy: &str, grant_id: &str) -> ReserveRunAuditRequest {
        ReserveRunAuditRequest {
            store_path: self.fixture_store.clone(),
            project_root: self.root.clone(),
            project_id: PROJECT.into(),
            profile_id: profile_id.into(),
            policy_name: policy.into(),
            grant_id: grant_id.into(),
            run_id: "lk_run_fixture".into(),
            binding: self.binding(policy),
        }
    }

    async fn reserve(
        &self,
        state: &crate::AgentSocketState,
        request: &ReserveRunAuditRequest,
    ) -> ResponseEnvelope {
        let envelope = envelope(AgentMethod::ReserveRunAudit, request);
        handle_reserve_run_audit(&envelope, state, self.peer, NOW).await
    }

    async fn record(
        &self,
        state: &crate::AgentSocketState,
        request: &RecordRunPolicyRequest,
    ) -> ResponseEnvelope {
        let envelope = envelope(AgentMethod::RecordRunPolicy, request);
        handle_record_run_policy(&envelope, state, self.peer, NOW + 1).await
    }
}

fn run_policy_row_count(fixture: &Fixture) -> Result<i64, Box<dyn std::error::Error>> {
    Ok(fixture.store().connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'RUN_POLICY'",
        [],
        |row| row.get(0),
    )?)
}

#[tokio::test]
async fn run_audit_reservation_requires_a_live_grant_and_an_approved_policy_for_the_profile()
-> Result<(), Box<dyn std::error::Error>> {
    const OTHER_PROFILE: &str = "lk_prof_staging";
    let fixture = Fixture::new()?;
    fixture.store().insert_profile_if_absent(OTHER_PROFILE, PROJECT, "staging", false, 1)?;
    let calls = RunAuditCalls::new(&fixture)?;
    let state = crate::AgentSocketState::locked("test");
    unlock_fixture(&state, PROJECT, &MASTER).await;

    // An approved policy, but no grant at all.
    let digest = approve_policy(&fixture, "dev")?;
    let request = calls.request(PROFILE, "dev", "lk_grant_run");
    assert_eq!(code(calls.reserve(&state, &request).await), "GrantRequired");

    // A grant for another process binding (no execution scope) does not count.
    run_policy_grant(&state, "lk_grant_bare", PROFILE, "dev", &calls.process).await;
    let mut bare = calls.request(PROFILE, "dev", "lk_grant_bare");
    bare.binding = calls.process.clone();
    assert_eq!(code(calls.reserve(&state, &bare).await), "AccessDenied");
    assert_eq!(
        code(calls.reserve(&state, &calls.request(PROFILE, "dev", "lk_grant_bare")).await),
        "GrantRequired"
    );

    // A grant for the policy under another profile: the grant is live, but
    // the approved `locket.toml` runs `dev` under the `dev` profile only.
    run_policy_grant(&state, "lk_grant_other", OTHER_PROFILE, "dev", &calls.binding("dev")).await;
    let other = calls.request(OTHER_PROFILE, "dev", "lk_grant_other");
    assert_eq!(code(calls.reserve(&state, &other).await), "AccessDenied");
    // ...nor does it authorize a reservation for the `dev` profile.
    assert_eq!(
        code(calls.reserve(&state, &calls.request(PROFILE, "dev", "lk_grant_other")).await),
        "GrantRequired"
    );

    // A policy that does not exist in `locket.toml`, with a matching grant.
    run_policy_grant(&state, "lk_grant_ghost", PROFILE, "ghost", &calls.binding("ghost")).await;
    let ghost = calls.request(PROFILE, "ghost", "lk_grant_ghost");
    assert_eq!(code(calls.reserve(&state, &ghost).await), "AccessDenied");

    // The policy changed after approval: not approved until refreshed.
    run_policy_grant(&state, "lk_grant_run", PROFILE, "dev", &calls.binding("dev")).await;
    let toml_path = fixture.scope.project_root.join("locket.toml");
    let original = std::fs::read_to_string(&toml_path)?;
    std::fs::write(&toml_path, original.replace("require_agent=true", "require_agent=false"))?;
    assert_eq!(code(calls.reserve(&state, &request).await), "AccessDenied");
    // Unapproved altogether.
    fixture.store().delete_command_policy_index(PROJECT, "dev", None)?;
    assert_eq!(code(calls.reserve(&state, &request).await), "AccessDenied");
    std::fs::write(&toml_path, original)?;
    assert_eq!(approve_policy(&fixture, "dev")?, digest);
    assert!(state.run_audits.lock().await.is_empty());

    // A live grant for the same project, profile, policy and binding, with
    // the policy approved for that profile: reserved, with its revision.
    let reserved = success(calls.reserve(&state, &request).await);
    assert_eq!(reserved["policy_digest"], digest);
    let reservation_id = reserved["reservation_id"].as_str().ok_or("reservation id")?.to_owned();
    let mut record = RecordRunPolicyRequest {
        reservation_id,
        binding: calls.binding("dev"),
        audit: run_audit_fields("dev"),
    };
    // The client cannot choose the recorded revision.
    record.audit.policy_digest = Some("0".repeat(64));
    assert_eq!(success(calls.record(&state, &record).await)["recorded"], true);
    let metadata: String = fixture.store().connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'RUN_POLICY'",
        [],
        |row| row.get(0),
    )?;
    let metadata: Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata["policy_digest"], digest);
    assert_eq!(metadata["run_id"], "lk_run_fixture");
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn run_audit_reservation_survives_idle_expiry_and_is_idempotent_and_process_bound()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let digest = approve_policy(&fixture, "dev")?;
    let calls = RunAuditCalls::new(&fixture)?;
    let reserve = calls.request(PROFILE, "dev", "lk_grant_run");

    // A locked vault cannot reserve.
    let locked = crate::AgentSocketState::locked("test");
    run_policy_grant(&locked, "lk_grant_run", PROFILE, "dev", &calls.binding("dev")).await;
    assert_eq!(code(calls.reserve(&locked, &reserve).await), "UnlockRequired");

    let state = crate::AgentSocketState::locked("test");
    unlock_fixture(&state, PROJECT, &MASTER).await;
    run_policy_grant(&state, "lk_grant_run", PROFILE, "dev", &calls.binding("dev")).await;
    let reserved = success(calls.reserve(&state, &reserve).await);
    let reservation_id = reserved["reservation_id"].as_str().ok_or("reservation id")?.to_owned();

    // The unlock expires and the grant is revoked while the run is still
    // going; the reservation stays and needs neither.
    tokio::time::advance(std::time::Duration::from_hours(24)).await;
    assert_eq!(state.expire_unlocks(i128::from(i64::MAX)).await?, 1);
    state.grants.lock().await.revoke("lk_grant_run");
    let mut request = RecordRunPolicyRequest {
        reservation_id: reservation_id.clone(),
        binding: GrantBinding::new(calls.process.pid, "forged-start")
            .with_execution("dev", calls.root.clone()),
        audit: run_audit_fields("dev"),
    };
    assert_eq!(code(calls.record(&state, &request).await), "AccessDenied");
    request.binding = calls.binding("dev");
    request.audit.policy = "other".into();
    assert_eq!(code(calls.record(&state, &request).await), "AccessDenied");
    request.audit.policy = "dev".into();
    request.audit.run_id = "lk_run_other".into();
    assert_eq!(code(calls.record(&state, &request).await), "AccessDenied");
    request.audit.run_id = "lk_run_fixture".into();
    assert_eq!(success(calls.record(&state, &request).await)["recorded"], true);
    // A retry after a lost reply is answered without a second row.
    assert_eq!(success(calls.record(&state, &request).await)["recorded"], true);
    assert_eq!(run_policy_row_count(&fixture)?, 1);
    // A retry under another run id or binding is still refused.
    request.audit.run_id = "lk_run_other".into();
    assert_eq!(code(calls.record(&state, &request).await), "GrantRequired");
    request.audit.run_id = "lk_run_fixture".into();
    assert!(state.run_audits.lock().await.is_empty(), "a tombstone is not a live reservation");

    let store = fixture.store();
    let (profile_id, status, metadata): (String, String, String) = store.connection().query_row(
        "SELECT profile_id, status, metadata_json FROM audit_log WHERE action = 'RUN_POLICY'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    assert_eq!((profile_id.as_str(), status.as_str()), (PROFILE, "SUCCESS"));
    let mut expected = run_audit_fields("dev");
    expected.policy_digest = Some(digest);
    assert_eq!(serde_json::from_str::<Value>(&metadata)?, expected.metadata_json());

    // An explicit lock discards a pending reservation.
    unlock_fixture(&state, PROJECT, &MASTER).await;
    run_policy_grant(&state, "lk_grant_run", PROFILE, "dev", &calls.binding("dev")).await;
    let mut second = reserve.clone();
    second.run_id = "lk_run_second".into();
    let reserved = success(calls.reserve(&state, &second).await);
    request.reservation_id = reserved["reservation_id"].as_str().ok_or("id")?.to_owned();
    request.audit.run_id = "lk_run_second".into();
    let lock = envelope(AgentMethod::Lock, &json!({"project_id": PROJECT}));
    let _ = crate::server::dispatch(&lock, &state).await;
    assert!(state.run_audits.lock().await.is_empty());
    assert_eq!(code(calls.record(&state, &request).await), "GrantRequired");
    Ok(())
}

#[tokio::test]
async fn a_failed_run_audit_append_keeps_the_reservation_for_a_retry()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    approve_policy(&fixture, "dev")?;
    let calls = RunAuditCalls::new(&fixture)?;
    let state = crate::AgentSocketState::locked("test");
    unlock_fixture(&state, PROJECT, &MASTER).await;
    run_policy_grant(&state, "lk_grant_run", PROFILE, "dev", &calls.binding("dev")).await;
    let reserved =
        success(calls.reserve(&state, &calls.request(PROFILE, "dev", "lk_grant_run")).await);
    let request = RecordRunPolicyRequest {
        reservation_id: reserved["reservation_id"].as_str().ok_or("reservation id")?.to_owned(),
        binding: calls.binding("dev"),
        audit: run_audit_fields("dev"),
    };

    state.run_audits.lock().await.fail_next_appends(1);
    assert!(matches!(calls.record(&state, &request).await, ResponseEnvelope::Error(_)));
    assert_eq!(run_policy_row_count(&fixture)?, 0);
    assert_eq!(state.run_audits.lock().await.len(), 1, "the reservation survived the failure");

    assert_eq!(success(calls.record(&state, &request).await)["recorded"], true);
    assert_eq!(success(calls.record(&state, &request).await)["recorded"], true);
    assert_eq!(run_policy_row_count(&fixture)?, 1);
    assert!(state.run_audits.lock().await.is_empty());
    Ok(())
}

#[cfg(unix)]
impl RunAuditCalls {
    async fn observe(
        &self,
        state: &crate::AgentSocketState,
        reservation_id: &str,
        child_pid: u32,
    ) -> ResponseEnvelope {
        let request = ObserveRunChildRequest {
            reservation_id: reservation_id.to_owned(),
            binding: self.binding("dev"),
            run_id: "lk_run_fixture".into(),
            child_pid,
        };
        let envelope = envelope(AgentMethod::ObserveRunChild, &request);
        handle_observe_run_child(&envelope, state, self.peer, NOW).await
    }
}

/// A `dev` run reserved under a live grant; returns the reservation id.
#[cfg(unix)]
async fn reserved_dev_run(
    fixture: &Fixture,
    calls: &RunAuditCalls,
    state: &crate::AgentSocketState,
) -> Result<String, Box<dyn std::error::Error>> {
    approve_policy(fixture, "dev")?;
    unlock_fixture(state, PROJECT, &MASTER).await;
    run_policy_grant(state, "lk_grant_run", PROFILE, "dev", &calls.binding("dev")).await;
    let reserved =
        success(calls.reserve(state, &calls.request(PROFILE, "dev", "lk_grant_run")).await);
    Ok(reserved["reservation_id"].as_str().ok_or("reservation id")?.to_owned())
}

/// A SUCCESS row that passed by uptime: interrupted after `uptime_ms`.
#[cfg(unix)]
fn interrupted_success(uptime_ms: u64, ready_after_ms: u64) -> RunPolicyAudit {
    let mut audit = run_audit_fields("dev");
    audit.child_exit = Some(130);
    audit.run_end = Some(RunEndAuditFields {
        ended_by: RunEndedBy::Interrupt,
        uptime_ms,
        ready_after_ms: Some(ready_after_ms),
    });
    audit
}

#[cfg(unix)]
fn last_run_policy_metadata(fixture: &Fixture) -> Result<Value, Box<dyn std::error::Error>> {
    let metadata: String = fixture.store().connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'RUN_POLICY'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| row.get(0),
    )?;
    Ok(serde_json::from_str(&metadata)?)
}

#[cfg(unix)]
struct ReapOnDrop(std::process::Child);

#[cfg(unix)]
impl Drop for ReapOnDrop {
    fn drop(&mut self) {
        let _killed = self.0.kill();
        let _reaped = self.0.wait();
    }
}

#[cfg(unix)]
#[tokio::test]
async fn a_forged_uptime_success_with_no_reported_child_is_recorded_unobserved()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let calls = RunAuditCalls::new(&fixture)?;
    let state = crate::AgentSocketState::locked("test");
    let reservation_id = reserved_dev_run(&fixture, &calls, &state).await?;
    // A SUCCESS whose uptime does not meet its own threshold is malformed.
    let mut request = RecordRunPolicyRequest {
        reservation_id,
        binding: calls.binding("dev"),
        audit: interrupted_success(900, 15_000),
    };
    assert_eq!(code(calls.record(&state, &request).await), "MetadataInvalid");
    // The launcher claims the child stayed up 20 s, but never reported a
    // child: recorded, marked unobserved, so readiness does not count it.
    request.audit = interrupted_success(20_000, 15_000);
    assert_eq!(success(calls.record(&state, &request).await)["recorded"], true);
    let metadata = last_run_policy_metadata(&fixture)?;
    assert_eq!(metadata["status"], "SUCCESS");
    assert_eq!(metadata["observed_by_agent"], false, "{metadata}");
    assert!(metadata.get("observed_uptime_ms").is_none(), "{metadata}");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn the_agent_observes_only_a_live_child_of_the_reserving_process()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let calls = RunAuditCalls::new(&fixture)?;
    let state = crate::AgentSocketState::locked("test");
    let reservation_id = reserved_dev_run(&fixture, &calls, &state).await?;

    // Not a child of the reserving process: init, the launcher itself, a
    // PID that is not running.
    for pid in [1, calls.process.pid, u32::MAX >> 1] {
        assert_eq!(
            code(calls.observe(&state, &reservation_id, pid).await),
            "AccessDenied",
            "{pid}"
        );
    }
    let child = ReapOnDrop(std::process::Command::new("/bin/sleep").arg("30").spawn()?);
    // Another reservation id is not this run's.
    assert_eq!(
        code(calls.observe(&state, "lk_runaudit_other", child.0.id()).await),
        "GrantRequired"
    );
    // The launch grant must still be live.
    state.grants.lock().await.revoke("lk_grant_run");
    assert_eq!(code(calls.observe(&state, &reservation_id, child.0.id()).await), "GrantRequired");
    run_policy_grant(&state, "lk_grant_run", PROFILE, "dev", &calls.binding("dev")).await;
    assert_eq!(
        success(calls.observe(&state, &reservation_id, child.0.id()).await)["observed"],
        true
    );
    // One child per run.
    assert_eq!(code(calls.observe(&state, &reservation_id, child.0.id()).await), "AccessDenied");

    // Recorded at once, a 15 s interrupt success is refused: the agent saw
    // the child for a moment only.
    let mut request = RecordRunPolicyRequest {
        reservation_id,
        binding: calls.binding("dev"),
        audit: interrupted_success(20_000, 15_000),
    };
    assert_eq!(code(calls.record(&state, &request).await), "AccessDenied");
    assert_eq!(run_policy_row_count(&fixture)?, 0);
    // A threshold the observed lifetime meets (within the slack) passes,
    // and the row carries the agent's own measurement.
    tokio::time::sleep(Duration::from_millis(800)).await;
    request.audit = interrupted_success(1_000, 1_000);
    assert_eq!(success(calls.record(&state, &request).await)["recorded"], true);
    let metadata = last_run_policy_metadata(&fixture)?;
    assert_eq!(metadata["observed_by_agent"], true, "{metadata}");
    let observed = metadata["observed_uptime_ms"].as_u64().ok_or("observed_uptime_ms")?;
    assert!((700..5_000).contains(&observed), "{metadata}");
    Ok(())
}

#[cfg(unix)]
#[tokio::test]
async fn an_observed_child_that_exits_stops_its_clock() -> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let calls = RunAuditCalls::new(&fixture)?;
    let state = crate::AgentSocketState::locked("test");
    let reservation_id = reserved_dev_run(&fixture, &calls, &state).await?;
    let mut child = std::process::Command::new("/bin/sleep").arg("0.3").spawn()?;
    assert_eq!(success(calls.observe(&state, &reservation_id, child.id()).await)["observed"], true);
    let _status = child.wait()?;
    // Long after the child exited, the observed lifetime is still its own.
    tokio::time::sleep(Duration::from_millis(2_200)).await;
    let request = RecordRunPolicyRequest {
        reservation_id,
        binding: calls.binding("dev"),
        audit: interrupted_success(2_000, 2_000),
    };
    assert_eq!(code(calls.record(&state, &request).await), "AccessDenied");
    Ok(())
}

async fn import_with_fresh_grant(
    fixture: &Fixture,
    state: &crate::AgentSocketState,
    request: &ImportDotenvRequest,
) -> ResponseEnvelope {
    fixture.grant(state, GrantAction::ImportDotenv).await;
    let response =
        handle_import_dotenv(&envelope(AgentMethod::ImportDotenv, request), state, NOW).await;
    assert!(!serde_json::to_string(&response).unwrap().contains(CANARY));
    response
}

#[tokio::test]
async fn dotenv_import_skips_linked_names_and_verifies_them_against_the_global_vault()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let shared = seed_shared_vault(&fixture, &state).await?;
    set_link_fixture_value(&state, &shared, "GLOBAL_TOKEN", "user-local", CANARY).await;
    link_fixture_token(&state, &fixture).await;
    let store = fixture.store();

    // A plain import keeps the link and never writes a shadowing local copy.
    let plain = fixture.import(&format!("TOKEN={CANARY}\nNEW=fresh-fixture\n"), false);
    let imported = success(import_with_fresh_grant(&fixture, &state, &plain).await);
    assert_eq!(imported["imported_names"], json!(["NEW"]));
    assert_eq!(imported["skipped_names"], json!(["TOKEN"]));
    assert_eq!(imported["skipped_linked_names"], json!(["TOKEN"]));
    assert!(imported.get("verified_matching_names").is_none());
    assert!(store.get_active_secret(PROJECT, PROFILE, "TOKEN", "user-local")?.is_none());
    assert!(store.resolve_active_secret_link(PROJECT, PROFILE, "TOKEN")?.is_some());

    // Verification compares the linked `@shared` value, in previews and imports.
    for dry_run in [true, false] {
        let mut matching = fixture.import(&format!("TOKEN={CANARY}\n"), false);
        matching.verify_skipped = true;
        matching.dry_run = dry_run;
        let verified = success(import_with_fresh_grant(&fixture, &state, &matching).await);
        assert_eq!(verified["skipped_linked_names"], json!(["TOKEN"]));
        assert_eq!(verified["verified_matching_names"], json!(["TOKEN"]));
        assert!(verified.get("mismatched_names").is_none());

        let mut changed = fixture.import("TOKEN=changed-linked-fixture\n", false);
        changed.verify_skipped = true;
        changed.dry_run = dry_run;
        let mismatched = success(import_with_fresh_grant(&fixture, &state, &changed).await);
        assert_eq!(mismatched["mismatched_names"], json!(["TOKEN"]));
        assert!(mismatched.get("verified_matching_names").is_none());
        assert!(!mismatched.to_string().contains("changed-linked-fixture"));
    }
    assert!(store.get_active_secret(PROJECT, PROFILE, "TOKEN", "user-local")?.is_none());

    // Filtered imports never verify, so they need no Global Vault key.
    state.unlock_cache.lock().await.evict(SHARED_PROJECT);
    let mut filtered = fixture.import(&format!("TOKEN={CANARY}\nOTHER=x\n"), false);
    filtered.verify_skipped = true;
    filtered.exclude = vec!["OTHER".into()];
    let filtered = success(import_with_fresh_grant(&fixture, &state, &filtered).await);
    assert_eq!(filtered["skipped_linked_names"], json!(["TOKEN"]));
    assert!(filtered.get("verified_matching_names").is_none());
    assert!(filtered.get("mismatched_names").is_none());

    // With `@shared` locked, verification fails closed and rolls back earlier writes.
    let mut locked = fixture.import(&format!("FIRST=rolled-back-fixture\nTOKEN={CANARY}\n"), false);
    locked.verify_skipped = true;
    let ResponseEnvelope::Error(error) = import_with_fresh_grant(&fixture, &state, &locked).await
    else {
        panic!("a locked Global Vault must refuse linked verification");
    };
    assert_eq!(error.error, "UnlockRequired");
    assert_eq!(error.message, SHARED_LINK_UNLOCK_REQUIRED_MESSAGE);
    assert!(store.get_active_secret(PROJECT, PROFILE, "FIRST", "user-local")?.is_none());

    // The in-process path has no unlock cache and refuses the same way.
    let error = import_dotenv_with_master(&locked, &MASTER, 1).unwrap_err();
    assert_eq!(error.code, "UnlockRequired");
    assert_eq!(error.message, SHARED_LINK_UNLOCK_REQUIRED_MESSAGE);
    assert!(store.get_active_secret(PROJECT, PROFILE, "FIRST", "user-local")?.is_none());
    Ok(())
}

#[tokio::test]
async fn dotenv_import_skips_and_verifies_against_the_effective_value_under_source_precedence()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::SetSecret).await;
    let store = fixture.store();
    let scope = fixture.scope.clone();
    let verify = |text: &str| {
        let mut request = fixture.import(text, false);
        request.verify_skipped = true;
        request
    };

    // machine-local LIVE outranks user-local OLD: OLD in .env must not verify.
    set_link_fixture_value(&state, &scope, "FOO", "machine-local", "live-fixture").await;
    set_link_fixture_value(&state, &scope, "FOO", "user-local", "old-fixture").await;
    let outranked =
        success(import_with_fresh_grant(&fixture, &state, &verify("FOO=old-fixture\n")).await);
    assert_eq!(outranked["skipped_names"], json!(["FOO"]));
    assert_eq!(outranked["mismatched_names"], json!(["FOO"]));
    assert!(outranked.get("verified_matching_names").is_none());
    let live =
        success(import_with_fresh_grant(&fixture, &state, &verify("FOO=live-fixture\n")).await);
    assert_eq!(live["verified_matching_names"], json!(["FOO"]));

    // Only machine-local: a stale .env value is skipped and mismatched, never
    // imported as a shadowed user-local row.
    set_link_fixture_value(&state, &scope, "BAR", "machine-local", "live-bar").await;
    let shadowed =
        success(import_with_fresh_grant(&fixture, &state, &verify("BAR=stale-bar\n")).await);
    assert_eq!(shadowed["skipped_names"], json!(["BAR"]));
    assert_eq!(shadowed["mismatched_names"], json!(["BAR"]));
    assert!(shadowed.get("imported_names").is_none());
    assert!(store.get_active_secret(PROJECT, PROFILE, "BAR", "user-local")?.is_none());

    // Only team-managed: a user-local import layers over it, and that row is
    // what runtime serves and a later import compares with.
    set_link_fixture_value(&state, &scope, "BAZ", "team-managed", "team-baz").await;
    let mut plain = fixture.import("BAZ=override-baz\n", false);
    plain.source = Some("user-local".into());
    let team = success(import_with_fresh_grant(&fixture, &state, &plain).await);
    assert_eq!(team["imported_names"], json!(["BAZ"]));
    assert!(team.get("skipped_names").is_none());
    assert!(store.get_active_secret(PROJECT, PROFILE, "BAZ", "user-local")?.is_some());
    let matching =
        success(import_with_fresh_grant(&fixture, &state, &verify("BAZ=override-baz\n")).await);
    assert_eq!(matching["verified_matching_names"], json!(["BAZ"]));
    let outdated =
        success(import_with_fresh_grant(&fixture, &state, &verify("BAZ=team-baz\n")).await);
    assert_eq!(outdated["mismatched_names"], json!(["BAZ"]));

    // `--overwrite` rotates the import source.
    let mut overwrite = fixture.import("BAZ=override-baz-2\n", true);
    overwrite.source = Some("user-local".into());
    let written = success(import_with_fresh_grant(&fixture, &state, &overwrite).await);
    assert_eq!(written["overwritten_names"], json!(["BAZ"]));
    assert!(store.get_active_secret(PROJECT, PROFILE, "BAZ", "user-local")?.is_some());
    Ok(())
}

#[tokio::test]
async fn compare_dotenv_buckets_names_by_effective_value_and_consumes_its_grant()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = Fixture::new()?;
    let state = fixture.state(GrantAction::ImportDotenv).await;
    let seed = fixture.import(&format!("SAME={CANARY}\nCHANGED=vault\nOLD=kept\n"), false);
    success(handle_import_dotenv(&envelope(AgentMethod::ImportDotenv, &seed), &state, NOW).await);
    let store = fixture.store();
    let old = store.get_active_secret(PROJECT, PROFILE, "OLD", "user-local")?.unwrap();
    store.set_secret_expiry_policy(
        &old.id,
        locket_store::SecretExpiryPolicy { expires_at: Some(1), rotate_after_days: None },
        2,
    )?;

    let path = fixture.scope.project_root.join(".env.compare");
    std::fs::write(&path, format!("SAME={CANARY}\nCHANGED=file-{CANARY}\nOLD=kept\nNEW=x\n"))?;
    let request =
        CompareDotenvRequest { scope: fixture.scope.clone(), env_path: path, literal: false };
    fixture.grant(&state, GrantAction::ImportDotenv).await;
    let response =
        handle_compare_dotenv(&envelope(AgentMethod::CompareDotenv, &request), &state, NOW).await;
    assert!(!serde_json::to_string(&response)?.contains(CANARY));
    let payload = success(response);
    assert_eq!(payload["matching"], json!(["SAME"]));
    assert_eq!(payload["differs"], json!(["CHANGED"]));
    assert_eq!(payload["expired"], json!(["OLD"]));
    assert_eq!(payload["missing"], json!(["NEW"]));
    // Read-only: nothing was written for the missing name.
    assert!(store.get_secret_by_source(PROJECT, PROFILE, "NEW", "user-local")?.is_none());
    // The grant authorized one comparison.
    assert_eq!(
        code(
            handle_compare_dotenv(&envelope(AgentMethod::CompareDotenv, &request), &state, NOW)
                .await
        ),
        "GrantRequired"
    );
    // Another action's grant does not authorize a comparison.
    fixture.grant(&state, GrantAction::ApplyPolicy).await;
    assert_eq!(
        code(
            handle_compare_dotenv(&envelope(AgentMethod::CompareDotenv, &request), &state, NOW)
                .await
        ),
        "GrantRequired"
    );
    Ok(())
}
