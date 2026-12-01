#![allow(clippy::unwrap_used, clippy::panic, clippy::future_not_send)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use locket_crypto::KeyBytes;
use locket_platform::{
    LocalUserVerification, LocalUserVerificationRequest, LocalUserVerifier, MasterKeyStore,
    MemoryLocalUserVerifier, PassphraseFallbackMasterKeyStore, PlatformError,
};
use locket_store::Store;
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::envelope::{RequestEnvelope, ResponseEnvelope};
use crate::grant::{GrantAction, GrantValidation, MAX_GRANT_BATCH};
use crate::method::AgentMethod;
use crate::server::current_unix_nanos;
use crate::tests::{insert_wrapped_audit_key, test_peer, test_process_binding};

#[derive(Default)]
struct ProjectKeys(Mutex<BTreeMap<String, Zeroizing<KeyBytes>>>);

impl MasterKeyStore for ProjectKeys {
    fn store_master_key(&self, id: &str, key: &KeyBytes) -> Result<(), PlatformError> {
        self.0.lock().unwrap().insert(id.to_owned(), Zeroizing::new(*key));
        Ok(())
    }

    fn load_master_key(&self, id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
        self.0.lock().unwrap().get(id).cloned().ok_or(PlatformError::MasterKeyNotFound)
    }

    fn delete_master_key(&self, id: &str) -> Result<(), PlatformError> {
        self.0.lock().unwrap().remove(id);
        Ok(())
    }
}

/// Counts every verification the agent asks for.
struct CountingVerifier {
    verifier: MemoryLocalUserVerifier,
    requests: Mutex<Vec<LocalUserVerificationRequest>>,
}

impl LocalUserVerifier for CountingVerifier {
    fn verify_user(
        &self,
        request: &LocalUserVerificationRequest,
    ) -> Result<LocalUserVerification, PlatformError> {
        self.requests.lock().unwrap().push(request.clone());
        self.verifier.verify_user(request)
    }
}

struct Fixture {
    state: crate::AgentSocketState,
    store: Store,
    path: std::path::PathBuf,
    verifier: Arc<CountingVerifier>,
    _directory: tempfile::TempDir,
}

impl Fixture {
    /// Three unlocked vaults on an agent that requires daemon verification.
    async fn new(verifier: MemoryLocalUserVerifier) -> Self {
        Self::build(verifier, true).await
    }

    /// [`Fixture::new`]; without `audited`, the agent knows no store path, so
    /// only items naming their own `store_path` open a store.
    async fn build(verifier: MemoryLocalUserVerifier, audited: bool) -> Self {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("store.db");
        let mut store = Store::open(&path).unwrap();
        store.initialize_schema().unwrap();
        let keys = Arc::new(ProjectKeys::default());
        for (id, name, byte) in [("one", "Alpha", 7), ("two", "Beta", 8), ("three", "Gamma", 9)] {
            store.insert_project_if_absent(id, name, 1).unwrap();
            store
                .insert_profile_if_absent(&format!("{id}-profile"), id, "default", false, 1)
                .unwrap();
            keys.store_master_key(id, &[byte; 32]).unwrap();
            insert_wrapped_audit_key(&store, id, &[byte; 32], &[byte + 10; 32]).unwrap();
            let root = directory.path().join(id);
            std::fs::create_dir(&root).unwrap();
            crate::prepare_exec::install_approved_policy_fixture(
                &mut store,
                &root,
                &format!(
                    "schema_version=1\nproject_id='{id}'\ndefault_profile='default'\n\
                     [commands.fixture]\nargv=['fixture']\nttl='600s'\n",
                ),
            )
            .unwrap();
        }
        store.insert_profile_if_absent("one-prod", "one", "prod", true, 1).unwrap();
        let verifier = Arc::new(CountingVerifier { verifier, requests: Mutex::default() });
        let state = crate::AgentSocketState::with_stores(
            "grant batch test",
            crate::current_process_uid(),
            keys,
            Arc::new(PassphraseFallbackMasterKeyStore::new(directory.path().join("fallback"))),
        )
        .with_user_verifier(verifier.clone());
        let state = if audited { state.with_canonical_store_path(path.clone()) } else { state };
        if audited {
            let projects: Vec<Value> = ["one", "two", "three"]
                .into_iter()
                .map(|id| {
                    json!({
                        "project_id": id, "ttl_seconds": 600,
                        "audit": {"store_path": path, "profile_id": format!("{id}-profile")},
                    })
                })
                .collect();
            let unlock = RequestEnvelope::new(
                "unlock",
                AgentMethod::UnlockBatch,
                json!({"projects": projects}),
            );
            let response = crate::dispatch(&unlock, &state).await;
            assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
        } else {
            // Cached keys with no audit context: the agent knows no store.
            for (id, byte) in [("one", 7), ("two", 8), ("three", 9)] {
                state.unlock_cache.lock().await.insert(
                    id.to_owned(),
                    crate::UnlockEntry::new(
                        vec![byte; 32],
                        current_unix_nanos(),
                        std::time::Duration::from_secs(600),
                        crate::UnlockMethod::Passphrase,
                    ),
                );
            }
        }
        // Unlocking above did not verify; from here on every grant would.
        let state = state.with_daemon_user_verification(true);
        Self { state, store, path, verifier, _directory: directory }
    }

    fn verifications(&self) -> Vec<LocalUserVerificationRequest> {
        self.verifier.requests.lock().unwrap().clone()
    }

    async fn batch(&self, grants: Vec<Value>) -> ResponseEnvelope {
        let request = RequestEnvelope::new(
            "batch",
            AgentMethod::RequestGrantBatch,
            json!({"grants": grants}),
        );
        crate::dispatch_with_peer(&request, &self.state, Some(test_peer(&self.state))).await
    }

    fn grant_rows(&self) -> Vec<Value> {
        let mut statement = self
            .store
            .connection()
            .prepare("SELECT metadata_json FROM audit_log WHERE action = 'AGENT_GRANT'")
            .unwrap();
        statement
            .query_map([], |row| row.get::<_, String>(0))
            .unwrap()
            .map(|json| serde_json::from_str(&json.unwrap()).unwrap())
            .collect()
    }
}

fn item(project: &str, action: &str) -> Value {
    let mut payload = json!({
        "project_id": project,
        "profile_id": format!("{project}-profile"),
        "action": action,
        "confirm_dangerous": false,
        "ttl_seconds": 600,
        "binding": test_process_binding(),
    });
    if action == "ResolveReference" {
        payload["policy_name"] = json!("fixture");
    }
    payload
}

fn error_of(response: ResponseEnvelope) -> (String, String) {
    let ResponseEnvelope::Error(error) = response else {
        panic!("expected an error, received {response:?}");
    };
    (error.error, error.message)
}

#[tokio::test]
async fn batch_refuses_every_grant_when_an_approval_changes_during_verification() {
    struct ReapprovingVerifier {
        store_path: std::path::PathBuf,
    }

    impl LocalUserVerifier for ReapprovingVerifier {
        fn verify_user(
            &self,
            request: &LocalUserVerificationRequest,
        ) -> Result<LocalUserVerification, PlatformError> {
            let root = self.store_path.parent().unwrap().join("two");
            let mut store = Store::open(&self.store_path).unwrap();
            crate::prepare_exec::install_approved_policy_fixture(
                &mut store,
                &root,
                "schema_version=1\nproject_id='two'\ndefault_profile='default'\n\
                 [commands.fixture]\nargv=['fixture']\nttl='300s'\n",
            )
            .unwrap();
            MemoryLocalUserVerifier::allowing().verify_user(request)
        }
    }

    let mut fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    fixture.state = fixture
        .state
        .clone()
        .with_user_verifier(Arc::new(ReapprovingVerifier { store_path: fixture.path.clone() }));
    let (code, reason) = error_of(
        fixture.batch(vec![item("one", "ImportDotenv"), item("two", "ResolveReference")]).await,
    );
    assert_eq!(code, "AccessDenied");
    assert!(reason.contains("grant 2 of 2"), "{reason}");
    assert!(fixture.state.grants.lock().await.is_empty());
    assert_eq!(fixture.grant_rows(), Vec::<Value>::new());
}

#[tokio::test]
async fn a_batch_across_projects_verifies_once_and_issues_scoped_grants() {
    let fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    let items = vec![
        item("one", "ImportDotenv"),
        item("one", "ImportDotenv"),
        item("two", "ImportDotenv"),
        item("two", "ImportDotenv"),
        item("three", "ResolveReference"),
    ];
    let response = fixture.batch(items).await;
    let ResponseEnvelope::Success(success) = response else {
        panic!("batch refused: {response:?}");
    };
    assert_eq!(
        fixture.verifications(),
        [LocalUserVerificationRequest::new(
            "request_grant_batch",
            "approve 5 Locket grants: Alpha (default): import .env values (2); Beta (default): import .env values (2); Gamma (default): give secret values to an approved command (1)",
        )],
    );
    let issued = success.payload["grants"].as_array().unwrap();
    assert_eq!(issued.len(), 5);
    let binding = test_process_binding();
    let grants = fixture.state.grants.lock().await;
    let now = current_unix_nanos();
    let expected = [
        ("one", GrantAction::ImportDotenv),
        ("one", GrantAction::ImportDotenv),
        ("two", GrantAction::ImportDotenv),
        ("two", GrantAction::ImportDotenv),
        ("three", GrantAction::ResolveReference),
    ];
    let mut ids = std::collections::BTreeSet::new();
    for (grant, (project, action)) in issued.iter().zip(expected) {
        let id = grant["grant_id"].as_str().unwrap();
        assert!(ids.insert(id.to_owned()), "grant ids must be distinct");
        let profile = format!("{project}-profile");
        assert_eq!(
            grants.validate(id, project, &profile, action, now, Some(&binding)),
            GrantValidation::Valid
        );
        // Each grant keeps its own scope: no other project, profile, or action.
        assert_ne!(
            grants.validate(id, "two-x", &profile, action, now, Some(&binding)),
            GrantValidation::Valid
        );
        assert_ne!(
            grants.validate(id, project, &profile, GrantAction::Export, now, Some(&binding)),
            GrantValidation::Valid
        );
    }
    drop(grants);
    let rows = fixture.grant_rows();
    assert_eq!(rows.len(), 5, "{rows:?}");
    let verified_at = &rows[0]["user_verification"]["verified_at_unix_nanos"];
    for row in &rows {
        assert_eq!(row["batch_size"], 5);
        assert_eq!(row["command"], "agent RequestGrantBatch");
        assert_eq!(row["user_verification"]["satisfied"], true);
        assert_eq!(&row["user_verification"]["verified_at_unix_nanos"], verified_at);
    }
}

#[tokio::test]
async fn a_declined_verification_issues_nothing() {
    for verifier in [MemoryLocalUserVerifier::denying(), MemoryLocalUserVerifier::cancelled()] {
        let fixture = Fixture::new(verifier).await;
        let (code, _) = error_of(
            fixture.batch(vec![item("one", "ImportDotenv"), item("two", "ImportDotenv")]).await,
        );
        assert_eq!(code, "UserVerificationFailed");
        assert_eq!(fixture.verifications().len(), 1);
        assert!(fixture.state.grants.lock().await.is_empty());
        assert_eq!(fixture.grant_rows().len(), 0);
    }
}

#[tokio::test]
async fn one_unauthorized_item_refuses_the_batch_before_verifying() {
    let fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    let lock = RequestEnvelope::new("lock", AgentMethod::Lock, json!({"project_id": "two"}));
    assert!(matches!(crate::dispatch(&lock, &fixture.state).await, ResponseEnvelope::Success(_)));
    let mut dangerous = item("one", "ImportDotenv");
    dangerous["profile_id"] = json!("one-prod");
    let mut foreign = item("one", "ImportDotenv");
    foreign["binding"]["pid"] = json!(u32::MAX);
    let cases = [
        (
            vec![item("one", "ImportDotenv"), item("two", "ImportDotenv")],
            "UnlockRequired",
            "grant 2 of 2 (project two)",
        ),
        (
            vec![dangerous, item("three", "ImportDotenv")],
            "ConfirmationFailed",
            "grant 1 of 2 (project one)",
        ),
        (
            vec![item("three", "ImportDotenv"), foreign],
            "AccessDenied",
            "grant 2 of 2 (project one)",
        ),
    ];
    for (items, expected, position) in cases {
        let (code, message) = error_of(fixture.batch(items).await);
        assert_eq!(code, expected, "{message}");
        assert!(message.starts_with(position), "{message}");
    }
    assert_eq!(fixture.verifications().len(), 0, "no item may prompt when one is refused");
    assert!(fixture.state.grants.lock().await.is_empty());
    assert_eq!(fixture.grant_rows().len(), 0);
}

#[tokio::test]
async fn empty_oversized_and_automation_batches_are_refused() {
    let fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    assert_eq!(error_of(fixture.batch(Vec::new()).await).0, "MetadataInvalid");
    let oversized = vec![item("one", "ImportDotenv"); MAX_GRANT_BATCH + 1];
    assert_eq!(error_of(fixture.batch(oversized).await).0, "MetadataInvalid");
    let request = RequestEnvelope::new(
        "batch",
        AgentMethod::RequestGrantBatch,
        json!({"grants": [item("one", "ImportDotenv")], "auth": {}}),
    );
    let response =
        crate::dispatch_with_peer(&request, &fixture.state, Some(test_peer(&fixture.state))).await;
    assert!(matches!(response, ResponseEnvelope::Error(_)), "{response:?}");
    assert_eq!(fixture.verifications().len(), 0);
    assert!(fixture.state.grants.lock().await.is_empty());
}

#[tokio::test]
async fn batch_grants_stay_bound_to_the_requesting_process() {
    let fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    let ResponseEnvelope::Success(success) = fixture.batch(vec![item("one", "ImportDotenv")]).await
    else {
        panic!("batch refused");
    };
    let grant_id = success.payload["grants"][0]["grant_id"].as_str().unwrap().to_owned();
    // Another process presenting the id is refused at dispatch.
    let other = crate::PeerIdentity::new(fixture.state.daemon_uid, Some(u32::MAX - 1), 9);
    let revoke =
        RequestEnvelope::new("revoke", AgentMethod::RevokeGrant, json!({"grant_id": grant_id}));
    let (code, message) =
        error_of(crate::dispatch_with_peer(&revoke, &fixture.state, Some(other)).await);
    assert_eq!(code, "GrantRequired", "{message}");
    // A different start time for the same PID does not match the binding.
    let mut recycled = test_process_binding();
    recycled.process_start_time.push('9');
    let grants = fixture.state.grants.lock().await;
    assert_eq!(
        grants.validate(
            &grant_id,
            "one",
            "one-profile",
            GrantAction::ImportDotenv,
            current_unix_nanos(),
            Some(&recycled),
        ),
        GrantValidation::ProcessMismatch
    );
    drop(grants);
    let response =
        crate::dispatch_with_peer(&revoke, &fixture.state, Some(test_peer(&fixture.state))).await;
    assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
    assert!(fixture.state.grants.lock().await.is_empty());
}

#[tokio::test]
async fn an_unverified_agent_issues_a_batch_without_prompting() {
    let mut fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    fixture.state = fixture.state.clone().with_daemon_user_verification(false);
    let response = fixture.batch(vec![item("one", "ResolveReference")]).await;
    assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
    assert_eq!(fixture.verifications().len(), 0);
    assert_eq!(fixture.grant_rows().len(), 0);
}

#[test]
fn the_prompt_groups_by_project_and_profile() {
    let make = |project: &str, profile: &str, action: &str| {
        let mut payload = item(project, action);
        payload["profile_id"] = json!(profile);
        crate::server::AuthorizedGrant {
            payload: serde_json::from_value(payload).unwrap(),
            peer: crate::PeerIdentity::new(0, Some(1), 1),
            secret: None,
            prepared_policy: None,
        }
    };
    let grants = [
        make("app", "dev", "RunPolicy"),
        make("app", "dev", "RunPolicy"),
        make("app", "prod", "ResolveReference"),
        make("lk_proj_shared_test", "default", "ResolveReference"),
    ];
    let directory = tempfile::tempdir().unwrap();
    let mut store = Store::open(directory.path().join("store.db")).unwrap();
    store.initialize_schema().unwrap();
    store.insert_project_if_absent("app", "app", 1).unwrap();
    store.insert_profile_if_absent("dev", "app", "dev", false, 1).unwrap();
    store.insert_profile_if_absent("prod", "app", "prod", true, 1).unwrap();
    let mut names = super::BatchNames::default();
    names.record(&store, "app", "dev");
    names.record(&store, "app", "prod");
    assert_eq!(
        super::batch_reason(&grants, &names),
        "approve 4 Locket grants: app (dev): run an approved command (2); app (DANGEROUS profile prod): give secret values to an approved command (1); Global Vault (@shared): give secret values to an approved command (1)"
    );
    assert_eq!(
        super::batch_reason(&grants[..1], &names),
        "approve 1 Locket grant: app (dev): run an approved command (1)"
    );
}

#[tokio::test]
async fn an_audit_failure_revokes_every_grant_in_the_batch() {
    let fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    fixture
        .store
        .connection()
        .execute_batch(
            "CREATE TRIGGER reject_beta_grant BEFORE INSERT ON audit_log
             WHEN NEW.action = 'AGENT_GRANT' AND NEW.project_id = 'two'
             BEGIN SELECT RAISE(ABORT, 'fixture grant audit failure'); END;",
        )
        .unwrap();
    let (code, _) = error_of(
        fixture.batch(vec![item("one", "ImportDotenv"), item("two", "ImportDotenv")]).await,
    );
    assert_eq!(code, "AuditIntegrityFailed");
    assert_eq!(fixture.verifications().len(), 1);
    assert!(fixture.state.grants.lock().await.is_empty(), "no grant may survive a failed batch");
    // Rows appended before the failure stay in the append-only log, naming
    // grants that were revoked before the batch was published.
    let rows = fixture.grant_rows();
    assert_eq!(rows.len(), 1, "{rows:?}");
    assert_eq!(rows[0]["batch_size"], 2);
}

#[tokio::test]
async fn policy_approval_grants_across_projects_share_one_verification() {
    let fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    let mut dangerous = item("one", "ApplyPolicy");
    dangerous["profile_id"] = json!("one-prod");
    dangerous["confirm_dangerous"] = json!(true);
    let response = fixture
        .batch(vec![dangerous, item("two", "ApplyPolicy"), item("three", "ApplyPolicy")])
        .await;
    let ResponseEnvelope::Success(success) = response else {
        panic!("batch refused: {response:?}");
    };
    // The prompt names the policy approvals and the dangerous profile.
    assert_eq!(
        fixture.verifications(),
        [LocalUserVerificationRequest::new(
            "request_grant_batch",
            "approve 3 Locket grants: Alpha (DANGEROUS profile prod): approve command policies (1); Beta (default): approve command policies (1); Gamma (default): approve command policies (1)",
        )],
    );
    let binding = test_process_binding();
    let grants = fixture.state.grants.lock().await;
    let now = current_unix_nanos();
    let scopes = [("one", "one-prod"), ("two", "two-profile"), ("three", "three-profile")];
    for (grant, (project, profile)) in
        success.payload["grants"].as_array().unwrap().iter().zip(scopes)
    {
        let id = grant["grant_id"].as_str().unwrap();
        assert_eq!(
            grants.validate(id, project, profile, GrantAction::ApplyPolicy, now, Some(&binding)),
            GrantValidation::Valid
        );
    }
}

#[tokio::test]
async fn only_per_profile_import_reference_and_approval_grants_share_a_batch_approval() {
    let fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    let mut bundle = item("two", "ImportDotenv");
    bundle["profile_id"] = json!(crate::backup::BUNDLE_PROJECT_GRANT_SCOPE);
    let mut cases: Vec<(String, Value)> =
        ["Reveal", "Copy", "Export", "SetSecret", "DeleteSecret", "PrepareExec", "RunPolicy"]
            .into_iter()
            .map(|action| (action.to_owned(), item("two", action)))
            .collect();
    cases.push(("project-wide ImportDotenv".to_owned(), bundle));
    for (label, refused) in cases {
        let (code, message) =
            error_of(fixture.batch(vec![item("one", "ImportDotenv"), refused]).await);
        assert_eq!(code, "AccessDenied", "{label}: {message}");
        assert!(message.contains("grant 2 of 2 cannot be batched"), "{label}: {message}");
    }
    assert_eq!(fixture.verifications(), Vec::<LocalUserVerificationRequest>::new());
    assert!(fixture.state.grants.lock().await.is_empty());
    assert_eq!(fixture.grant_rows().len(), 0);
}

#[tokio::test]
async fn the_prompt_names_every_dangerous_profile_in_the_batch() {
    let fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    let mut dangerous = item("one", "ImportDotenv");
    dangerous["profile_id"] = json!("one-prod");
    dangerous["confirm_dangerous"] = json!(true);
    let response =
        fixture.batch(vec![dangerous.clone(), dangerous, item("two", "ImportDotenv")]).await;
    assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
    assert_eq!(
        fixture.verifications(),
        [LocalUserVerificationRequest::new(
            "request_grant_batch",
            "approve 3 Locket grants: Alpha (DANGEROUS profile prod): import .env values (2); Beta (default): import .env values (1)",
        )],
    );
}

#[tokio::test]
async fn a_storeless_item_does_not_drop_the_audit_of_a_later_item() {
    let fixture = Fixture::build(MemoryLocalUserVerifier::allowing(), false).await;
    let path = fixture.path.clone();
    // The first item names no store, so the agent opens none for it; the
    // later items of the same project do, and one of them must keep its
    // handle rather than the first item claiming the project.
    let mut stored = item("one", "ImportDotenv");
    stored["store_path"] = json!(path);
    let response = fixture.batch(vec![item("one", "ImportDotenv"), stored.clone(), stored]).await;
    assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
    assert_eq!(fixture.verifications().len(), 1);
    let rows = fixture.grant_rows();
    // The handle a later item holds audits every grant of its project.
    assert_eq!(rows.len(), 3, "every item is audited: {rows:?}");
}

#[tokio::test]
async fn a_single_grant_prompt_names_the_action_project_and_profile_in_plain_words() {
    let fixture = Fixture::new(MemoryLocalUserVerifier::allowing()).await;
    for (item, expected) in [
        (
            item("one", "ImportDotenv"),
            "import .env values for Locket project Alpha (profile default)",
        ),
        (
            item("two", "ResolveReference"),
            "give secret values to an approved command for Locket project Beta (profile default)",
        ),
    ] {
        let request = RequestEnvelope::new("single", AgentMethod::RequestGrant, item);
        let response =
            crate::dispatch_with_peer(&request, &fixture.state, Some(test_peer(&fixture.state)))
                .await;
        assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
        let reasons: Vec<String> =
            fixture.verifications().into_iter().map(|request| request.reason).collect();
        assert_eq!(reasons.last().map(String::as_str), Some(expected), "{reasons:?}");
        assert!(reasons.iter().all(|reason| !reason.contains("lk_proj_")), "{reasons:?}");
    }
}
