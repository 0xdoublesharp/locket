//! Unit tests for the locket-agent protocol surface.
#![allow(clippy::expect_used)]
#![allow(clippy::unwrap_used)]
#![allow(clippy::panic)]

mod authz_conformance;

use super::{
    AgentMethod, DEFAULT_MAX_MESSAGE_SIZE, ErrorEnvelope, ListAuditResponse, ListSecretsResponse,
    LockState, PROTOCOL_VERSION, ProtocolError, RequestEnvelope, ResponseEnvelope,
    STATUS_HEARTBEAT_INTERVAL_SECS, StatusEvent, StatusEventKind, StatusEventSequence,
    StatusPayload, SuccessEnvelope, UnknownMethod, VerifyAuditResponse, decode_request_frame,
    decode_response_frame, encode_frame,
};
use serde_json::json;

pub fn test_process_binding() -> crate::GrantBinding {
    let live = locket_platform::current_process_binding().expect("test process identity");
    crate::GrantBinding::new(live.pid, live.process_start_time)
}

pub async fn dispatch_as_current_process(
    request: &RequestEnvelope,
    state: &crate::AgentSocketState,
) -> ResponseEnvelope {
    crate::dispatch_with_peer(request, state, Some(test_peer(state))).await
}

pub fn test_peer(state: &crate::AgentSocketState) -> crate::PeerIdentity {
    crate::PeerIdentity::new(state.daemon_uid, Some(std::process::id()), 1)
}

fn test_grant_record(grant_id: &str, expires_at_unix_nanos: i128) -> crate::grant::GrantRecord {
    let mut record = crate::grant::GrantRecord::new(crate::grant::GrantRecordFields {
        grant_id: grant_id.to_owned(),
        project_id: "p-1".to_owned(),
        profile_id: "prof-1".to_owned(),
        action: crate::grant::GrantAction::RunPolicy,
        binding: test_process_binding(),
        issued_at_unix_nanos: 0,
        ttl_seconds: 30,
        expires_at_unix_nanos,
    });
    record.observed_peer_pid = Some(record.binding.pid);
    record
}

#[test]
fn agent_methods_round_trip_through_wire_names() -> Result<(), UnknownMethod> {
    let methods = [
        AgentMethod::Status,
        AgentMethod::Unlock,
        AgentMethod::UnlockBatch,
        AgentMethod::Lock,
        AgentMethod::Shutdown,
        AgentMethod::RegisterClient,
        AgentMethod::RevokeClient,
        AgentMethod::RequestGrant,
        AgentMethod::RevokeGrant,
        AgentMethod::ExpireGrant,
        AgentMethod::ResolveReference,
        AgentMethod::PrepareExec,
        AgentMethod::ScanKnownValues,
        AgentMethod::ListRuntimeSessions,
        AgentMethod::ListPolicies,
        AgentMethod::ListDeviceMembers,
        AgentMethod::ListAudit,
        AgentMethod::Reveal,
        AgentMethod::Copy,
        AgentMethod::VerifyAudit,
        AgentMethod::ReadConfig,
        AgentMethod::WriteConfig,
        AgentMethod::SubscribeStatus,
        AgentMethod::CancelSubscription,
        AgentMethod::ClientHello,
        AgentMethod::ListSecrets,
        AgentMethod::ListVersions,
        AgentMethod::SetActiveProfile,
        AgentMethod::RegisterIdeEnvSession,
        AgentMethod::IdeEnvSession,
        AgentMethod::RegisterCommandPolicies,
        AgentMethod::PolicyDoctor,
        AgentMethod::ExportBundle,
        AgentMethod::ImportBundle,
        AgentMethod::VerifyBundle,
        AgentMethod::RecoveryRotate,
        AgentMethod::ImportDotenv,
        AgentMethod::CompareDotenv,
        AgentMethod::RecordEnvArchive,
        AgentMethod::ReserveRunAudit,
        AgentMethod::RecordRunPolicy,
        AgentMethod::ObserveRunChild,
        AgentMethod::ApproveCommandPolicies,
    ];

    for method in methods {
        assert_eq!(method.as_str().parse::<AgentMethod>()?, method);
    }
    assert_eq!(AgentMethod::UnlockBatch.as_str(), "unlock_batch");

    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn verify_audit_returns_hmac_status_when_unlocked() -> Result<(), Box<dyn std::error::Error>>
{
    use crate::server::{AgentSocketState, dispatch};
    use locket_store::{AuditWrite, Store};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("lk_proj_agent_verify", "agent verify", 100)?;
    insert_wrapped_audit_key(&store, "lk_proj_agent_verify", &[42; 32], &[11; 32])?;
    let metadata = json!({
        "schema_version": 1,
        "action": "AUDIT_VERIFY",
        "status": "SUCCESS",
        "check_names": ["audit_hmac_chain"],
        "pass_count": 1,
        "warn_count": 0,
        "fail_count": 0,
        "skip_count": 0,
        "rows_verified": 0,
    });
    store.append_audit(
        &[11; 32],
        &AuditWrite {
            project_id: "lk_proj_agent_verify",
            profile_id: None,
            action: "AUDIT_VERIFY",
            status: "SUCCESS",
            secret_name: None,
            command: None,
            metadata_json: &metadata,
            timestamp: 100,
        },
    )?;

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("lk_proj_agent_verify", &[42; 32])?;
    let unlock = RequestEnvelope::new(
        "unlock",
        AgentMethod::Unlock,
        json!({
            "project_id": "lk_proj_agent_verify",
            "ttl_seconds": 30,
            "method": "OsKeychain"
        }),
    );
    assert!(matches!(dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));

    let verify = RequestEnvelope::new(
        "verify",
        AgentMethod::VerifyAudit,
        json!({
            "store_path": store_path,
            "project_id": "lk_proj_agent_verify"
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&verify, &state).await else {
        panic!("VerifyAudit should succeed");
    };
    let payload: VerifyAuditResponse = serde_json::from_value(success.payload)?;
    assert_eq!(payload.hmac_ok, Some(true));
    assert_eq!(payload.first_break_sequence, None);
    assert_eq!(payload.first_break_reason, None);
    assert_eq!(payload.rows_verified, 1);
    assert!(!payload.locked);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn verify_audit_is_locked_safe() -> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let state = AgentSocketState::locked("test-version");
    let verify = RequestEnvelope::new(
        "verify",
        AgentMethod::VerifyAudit,
        json!({
            "store_path": "/tmp/locket-verify-audit-locked.db",
            "project_id": "lk_proj_locked"
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&verify, &state).await else {
        panic!("locked VerifyAudit should succeed with skipped status");
    };
    let payload: VerifyAuditResponse = serde_json::from_value(success.payload)?;
    assert_eq!(payload.hmac_ok, None);
    assert_eq!(payload.first_break_sequence, None);
    assert_eq!(payload.first_break_reason, None);
    assert_eq!(payload.rows_verified, 0);
    assert!(payload.locked);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn verify_audit_reports_first_hmac_break() -> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};
    use locket_store::{AuditWrite, Store};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("lk_proj_agent_verify", "agent verify", 100)?;
    insert_wrapped_audit_key(&store, "lk_proj_agent_verify", &[42; 32], &[11; 32])?;
    let metadata = json!({
        "schema_version": 1,
        "action": "AUDIT_VERIFY",
        "status": "SUCCESS",
        "check_names": ["audit_hmac_chain"],
        "pass_count": 1,
        "warn_count": 0,
        "fail_count": 0,
        "skip_count": 0,
        "rows_verified": 0,
    });
    store.append_audit(
        &[11; 32],
        &AuditWrite {
            project_id: "lk_proj_agent_verify",
            profile_id: None,
            action: "AUDIT_VERIFY",
            status: "SUCCESS",
            secret_name: None,
            command: None,
            metadata_json: &metadata,
            timestamp: 100,
        },
    )?;
    store.connection().execute(
        "UPDATE audit_log SET hmac = zeroblob(32) WHERE project_id = ?1",
        ["lk_proj_agent_verify"],
    )?;

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("lk_proj_agent_verify", &[42; 32])?;
    let unlock = RequestEnvelope::new(
        "unlock",
        AgentMethod::Unlock,
        json!({
            "project_id": "lk_proj_agent_verify",
            "ttl_seconds": 30,
            "method": "OsKeychain"
        }),
    );
    assert!(matches!(dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));

    let verify = RequestEnvelope::new(
        "verify",
        AgentMethod::VerifyAudit,
        json!({
            "store_path": store_path,
            "project_id": "lk_proj_agent_verify"
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&verify, &state).await else {
        panic!("VerifyAudit should return a structural failure payload");
    };
    let payload: VerifyAuditResponse = serde_json::from_value(success.payload)?;
    assert_eq!(payload.hmac_ok, Some(false));
    assert_eq!(payload.first_break_sequence, Some(1));
    assert_eq!(payload.first_break_reason.as_deref(), Some("row hmac mismatch"));
    assert_eq!(payload.rows_verified, 0);
    assert!(!payload.locked);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_verify_audit_payload_returns_protocol_error() {
    use crate::server::{AgentSocketState, dispatch};

    let state = AgentSocketState::locked("test-version");
    let request =
        RequestEnvelope::new("verify", AgentMethod::VerifyAudit, json!({"project_id": "p"}));
    let ResponseEnvelope::Error(error) = dispatch(&request, &state).await else {
        panic!("malformed VerifyAudit payload must fail");
    };
    assert_eq!(error.error, "ProtocolError");
}

#[tokio::test(flavor = "current_thread")]
async fn list_audit_returns_filtered_metadata_and_chain_status()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};
    use locket_store::{AuditWrite, Store};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = Store::open(&store_path)?;
    store.initialize_schema()?;
    store.connection().execute(
        "INSERT INTO projects(id, name, created_at) VALUES ('lk_proj_test', 'test', 1)",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO profiles(id, project_id, name, dangerous, created_at)
         VALUES ('lk_prof_test', 'lk_proj_test', 'default', 0, 1)",
        [],
    )?;
    insert_wrapped_audit_key(&store, "lk_proj_test", &[7; 32], &[11; 32])?;
    for (timestamp, action, secret_name) in
        [(100, "SET", "DATABASE_URL"), (200, "COPY", "DATABASE_URL"), (300, "ROTATE", "API_TOKEN")]
    {
        let mut metadata = json!({
            "schema_version": 1,
            "action": action,
            "status": "SUCCESS",
            "profile_id": "lk_prof_test",
            "secret_name": secret_name,
            "source": "user-local",
            "command": "dev",
        });
        if action == "COPY" {
            metadata["access_mode"] = json!("clipboard");
        }
        store.append_audit(
            &[11; 32],
            &AuditWrite {
                project_id: "lk_proj_test",
                profile_id: Some("lk_prof_test"),
                action,
                status: "SUCCESS",
                secret_name: Some(secret_name),
                command: Some("dev"),
                metadata_json: &metadata,
                timestamp,
            },
        )?;
    }

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("lk_proj_test", &[7; 32])?;
    let unlock = RequestEnvelope::new(
        "unlock",
        AgentMethod::Unlock,
        json!({
            "project_id": "lk_proj_test",
            "ttl_seconds": 30,
            "method": "OsKeychain"
        }),
    );
    assert!(matches!(dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));

    let request = RequestEnvelope::new(
        "audit",
        AgentMethod::ListAudit,
        json!({
            "store_path": store_path,
            "project_id": "lk_proj_test",
            "profile_id": "lk_prof_test",
            "action": "COPY",
            "status": "SUCCESS",
            "since_unix_nanos": 150,
            "limit": 10,
            "redact_names": true
        }),
    );
    let response = dispatch(&request, &state).await;
    let ResponseEnvelope::Success(success) = response else {
        panic!("ListAudit should succeed");
    };
    let payload: ListAuditResponse = serde_json::from_value(success.payload)?;

    assert_eq!(payload.rows.len(), 1);
    assert_eq!(payload.rows[0].sequence, 2);
    assert_eq!(payload.rows[0].action, "COPY");
    assert_ne!(payload.rows[0].profile_id.as_deref(), Some("lk_prof_test"));
    assert_ne!(payload.rows[0].secret_name.as_deref(), Some("DATABASE_URL"));
    assert_ne!(payload.rows[0].command.as_deref(), Some("dev"));
    assert_eq!(payload.chain_status.hmac_ok, Some(true));
    assert_eq!(payload.chain_status.first_break_sequence, None);
    assert_eq!(payload.chain_status.rows_verified, 3);
    assert!(!payload.chain_status.locked);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn list_audit_is_locked_safe_but_skips_hmac_status() -> Result<(), Box<dyn std::error::Error>>
{
    use crate::server::{AgentSocketState, dispatch};
    use locket_store::{AuditWrite, Store};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = Store::open(&store_path)?;
    store.initialize_schema()?;
    store.connection().execute(
        "INSERT INTO projects(id, name, created_at) VALUES ('lk_proj_test', 'test', 1)",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO profiles(id, project_id, name, dangerous, created_at)
         VALUES ('lk_prof_test', 'lk_proj_test', 'default', 0, 1)",
        [],
    )?;
    let metadata = json!({
        "schema_version": 1,
        "action": "SET",
        "status": "SUCCESS",
        "profile_id": "lk_prof_test",
        "secret_name": "DATABASE_URL",
        "source": "user-local",
    });
    store.append_audit(
        &[7; 32],
        &AuditWrite {
            project_id: "lk_proj_test",
            profile_id: Some("lk_prof_test"),
            action: "SET",
            status: "SUCCESS",
            secret_name: Some("DATABASE_URL"),
            command: None,
            metadata_json: &metadata,
            timestamp: 100,
        },
    )?;

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "audit",
        AgentMethod::ListAudit,
        json!({
            "store_path": store_path,
            "project_id": "lk_proj_test",
            "limit": 10,
            "redact_names": false
        }),
    );
    let response = dispatch(&request, &state).await;
    let ResponseEnvelope::Success(success) = response else {
        panic!("ListAudit should succeed while locked");
    };
    let payload: ListAuditResponse = serde_json::from_value(success.payload)?;

    assert_eq!(payload.rows.len(), 1);
    assert_eq!(payload.rows[0].secret_name.as_deref(), Some("DATABASE_URL"));
    assert_eq!(payload.chain_status.hmac_ok, None);
    assert_eq!(payload.chain_status.first_break_sequence, None);
    assert_eq!(payload.chain_status.rows_verified, 0);
    assert!(payload.chain_status.locked);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn list_secrets_returns_metadata_ordered_by_source_precedence()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use locket_store::Store;
    use serde_json::json;

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = Store::open(&store_path)?;
    store.initialize_schema()?;
    store.connection().execute(
        "INSERT INTO projects(id, name, created_at) VALUES ('lk_proj_test', 'test', 1)",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO profiles(id, project_id, name, dangerous, created_at)
         VALUES ('lk_prof_test', 'lk_proj_test', 'default', 0, 1)",
        [],
    )?;
    for (id, name, source, required, version) in [
        ("lk_sec_team", "DATABASE_URL", "team-managed", true, 1),
        ("lk_sec_machine", "DATABASE_URL", "machine-local", false, 3),
        ("lk_sec_user", "DATABASE_URL", "user-local", false, 2),
        ("lk_sec_api", "API_TOKEN", "user-local", true, 1),
    ] {
        store.connection().execute(
            "INSERT INTO secrets(
               id, project_id, profile_id, name, source, origin, required,
               current_version, state, created_at, updated_at, last_rotated_at, deleted_at
             )
             VALUES (?1, 'lk_proj_test', 'lk_prof_test', ?2, ?3, 'manual', ?4, ?5, 'active', 100, 200, NULL, NULL)",
            (id, name, source, required, version),
        )?;
    }

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "secrets",
        AgentMethod::ListSecrets,
        json!({
            "store_path": store_path,
            "project_id": "lk_proj_test",
            "profile_id": "lk_prof_test",
            "redact_names": false
        }),
    );
    let response = dispatch(&request, &state).await;
    let ResponseEnvelope::Success(success) = response else {
        panic!("ListSecrets should succeed");
    };
    let payload: ListSecretsResponse = serde_json::from_value(success.payload)?;

    let ordered = payload
        .rows
        .iter()
        .map(|row| (row.name.as_str(), row.source.as_str(), row.source_precedence))
        .collect::<Vec<_>>();
    assert_eq!(
        ordered,
        vec![
            ("API_TOKEN", "user-local", 3),
            ("DATABASE_URL", "machine-local", 4),
            ("DATABASE_URL", "user-local", 3),
            ("DATABASE_URL", "team-managed", 1),
        ]
    );
    assert!(payload.rows[0].required);
    assert_eq!(payload.rows[1].current_version, 3);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn list_secrets_applies_privacy_aliases_and_remains_locked_safe()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use locket_store::Store;
    use serde_json::json;

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = Store::open(&store_path)?;
    store.initialize_schema()?;
    store.connection().execute(
        "INSERT INTO projects(id, name, created_at) VALUES ('lk_proj_test', 'test', 1)",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO profiles(id, project_id, name, dangerous, created_at)
         VALUES ('lk_prof_test', 'lk_proj_test', 'default', 0, 1)",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO secrets(
           id, project_id, profile_id, name, source, origin, required,
           current_version, state, created_at, updated_at, last_rotated_at, deleted_at
         )
         VALUES ('lk_sec_test', 'lk_proj_test', 'lk_prof_test', 'DATABASE_URL', 'user-local',
                 'manual', 1, 1, 'active', 100, 200, NULL, NULL)",
        [],
    )?;

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "secrets",
        AgentMethod::ListSecrets,
        json!({
            "store_path": store_path,
            "project_id": "lk_proj_test",
            "profile_id": "lk_prof_test",
            "redact_names": true
        }),
    );
    let response = dispatch(&request, &state).await;
    let ResponseEnvelope::Success(success) = response else {
        panic!("ListSecrets should succeed while locked");
    };
    let payload: ListSecretsResponse = serde_json::from_value(success.payload)?;

    assert_eq!(payload.rows.len(), 1);
    assert_ne!(payload.rows[0].name, "DATABASE_URL");
    assert_ne!(payload.rows[0].profile_id, "lk_prof_test");
    assert!(payload.rows[0].name.starts_with("secret-"));
    assert!(payload.rows[0].profile_id.starts_with("profile-"));
    Ok(())
}

#[test]
fn encodes_and_decodes_length_prefixed_request() -> Result<(), ProtocolError> {
    let request = RequestEnvelope::new("req-1", AgentMethod::Status, json!({"client_kind": "cli"}));

    let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
    assert_eq!(
        u32::from_le_bytes([frame[0], frame[1], frame[2], frame[3]]) as usize,
        frame.len() - 4
    );

    let (decoded, consumed) = decode_request_frame(&frame, DEFAULT_MAX_MESSAGE_SIZE)?;

    assert_eq!(decoded, request);
    assert_eq!(consumed, frame.len());
    Ok(())
}

#[test]
fn decodes_first_frame_and_reports_consumed_bytes() -> Result<(), ProtocolError> {
    let request = RequestEnvelope::new("req-1", AgentMethod::Status, json!({}));
    let mut bytes = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
    bytes.extend_from_slice(b"trailing bytes");

    let (decoded, consumed) = decode_request_frame(&bytes, DEFAULT_MAX_MESSAGE_SIZE)?;

    assert_eq!(decoded, request);
    assert!(consumed < bytes.len());
    Ok(())
}

#[test]
fn rejects_incomplete_prefix_and_payload() -> Result<(), ProtocolError> {
    assert!(matches!(
        decode_request_frame(&[1, 2], DEFAULT_MAX_MESSAGE_SIZE),
        Err(ProtocolError::IncompleteFrame)
    ));

    let request = RequestEnvelope::new("req-1", AgentMethod::Status, json!({}));
    let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
    let partial = &frame[..frame.len() - 1];

    assert!(matches!(
        decode_request_frame(partial, DEFAULT_MAX_MESSAGE_SIZE),
        Err(ProtocolError::IncompleteFrame)
    ));
    Ok(())
}

#[test]
fn rejects_oversized_frames_before_json_decode() {
    let mut frame = Vec::new();
    frame.extend_from_slice(&10_u32.to_le_bytes());
    frame.extend_from_slice(b"0123456789");

    assert!(matches!(
        decode_request_frame(&frame, 9),
        Err(ProtocolError::MessageTooLarge { length: 10, maximum: 9 })
    ));
}

#[test]
fn encode_rejects_payloads_over_configured_maximum() {
    let request = RequestEnvelope::new("req-1", AgentMethod::Status, json!({"data": "x"}));

    assert!(matches!(
        encode_frame(&request, 1),
        Err(ProtocolError::MessageTooLarge { maximum: 1, .. })
    ));
}

#[test]
fn rejects_unknown_protocol_version() -> Result<(), ProtocolError> {
    let request = RequestEnvelope {
        v: 99,
        id: "req-1".to_owned(),
        kind: AgentMethod::Status.as_str().to_owned(),
        payload: json!({}),
        client_version: None,
    };
    let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;

    assert!(matches!(
        decode_request_frame(&frame, DEFAULT_MAX_MESSAGE_SIZE),
        Err(ProtocolError::UnsupportedVersion { version: 99 })
    ));
    Ok(())
}

#[test]
fn unknown_request_methods_decode_then_fail_method_lookup() -> Result<(), ProtocolError> {
    let request = RequestEnvelope {
        v: PROTOCOL_VERSION,
        id: "req-1".to_owned(),
        kind: "Nope".to_owned(),
        payload: json!({}),
        client_version: None,
    };
    let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;

    let (decoded, consumed) = decode_request_frame(&frame, DEFAULT_MAX_MESSAGE_SIZE)?;
    assert_eq!(consumed, frame.len());
    assert_eq!(decoded.kind, "Nope");
    assert!(matches!(
        decoded.method(),
        Err(ProtocolError::UnknownMethod(error)) if error.method == "Nope"
    ));
    Ok(())
}

#[test]
fn constructors_emit_spec_envelope_shapes() {
    let success = SuccessEnvelope::new("req-1", json!({"ok": "payload"}));
    assert_eq!(success.v, PROTOCOL_VERSION);
    assert!(success.ok);
    assert_eq!(success.id, "req-1");

    let error = ErrorEnvelope::new("req-2", "AccessDenied", "access denied", false);
    assert_eq!(error.v, PROTOCOL_VERSION);
    assert!(!error.ok);
    assert!(!error.retryable);
    assert_eq!(error.error, "AccessDenied");
}

#[test]
fn response_debug_hides_secret_values_without_changing_the_wire_format() -> Result<(), ProtocolError>
{
    let value = "response-debug-secret-canary";
    let response = ResponseEnvelope::Success(SuccessEnvelope::new("read", json!({"value": value})));
    assert!(!format!("{response:?}").contains(value));
    let frame = encode_frame(&response, DEFAULT_MAX_MESSAGE_SIZE)?;
    assert_eq!(decode_response_frame(&frame, DEFAULT_MAX_MESSAGE_SIZE)?.0, response);
    Ok(())
}

#[test]
fn response_envelope_deserializes_by_success_marker_shape() -> Result<(), serde_json::Error> {
    let success_value = json!({
        "v": PROTOCOL_VERSION,
        "id": "req-1",
        "ok": true,
        "payload": {"ready": true}
    });
    let error_value = json!({
        "v": PROTOCOL_VERSION,
        "id": "req-2",
        "ok": false,
        "error": "AccessDenied",
        "message": "access denied",
        "retryable": false
    });

    let success: ResponseEnvelope = serde_json::from_value(success_value)?;
    let error: ResponseEnvelope = serde_json::from_value(error_value)?;

    assert!(matches!(success, ResponseEnvelope::Success(envelope) if envelope.ok));
    assert!(matches!(error, ResponseEnvelope::Error(envelope) if !envelope.ok));
    Ok(())
}

#[test]
fn status_payload_is_metadata_only() {
    let payload = StatusPayload::locked("0.1.0");

    assert_eq!(payload.lock_state, LockState::Locked);
    assert_eq!(payload.live_grant_count, 0);
    assert!(payload.project_id.is_none());
    assert!(payload.profile_name.is_none());
}

#[test]
fn heartbeat_status_event_uses_spec_wire_shape() -> Result<(), serde_json::Error> {
    let payload = StatusPayload::locked("0.1.0");
    let event = StatusEvent::heartbeat(7, payload);
    let value = serde_json::to_value(&event)?;

    assert_eq!(STATUS_HEARTBEAT_INTERVAL_SECS, 30);
    assert_eq!(event.kind, StatusEventKind::Heartbeat);
    assert!(event.is_heartbeat());
    assert!(!event.is_state_change());
    assert_eq!(
        value,
        json!({
            "kind": "heartbeat",
            "sequence": 7,
            "lock_state": "locked",
            "project_id": null,
            "profile_name": null,
            "live_grant_count": 0,
            "agent_version": "0.1.0",
            "unlock_ttl_seconds": null,
            "running_session_count": 0,
            "scan_warning_count": 0,
            "recent_audit_status": "unknown",
            "pinned_reference_warning_count": 0
        })
    );
    Ok(())
}

#[test]
fn status_event_sequence_is_monotonic_and_marks_heartbeat_as_keepalive() {
    let mut sequence = StatusEventSequence::new();
    let first = sequence.status(StatusPayload::locked("0.1.0"));
    let heartbeat = sequence.heartbeat(StatusPayload::locked("0.1.0"));
    let third = sequence.status(StatusPayload::locked("0.1.0"));

    assert_eq!(first.sequence, 1);
    assert_eq!(heartbeat.sequence, 2);
    assert_eq!(third.sequence, 3);
    assert!(first.is_state_change());
    assert!(!heartbeat.is_state_change());
}

#[test]
fn status_event_success_envelope_decodes_for_stream_clients() -> Result<(), ProtocolError> {
    let event = StatusEvent::heartbeat(9, StatusPayload::locked("0.1.0"));
    let response = SuccessEnvelope::new("sub-1", serde_json::to_value(&event)?);
    let frame = encode_frame(&response, DEFAULT_MAX_MESSAGE_SIZE)?;

    let (decoded, consumed) = decode_response_frame(&frame, DEFAULT_MAX_MESSAGE_SIZE)?;
    assert_eq!(consumed, frame.len());
    assert!(matches!(decoded, ResponseEnvelope::Success(_)));
    let ResponseEnvelope::Success(success) = decoded else {
        return Ok(());
    };
    let decoded_event: StatusEvent = serde_json::from_value(success.payload)?;

    assert!(decoded_event.is_heartbeat());
    assert_eq!(decoded_event.sequence, 9);
    assert_eq!(decoded_event.status.lock_state, LockState::Locked);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unlock_then_lock_round_trip() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("p-1", &[9; 32]).expect("seed master key");
    state.grants.lock().await.insert(test_grant_record("g-live", i128::MAX));

    let unlock = RequestEnvelope::new(
        "req-1",
        AgentMethod::Unlock,
        json!({
            "project_id": "p-1",
            "ttl_seconds": 30,
            "method": "OsKeychain"
        }),
    );
    let response = dispatch(&unlock, &state).await;
    assert!(matches!(response, ResponseEnvelope::Success(_)));
    let populated = !state.unlock_cache.lock().await.is_empty();
    assert!(populated, "Unlock should populate the cache");

    let lock = RequestEnvelope::new("req-2", AgentMethod::Lock, json!({}));
    let response = dispatch(&lock, &state).await;
    assert!(matches!(response, ResponseEnvelope::Success(_)));
    let cleared = state.unlock_cache.lock().await.is_empty();
    assert!(cleared, "Lock must clear every cache entry");
    assert!(state.grants.lock().await.is_empty(), "Lock must clear live grants");
}

#[tokio::test(flavor = "current_thread")]
async fn shutdown_locks_and_notifies_daemon_loop() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("p-1", &[7; 32]).expect("seed master key");
    state.grants.lock().await.insert(test_grant_record("g-live", i128::MAX));

    let unlock = RequestEnvelope::new(
        "req-1",
        AgentMethod::Unlock,
        json!({
            "project_id": "p-1",
            "ttl_seconds": 30,
            "method": "OsKeychain"
        }),
    );
    assert!(matches!(dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));

    let shutdown_notified = state.shutdown.notified();
    let shutdown =
        RequestEnvelope::new("req-2", AgentMethod::Shutdown, json!({ "source": "process_exit" }));
    assert!(matches!(dispatch(&shutdown, &state).await, ResponseEnvelope::Success(_)));
    shutdown_notified.await;

    assert!(state.unlock_cache.lock().await.is_empty(), "Shutdown must clear cache entries");
    assert!(state.grants.lock().await.is_empty(), "Shutdown must clear live grants");
}

#[tokio::test(flavor = "current_thread")]
async fn unlock_and_lock_publish_status_changes() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("p-1", &[1; 32]).expect("seed master key");
    let mut subscriber = state.status_hub.subscribe().await;
    let initial = subscriber.next_event().await.expect("initial status event");
    assert_eq!(initial.status.lock_state, LockState::Locked);

    let unlock = RequestEnvelope::new(
        "req-1",
        AgentMethod::Unlock,
        json!({
            "project_id": "p-1",
            "ttl_seconds": 30,
            "method": "OsKeychain"
        }),
    );
    assert!(matches!(dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));

    let unlocked = subscriber.next_event().await.expect("unlock status event");
    assert!(unlocked.is_state_change());
    assert_eq!(unlocked.status.lock_state, LockState::Unlocked);
    assert_eq!(unlocked.status.unlock_ttl_seconds, Some(30));

    let lock = RequestEnvelope::new("req-2", AgentMethod::Lock, json!({}));
    assert!(matches!(dispatch(&lock, &state).await, ResponseEnvelope::Success(_)));

    let locked = subscriber.next_event().await.expect("lock status event");
    assert!(locked.is_state_change());
    assert_eq!(locked.status.lock_state, LockState::Locked);
    assert_eq!(locked.status.unlock_ttl_seconds, None);
}

#[tokio::test(flavor = "current_thread")]
async fn session_lock_event_clears_cache_grants_and_publishes_status() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use crate::session_lock::SessionLockSource;
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("p-1", &[1; 32]).expect("seed master key");
    state.grants.lock().await.insert(test_grant_record("g-live", i128::MAX));
    let mut subscriber = state.status_hub.subscribe().await;
    let initial = subscriber.next_event().await.expect("initial status event");
    assert_eq!(initial.status.lock_state, LockState::Locked);

    let unlock = RequestEnvelope::new(
        "req-1",
        AgentMethod::Unlock,
        json!({
            "project_id": "p-1",
            "ttl_seconds": 30,
            "method": "OsKeychain"
        }),
    );
    assert!(matches!(dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));
    let unlocked = subscriber.next_event().await.expect("unlock status event");
    assert_eq!(unlocked.status.lock_state, LockState::Unlocked);

    let outcome = state
        .lock_for_session_event(SessionLockSource::ScreenLock, crate::server::current_unix_nanos())
        .await
        .expect("session lock succeeds");

    assert_eq!(outcome.cached_keys_cleared, 1);
    assert_eq!(outcome.live_grants_revoked, 1);
    assert!(state.unlock_cache.lock().await.is_empty());
    assert!(state.grants.lock().await.is_empty());
    let locked = subscriber.next_event().await.expect("session-lock status event");
    assert!(locked.is_state_change());
    assert_eq!(locked.status.lock_state, LockState::Locked);
    assert_eq!(locked.status.unlock_ttl_seconds, None);
}

#[tokio::test(flavor = "current_thread")]
async fn lock_with_audit_context_appends_metadata_only_lock_row()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::{Value, json};

    let tempdir = tempfile::tempdir()?;
    let store_path = tempdir.path().join("locket.sqlite3");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.connection().execute(
        "INSERT INTO projects(id, name, created_at) VALUES ('lk_proj_test', 'test', 1)",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO profiles(id, project_id, name, dangerous, created_at)
         VALUES ('lk_prof_test', 'lk_proj_test', 'default', 0, 1)",
        [],
    )?;
    insert_snapshot_fixture_audit_key(&store, "lk_proj_test")?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("lk_proj_test", &[42; 32])?;
    let unlock = RequestEnvelope::new(
        "req-1",
        AgentMethod::Unlock,
        json!({
            "project_id": "lk_proj_test",
            "ttl_seconds": 30,
            "method": "OsKeychain",
            "audit": {
                "store_path": store_path,
                "profile_id": "lk_prof_test"
            }
        }),
    );
    assert!(matches!(dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));
    state.grants.lock().await.insert(test_grant_record("g-live", i128::MAX));

    let lock = RequestEnvelope::new(
        "req-2",
        AgentMethod::Lock,
        json!({
            "source": "screen_lock"
        }),
    );
    assert!(matches!(dispatch(&lock, &state).await, ResponseEnvelope::Success(_)));

    let store = locket_store::Store::open(&store_path)?;
    let (action, profile_id, metadata): (String, String, String) = store.connection().query_row(
        "SELECT action, profile_id, metadata_json
         FROM audit_log
         WHERE project_id = 'lk_proj_test' AND action = 'LOCK'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
    )?;
    let metadata: Value = serde_json::from_str(&metadata)?;
    assert_eq!(action, "LOCK");
    assert_eq!(profile_id, "lk_prof_test");
    assert_eq!(metadata["source"], "screen_lock");
    assert_eq!(metadata["cached_keys_cleared"], 1);
    assert_eq!(metadata["live_grants_revoked"], 1);
    assert_eq!(metadata["metadata_only"], true);
    assert!(metadata.get("secret_name").is_none());
    assert!(store.verify_audit_chain_read_only("lk_proj_test", &[11; 32])?.hmac_ok);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn lock_audit_failure_returns_corrupt_db_after_clearing_state()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let tempdir = tempfile::tempdir()?;
    let store_path = tempdir.path().join("locket.sqlite3");
    locket_store::Store::open(&store_path)?.initialize_schema()?;
    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("lk_proj_test", &[7; 32])?;
    let unlock = RequestEnvelope::new(
        "req-1",
        AgentMethod::Unlock,
        json!({
            "project_id": "lk_proj_test",
            "ttl_seconds": 30,
            "method": "OsKeychain",
            "audit": {
                "store_path": store_path,
                "profile_id": "lk_prof_test"
            }
        }),
    );
    assert!(matches!(dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));
    state.grants.lock().await.insert(test_grant_record("g-live", i128::MAX));
    std::fs::remove_file(store_path)?;

    let lock = RequestEnvelope::new("req-2", AgentMethod::Lock, json!({}));
    let ResponseEnvelope::Error(error) = dispatch(&lock, &state).await else {
        return Err("missing audit store should fail lock response".into());
    };
    assert_eq!(error.error, "CorruptDb");
    assert!(state.unlock_cache.lock().await.is_empty());
    assert!(state.grants.lock().await.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn session_lock_event_without_audit_context_is_locked_safe() {
    use crate::server::AgentSocketState;
    use crate::session_lock::SessionLockSource;
    use crate::unlock_cache::{UnlockEntry, UnlockMethod};
    use std::time::Duration;

    let state = AgentSocketState::locked("test-version");
    state.unlock_cache.lock().await.insert(
        "p-1".to_owned(),
        UnlockEntry::new(b"k".to_vec(), 0, Duration::from_secs(30), UnlockMethod::Passphrase),
    );
    let outcome = state.lock_for_session_event(SessionLockSource::UserSessionSwitch, 1).await;

    let outcome = outcome.expect("session lock without audit context succeeds");
    assert_eq!(outcome.cached_keys_cleared, 1);
    assert_eq!(outcome.live_grants_revoked, 0);
    assert!(state.unlock_cache.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_unlock_payload_returns_protocol_error() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    let unlock = RequestEnvelope::new(
        "req-1",
        AgentMethod::Unlock,
        // The required project selector is missing.
        json!({"ttl_seconds": 30}),
    );

    let ResponseEnvelope::Error(error) = dispatch(&unlock, &state).await else {
        unreachable!("malformed Unlock payload must fail");
    };
    assert_eq!(error.error, "ProtocolError");
    assert!(state.unlock_cache.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_lock_payload_returns_protocol_error() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    let lock = RequestEnvelope::new(
        "req-1",
        AgentMethod::Lock,
        json!({
            "source": "not-a-source"
        }),
    );

    let ResponseEnvelope::Error(error) = dispatch(&lock, &state).await else {
        unreachable!("malformed Lock payload must fail");
    };
    assert_eq!(error.error, "ProtocolError");
    assert!(state.unlock_cache.lock().await.is_empty());
    assert!(state.grants.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn unlock_pulls_master_key_from_keychain_and_caches_it_for_status()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use crate::status::LockState;
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("p-keychain", &[11; 32])?;

    let unlock = RequestEnvelope::new(
        "req-keychain",
        AgentMethod::Unlock,
        json!({
            "project_id": "p-keychain",
            "ttl_seconds": 30,
            "method": "OsKeychain"
        }),
    );
    assert!(matches!(dispatch(&unlock, &state).await, ResponseEnvelope::Success(_)));

    // The cache holds the unwrapped master key; the cached method is
    // `OsKeychain` regardless of what the client hinted.
    let method = state
        .unlock_cache
        .lock()
        .await
        .lookup("p-keychain")
        .map(crate::unlock_cache::UnlockEntry::method);
    assert_eq!(method, Some(crate::unlock_cache::UnlockMethod::OsKeychain));

    let snapshot = state.status_snapshot(crate::server::current_unix_nanos()).await;
    assert_eq!(snapshot.lock_state, LockState::Unlocked);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unlock_writes_unlock_audit_row_with_agent_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use locket_crypto::{
        HkdfWrapInfo, KeyPurpose, KeyWrapAad, KeyWrapPurpose, derive_wrapping_key_v1, generate_key,
        key_wrap_aad_v1, wrap_key_material_v1,
    };
    use locket_store::KeyRecord;
    use serde_json::{Value, json};

    let tempdir = tempfile::tempdir()?;
    let store_path = tempdir.path().join("store.sqlite3");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.connection().execute(
        "INSERT INTO projects(id, name, created_at) VALUES ('lk_proj_unlock_audit', 'test', 100)",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO profiles(id, project_id, name, dangerous, created_at)
         VALUES ('lk_prof_unlock', 'lk_proj_unlock_audit', 'default', 0, 100)",
        [],
    )?;

    // Generate a real master key and wrap a real audit key under it so
    // the agent's UNLOCK row can derive a chained HMAC key.
    let master_key = *generate_key()?;
    let purpose = KeyPurpose::Audit;
    let audit_key = *generate_key()?;
    let key_record_id = "lk_key_audit_unlock_audit";
    let wrapping_key = derive_wrapping_key_v1(
        &master_key,
        &HkdfWrapInfo::new("lk_proj_unlock_audit", None, purpose),
    )?;
    let aad = key_wrap_aad_v1(&KeyWrapAad::new(
        "lk_proj_unlock_audit",
        key_record_id,
        None,
        0,
        KeyWrapPurpose::from(purpose),
    ))?;
    let wrapped = wrap_key_material_v1(&wrapping_key, &audit_key, &aad)?;
    store.insert_key(&KeyRecord {
        id: key_record_id.to_owned(),
        project_id: "lk_proj_unlock_audit".to_owned(),
        profile_id: None,
        purpose: purpose.as_str().to_owned(),
        wrapped_material: wrapped.ciphertext.clone(),
        nonce: wrapped.nonce,
        created_at: 100,
    })?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    state.seed_master_key("lk_proj_unlock_audit", &master_key)?;

    let unlock = RequestEnvelope::new(
        "req-audit",
        AgentMethod::Unlock,
        json!({
            "project_id": "lk_proj_unlock_audit",
            "ttl_seconds": 45,
            "method": "OsKeychain",
            "audit": {
                "store_path": store_path,
                "profile_id": "lk_prof_unlock"
            }
        }),
    );
    let response = dispatch(&unlock, &state).await;
    assert!(
        matches!(response, ResponseEnvelope::Success(_)),
        "unlock should succeed: {response:?}"
    );

    let store = locket_store::Store::open(&store_path)?;
    let (action, profile_id, command, metadata): (String, String, Option<String>, String) =
        store.connection().query_row(
            "SELECT action, profile_id, command, metadata_json
             FROM audit_log
             WHERE project_id = 'lk_proj_unlock_audit'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
        )?;
    let metadata: Value = serde_json::from_str(&metadata)?;
    assert_eq!(action, "UNLOCK");
    assert_eq!(profile_id, "lk_prof_unlock");
    assert_eq!(command.as_deref(), Some("unlock"));
    assert_eq!(metadata["client_kind"], "agent");
    assert_eq!(metadata["method"], "OsKeychain");
    assert_eq!(metadata["ttl_seconds"], 45);
    assert_eq!(metadata["agent_available"], true);
    assert!(metadata.get("secret_name").is_none());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unlock_falls_back_to_passphrase_when_keychain_is_empty()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use locket_crypto::generate_key;
    use locket_platform::{MemoryMasterKeyStore, PassphraseFallbackMasterKeyStore};
    use serde_json::json;
    use std::sync::Arc;

    let tempdir = tempfile::tempdir()?;
    let passphrase_dir = tempdir.path().join("passphrase-fallback");
    let passphrase_store = Arc::new(PassphraseFallbackMasterKeyStore::new(&passphrase_dir));
    let master_key = *generate_key()?;
    passphrase_store.store_master_key(
        "p-passphrase",
        &master_key,
        b"correct horse battery staple",
        100,
    )?;

    // Memory keychain is empty; passphrase store has the entry.
    let key_store: Arc<dyn locket_platform::MasterKeyStore + Send + Sync> =
        Arc::new(MemoryMasterKeyStore::default());
    let state = AgentSocketState::with_stores(
        "test-version",
        crate::peer_cred::current_process_uid(),
        key_store,
        passphrase_store,
    );

    let unlock = RequestEnvelope::new(
        "req-passphrase",
        AgentMethod::Unlock,
        json!({
            "project_id": "p-passphrase",
            "passphrase": "correct horse battery staple",
            "ttl_seconds": 30,
            "method": "Passphrase"
        }),
    );
    let response = crate::server::dispatch(&unlock, &state).await;
    assert!(
        matches!(response, ResponseEnvelope::Success(_)),
        "passphrase unlock should succeed: {response:?}"
    );
    let method = state
        .unlock_cache
        .lock()
        .await
        .lookup("p-passphrase")
        .map(crate::unlock_cache::UnlockEntry::method);
    assert_eq!(method, Some(crate::unlock_cache::UnlockMethod::Passphrase));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unlock_falls_back_to_passphrase_when_the_keychain_is_unavailable()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use locket_platform::PassphraseFallbackMasterKeyStore;
    use serde_json::json;
    use std::sync::Arc;

    let tempdir = tempfile::tempdir()?;
    let passphrase_store =
        Arc::new(PassphraseFallbackMasterKeyStore::new(tempdir.path().join("passphrase-fallback")));
    let master_key = *locket_crypto::generate_key()?;
    passphrase_store.store_master_key("p-nokeychain", &master_key, b"fallback words", 100)?;
    let request = |passphrase: Option<&str>| {
        RequestEnvelope::new(
            "req-nokeychain",
            AgentMethod::Unlock,
            json!({
                "project_id": "p-nokeychain",
                "passphrase": passphrase,
                "ttl_seconds": 30,
                "method": "OsKeychain"
            }),
        )
    };
    for refused in [false, true] {
        let keychain = locket_platform::MockMasterKeyStore::default();
        keychain.set_load_failure(Some(if refused {
            locket_platform::MockMasterKeyStoreFailure::KeyringInteractionRequired
        } else {
            locket_platform::MockMasterKeyStoreFailure::KeychainUnavailable
        }))?;
        let state = AgentSocketState::with_stores(
            "test-version",
            crate::peer_cred::current_process_uid(),
            Arc::new(keychain),
            Arc::clone(&passphrase_store),
        );
        // Without a passphrase, an unusable keychain asks for one; a refused
        // interaction never mentions the envelope.
        let ResponseEnvelope::Error(error) = crate::server::dispatch(&request(None), &state).await
        else {
            panic!("an unlock without a key must fail");
        };
        let asks_for_passphrase =
            error.message.contains("supply a passphrase to unlock from the fallback envelope");
        assert_eq!(asks_for_passphrase, !refused, "{error:?}");

        let response = crate::server::dispatch(&request(Some("fallback words")), &state).await;
        let method = state
            .unlock_cache
            .lock()
            .await
            .lookup("p-nokeychain")
            .map(crate::unlock_cache::UnlockEntry::method);
        if refused {
            assert!(matches!(response, ResponseEnvelope::Error(_)), "{response:?}");
            assert_eq!(method, None, "a refused keychain must not fall back silently");
        } else {
            assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
            assert_eq!(method, Some(crate::unlock_cache::UnlockMethod::Passphrase));
        }
    }
    Ok(())
}

/// Keychain whose wrapped key file still holds entries but whose
/// `root:local-v1` item is gone.
struct RootMissingStore;

impl locket_platform::MasterKeyStore for RootMissingStore {
    fn store_master_key(
        &self,
        _project_id: &str,
        _master_key: &locket_crypto::KeyBytes,
    ) -> Result<(), locket_platform::PlatformError> {
        Err(locket_platform::PlatformError::RootWrappingKeyMissing)
    }

    fn load_master_key(
        &self,
        _project_id: &str,
    ) -> Result<zeroize::Zeroizing<locket_crypto::KeyBytes>, locket_platform::PlatformError> {
        Err(locket_platform::PlatformError::RootWrappingKeyMissing)
    }

    fn delete_master_key(&self, _project_id: &str) -> Result<(), locket_platform::PlatformError> {
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn unlock_without_the_root_wrapping_key_keeps_the_recovery_hint()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use locket_platform::PassphraseFallbackMasterKeyStore;
    use serde_json::json;
    use std::sync::Arc;

    let tempdir = tempfile::tempdir()?;
    let passphrase_store =
        Arc::new(PassphraseFallbackMasterKeyStore::new(tempdir.path().join("passphrase-fallback")));
    let state = AgentSocketState::with_stores(
        "test-version",
        crate::peer_cred::current_process_uid(),
        Arc::new(RootMissingStore),
        Arc::clone(&passphrase_store),
    );
    let request = |project: &str, passphrase: Option<&str>| {
        RequestEnvelope::new(
            "req-root-missing",
            AgentMethod::Unlock,
            json!({"project_id": project, "passphrase": passphrase, "ttl_seconds": 30,
                "method": "OsKeychain"}),
        )
    };
    // Without a passphrase envelope, the error names the missing root and
    // how to recover.
    let ResponseEnvelope::Error(error) =
        crate::server::dispatch(&request("p-root", None), &state).await
    else {
        panic!("an unlock without the root must fail");
    };
    assert_eq!(error.error, "KeychainUnavailable");
    assert!(error.message.contains("root:local-v1"), "{}", error.message);
    assert!(error.message.contains("locket recover"), "{}", error.message);

    // With one, the passphrase still unlocks the vault.
    let master_key = *locket_crypto::generate_key()?;
    passphrase_store.store_master_key("p-root-pass", &master_key, b"words", 100)?;
    let response = crate::server::dispatch(&request("p-root-pass", Some("words")), &state).await;
    assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unlock_returns_unlock_required_when_passphrase_is_wrong()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use locket_crypto::generate_key;
    use locket_platform::{MemoryMasterKeyStore, PassphraseFallbackMasterKeyStore};
    use serde_json::json;
    use std::sync::Arc;

    let tempdir = tempfile::tempdir()?;
    let passphrase_store =
        Arc::new(PassphraseFallbackMasterKeyStore::new(tempdir.path().join("passphrase-fallback")));
    let master_key = *generate_key()?;
    passphrase_store.store_master_key("p-bad-pass", &master_key, b"the right one", 100)?;

    let state = AgentSocketState::with_stores(
        "test-version",
        crate::peer_cred::current_process_uid(),
        Arc::new(MemoryMasterKeyStore::default()),
        passphrase_store,
    );

    let unlock = RequestEnvelope::new(
        "req-bad-pass",
        AgentMethod::Unlock,
        json!({
            "project_id": "p-bad-pass",
            "passphrase": "the wrong one",
            "ttl_seconds": 30,
            "method": "Passphrase"
        }),
    );
    let response = crate::server::dispatch(&unlock, &state).await;
    let ResponseEnvelope::Error(error) = response else {
        panic!("wrong passphrase must return UnlockRequired, got success");
    };
    assert_eq!(error.error, "UnlockRequired");
    assert!(state.unlock_cache.lock().await.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn unlock_with_no_passphrase_and_empty_keychain_returns_unlock_required() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    let unlock = RequestEnvelope::new(
        "req-empty",
        AgentMethod::Unlock,
        json!({
            "project_id": "p-empty",
            "ttl_seconds": 30,
            "method": "OsKeychain"
        }),
    );
    let response = dispatch(&unlock, &state).await;
    let ResponseEnvelope::Error(error) = response else {
        panic!("empty keychain + no passphrase must return UnlockRequired");
    };
    assert_eq!(error.error, "UnlockRequired");
    assert!(state.unlock_cache.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn policy_unlock_reuses_live_passphrase_cache_without_extending_ttl() {
    let state = crate::server::AgentSocketState::locked("test");
    let now = crate::server::current_unix_nanos();
    let entry = crate::UnlockEntry::new(
        vec![7; 32],
        now,
        std::time::Duration::from_secs(30),
        crate::UnlockMethod::Passphrase,
    );
    let expiry = entry.expires_at_unix_nanos();
    state.unlock_cache.lock().await.insert("project".into(), entry);
    let request = crate::RequestEnvelope::new(
        "cached",
        crate::AgentMethod::Unlock,
        serde_json::json!({"project_id":"project","ttl_seconds":900,"method":"OsKeychain","passphrase":null,"reuse_cached":true}),
    );
    let response = crate::server::dispatch(&request, &state).await;
    assert!(
        matches!(response, crate::ResponseEnvelope::Success(_)),
        "cached unlock failed: {response:?}"
    );
    let cache = state.unlock_cache.lock().await;
    assert_eq!(
        cache.lookup("project").map(crate::UnlockEntry::expires_at_unix_nanos),
        Some(expiry)
    );
}

#[tokio::test(start_paused = true)]
async fn expired_unlock_revokes_its_grants() {
    let state = crate::server::AgentSocketState::locked("test");
    state.unlock_cache.lock().await.insert(
        "project".into(),
        crate::UnlockEntry::new(
            vec![7; 32],
            0,
            std::time::Duration::from_secs(1),
            crate::UnlockMethod::Passphrase,
        ),
    );
    state
        .grants
        .lock()
        .await
        .issue(
            crate::RequestGrantPayload {
                project_id: "project".into(),
                profile_id: "profile".into(),
                policy_name: None,
                action: crate::GrantAction::ResolveReference,
                confirm_dangerous: false,
                ttl_seconds: 900,
                binding: crate::GrantBinding::new(123, "start"),
            },
            0,
            900_000_000_000,
        )
        .unwrap();
    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    let status = state.status_snapshot(2_000_000_000).await;
    assert_eq!(status.live_grant_count, 0);
    assert!(state.unlock_cache.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn native_session_gate_rejects_unlock_and_grants_until_resume() {
    let state = crate::AgentSocketState::with_stores(
        "test",
        0,
        std::sync::Arc::new(locket_platform::MemoryMasterKeyStore::default()),
        std::sync::Arc::new(locket_platform::PassphraseFallbackMasterKeyStore::new(
            std::path::PathBuf::new(),
        )),
    );
    state.seed_master_key("project", &[3; 32]).unwrap();
    let unlock = crate::RequestEnvelope::new(
        "unlock",
        crate::AgentMethod::Unlock,
        serde_json::json!({"project_id":"project", "ttl_seconds":60}),
    );
    let grant = crate::RequestEnvelope::new(
        "grant",
        crate::AgentMethod::RequestGrant,
        serde_json::json!({"project_id":"project", "profile_id":"profile", "action":"ResolveReference", "ttl_seconds":60,
            "binding":test_process_binding()}),
    );
    state
        .lock_for_native_session_event(
            crate::SessionLockSource::SystemSleep,
            true,
            crate::server::current_unix_nanos(),
        )
        .await
        .unwrap();
    let prepare = RequestEnvelope::new("prepare", AgentMethod::PrepareExec, json!({}));
    let register = RequestEnvelope::new("register", AgentMethod::RegisterIdeEnvSession, json!({}));
    for request in [&unlock, &grant, &prepare, &register] {
        let response = crate::dispatch(request, &state).await;
        assert!(
            matches!(response, crate::ResponseEnvelope::Error(ref error) if error.error == "UnlockRequired"),
            "{response:?}"
        );
    }
    assert!(state.unlock_cache.lock().await.is_empty());
    assert!(state.grants.lock().await.is_empty());
    state
        .lock_for_native_session_event(
            crate::SessionLockSource::ScreenLock,
            true,
            crate::server::current_unix_nanos(),
        )
        .await
        .unwrap();
    state
        .lock_for_native_session_event(
            crate::SessionLockSource::SystemSleep,
            false,
            crate::server::current_unix_nanos(),
        )
        .await
        .unwrap();
    assert!(
        matches!(crate::dispatch(&unlock, &state).await, crate::ResponseEnvelope::Error(_)),
        "waking must not clear the screen-lock gate"
    );
    state
        .lock_for_native_session_event(
            crate::SessionLockSource::ScreenLock,
            false,
            crate::server::current_unix_nanos(),
        )
        .await
        .unwrap();
    assert!(matches!(crate::dispatch(&unlock, &state).await, crate::ResponseEnvelope::Success(_)));
    assert!(matches!(
        dispatch_as_current_process(&grant, &state).await,
        crate::ResponseEnvelope::Success(_)
    ));
}

#[tokio::test(flavor = "current_thread")]
async fn backward_wall_clock_jump_cannot_extend_unlock() {
    let state = crate::AgentSocketState::locked("test");
    state.unlock_cache.lock().await.insert(
        "project".into(),
        crate::UnlockEntry::new(
            vec![7; 32],
            crate::server::current_unix_nanos(),
            std::time::Duration::from_millis(20),
            crate::UnlockMethod::Passphrase,
        ),
    );
    let worker = state.spawn_unlock_expiry();
    tokio::task::yield_now().await;
    state.test_expiry_clock_offset.store(-120_000_000_000, std::sync::atomic::Ordering::Relaxed);
    tokio::time::sleep(std::time::Duration::from_millis(250)).await;
    worker.abort();
    assert!(
        state.unlock_cache.lock().await.is_empty(),
        "monotonic expiry must physically erase keys despite the wall clock jump"
    );
}

#[tokio::test(flavor = "current_thread")]
async fn idle_unlock_cache_does_not_poll() {
    let state = crate::server::AgentSocketState::locked("test");
    let worker = state.spawn_unlock_expiry();
    tokio::time::sleep(std::time::Duration::from_millis(350)).await;
    worker.abort();
    let checks = state.expiry_checks.load(std::sync::atomic::Ordering::Relaxed);
    assert_eq!(checks, 0, "empty cache performed {checks} expiry scans in 350 ms");
}

#[tokio::test(flavor = "current_thread")]
async fn expiry_scheduler_wakes_for_new_earlier_deadlines() {
    let state = crate::server::AgentSocketState::locked("test");
    let worker = state.spawn_unlock_expiry();
    tokio::task::yield_now().await;
    state.unlock_cache.lock().await.insert(
        "later".into(),
        crate::UnlockEntry::new(
            vec![7; 32],
            crate::server::current_unix_nanos(),
            std::time::Duration::from_secs(60),
            crate::UnlockMethod::Passphrase,
        ),
    );
    tokio::task::yield_now().await;
    state.unlock_cache.lock().await.insert(
        "earlier".into(),
        crate::UnlockEntry::new(
            vec![8; 32],
            crate::server::current_unix_nanos(),
            std::time::Duration::from_millis(20),
            crate::UnlockMethod::Passphrase,
        ),
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    state.shutdown.notify_waiters();
    tokio::time::timeout(std::time::Duration::from_secs(1), worker).await.unwrap().unwrap();
    let mut cache = state.unlock_cache.lock().await;
    assert!(cache.evict("earlier").is_none(), "earlier deadline must be physically evicted");
    assert!(cache.evict("later").is_some(), "later key must stay live");
    drop(cache);
}

#[tokio::test(flavor = "current_thread")]
async fn daemon_expiry_removes_keys_without_status_requests() {
    let state = crate::server::AgentSocketState::locked("test");
    state.unlock_cache.lock().await.insert(
        "project".into(),
        crate::UnlockEntry::new(
            vec![7; 32],
            crate::server::current_unix_nanos(),
            std::time::Duration::from_millis(20),
            crate::UnlockMethod::Passphrase,
        ),
    );
    let worker = state.spawn_unlock_expiry();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    worker.abort();
    assert!(state.unlock_cache.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn status_snapshot_includes_tray_safe_counts() {
    use crate::RuntimeSessionSnapshot;
    use crate::server::AgentSocketState;

    let state = AgentSocketState::locked("test-version");
    state
        .set_runtime_sessions_for_tests(vec![
            RuntimeSessionSnapshot {
                session_id: "sess-running".to_owned(),
                project_id: "project-main".to_owned(),
                profile_id: "profile-dev".to_owned(),
                policy_name: Some("test".to_owned()),
                process_id: 101,
                process_start_time: 1,
                started_at: 2,
                ended_at: None,
                exit_status: None,
                secret_name_count: 0,
                spawn_audit_sequence: None,
                completion_audit_sequence: None,
            },
            RuntimeSessionSnapshot {
                session_id: "sess-done".to_owned(),
                project_id: "project-main".to_owned(),
                profile_id: "profile-dev".to_owned(),
                policy_name: Some("test".to_owned()),
                process_id: 102,
                process_start_time: 1,
                started_at: 2,
                ended_at: Some(3),
                exit_status: Some(0),
                secret_name_count: 0,
                spawn_audit_sequence: None,
                completion_audit_sequence: None,
            },
        ])
        .await;
    state.record_scan_warning_count(4).await;

    let status = state.status_snapshot(10).await;

    assert_eq!(status.running_session_count, 1);
    assert_eq!(status.scan_warning_count, 4);
    assert_eq!(status.recent_audit_status, crate::status::RecentAuditStatus::Ok);
    assert_eq!(status.pinned_reference_warning_count, 0);
}

#[tokio::test(flavor = "current_thread")]
async fn list_runtime_sessions_filters_profile_and_applies_aliases() {
    use crate::RuntimeSessionSnapshot;
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state
        .set_runtime_sessions_for_tests(vec![
            RuntimeSessionSnapshot {
                session_id: "sess-old".to_owned(),
                project_id: "project-main".to_owned(),
                profile_id: "profile-prod".to_owned(),
                policy_name: Some("deploy-prod".to_owned()),
                process_id: 101,
                process_start_time: 1_700_000_000,
                started_at: 1_700_000_100,
                ended_at: Some(1_700_000_500),
                exit_status: Some(0),
                secret_name_count: 2,
                spawn_audit_sequence: Some(7),
                completion_audit_sequence: Some(8),
            },
            RuntimeSessionSnapshot {
                session_id: "sess-new".to_owned(),
                project_id: "project-main".to_owned(),
                profile_id: "profile-prod".to_owned(),
                policy_name: Some("deploy-prod".to_owned()),
                process_id: 202,
                process_start_time: 1_700_001_000,
                started_at: 1_700_001_100,
                ended_at: None,
                exit_status: None,
                secret_name_count: 1,
                spawn_audit_sequence: Some(9),
                completion_audit_sequence: None,
            },
            RuntimeSessionSnapshot {
                session_id: "sess-other-profile".to_owned(),
                project_id: "project-main".to_owned(),
                profile_id: "profile-dev".to_owned(),
                policy_name: Some("deploy-prod".to_owned()),
                process_id: 303,
                process_start_time: 1_700_002_000,
                started_at: 1_700_002_100,
                ended_at: None,
                exit_status: None,
                secret_name_count: 3,
                spawn_audit_sequence: Some(10),
                completion_audit_sequence: None,
            },
        ])
        .await;

    let request = RequestEnvelope::new(
        "req-runtime",
        AgentMethod::ListRuntimeSessions,
        json!({
            "project_id": "project-main",
            "profile_id": "profile-prod",
            "privacy_redact_names": true,
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&request, &state).await else {
        unreachable!("valid ListRuntimeSessions payload must succeed");
    };
    let rendered = success.payload().to_string();
    assert!(!rendered.contains("profile-prod"));
    assert!(!rendered.contains("deploy-prod"));
    assert!(!rendered.contains("sess-other-profile"));

    let rows = success.payload().get("rows").and_then(serde_json::Value::as_array).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["session_id"], "sess-new");
    assert_eq!(rows[0]["state"], "running");
    assert_eq!(rows[0]["secret_name_count"], 1);
    assert!(rows[0]["profile"].as_str().unwrap().starts_with("profile-"));
    assert!(rows[0]["policy"].as_str().unwrap().starts_with("policy-"));
    assert_eq!(rows[1]["session_id"], "sess-old");
    assert_eq!(rows[1]["state"], "completed");
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_list_runtime_sessions_payload_returns_protocol_error() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "req-runtime",
        AgentMethod::ListRuntimeSessions,
        json!({
            "project_id": "project-main",
        }),
    );

    let ResponseEnvelope::Error(error) = dispatch(&request, &state).await else {
        unreachable!("malformed ListRuntimeSessions payload must fail");
    };
    assert_eq!(error.error, "ProtocolError");
    assert!(state.runtime_sessions.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn list_policies_filters_project_and_applies_aliases() {
    use crate::CommandPolicySnapshot;
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state
        .set_command_policies_for_tests(vec![
            CommandPolicySnapshot {
                project_id: "project-main".to_owned(),
                name: "deploy-prod".to_owned(),
                command_kind: "argv".to_owned(),
                command_preview: "pnpm deploy".to_owned(),
                required_secrets: vec!["DATABASE_URL".to_owned()],
                optional_secrets: vec!["OPENAI_API_KEY".to_owned()],
                allowed_secrets: vec!["DATABASE_URL".to_owned(), "OPENAI_API_KEY".to_owned()],
                confirm: true,
                require_user_verification: true,
                require_agent: true,
                allow_remote_docker: false,
                ttl_seconds: 300,
                env_mode: "minimal".to_owned(),
                override_mode: "locket".to_owned(),
                updated_at_unix_nanos: 1_700_000_000,
            },
            CommandPolicySnapshot {
                project_id: "project-main".to_owned(),
                name: "build".to_owned(),
                command_kind: "shell".to_owned(),
                command_preview: "pnpm build".to_owned(),
                required_secrets: Vec::new(),
                optional_secrets: Vec::new(),
                allowed_secrets: Vec::new(),
                confirm: false,
                require_user_verification: false,
                require_agent: false,
                allow_remote_docker: false,
                ttl_seconds: 900,
                env_mode: "strict".to_owned(),
                override_mode: "preserve".to_owned(),
                updated_at_unix_nanos: 1_700_000_100,
            },
            CommandPolicySnapshot {
                project_id: "project-other".to_owned(),
                name: "other-project-policy".to_owned(),
                command_kind: "argv".to_owned(),
                command_preview: "ignored".to_owned(),
                required_secrets: vec!["OTHER_SECRET".to_owned()],
                optional_secrets: Vec::new(),
                allowed_secrets: vec!["OTHER_SECRET".to_owned()],
                confirm: false,
                require_user_verification: false,
                require_agent: false,
                allow_remote_docker: false,
                ttl_seconds: 900,
                env_mode: "minimal".to_owned(),
                override_mode: "locket".to_owned(),
                updated_at_unix_nanos: 1_700_000_200,
            },
        ])
        .await;

    let request = RequestEnvelope::new(
        "req-policies",
        AgentMethod::ListPolicies,
        json!({
            "project_id": "project-main",
            "privacy_redact_names": true,
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&request, &state).await else {
        unreachable!("valid ListPolicies payload must succeed");
    };
    let rendered = success.payload().to_string();
    assert!(!rendered.contains("deploy-prod"));
    assert!(!rendered.contains("DATABASE_URL"));
    assert!(!rendered.contains("OPENAI_API_KEY"));
    assert!(!rendered.contains("other-project-policy"));

    let rows = success.payload().get("rows").and_then(serde_json::Value::as_array).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["command_kind"], "shell");
    assert!(rows[0]["name"].as_str().unwrap().starts_with("policy-"));
    assert_eq!(rows[1]["command_kind"], "argv");
    assert_eq!(rows[1]["ttl_seconds"], 300);
    assert_eq!(rows[1]["confirm"], true);
    assert_eq!(rows[1]["require_agent"], true);
    assert!(rows[1]["required_secrets"][0].as_str().unwrap().starts_with("secret-"));
}

#[tokio::test(flavor = "current_thread")]
async fn malformed_list_policies_payload_returns_protocol_error() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "req-policies",
        AgentMethod::ListPolicies,
        json!({
            "project_id": "project-main",
        }),
    );

    let ResponseEnvelope::Error(error) = dispatch(&request, &state).await else {
        unreachable!("malformed ListPolicies payload must fail");
    };
    assert_eq!(error.error, "ProtocolError");
    assert!(state.command_policies.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn list_device_members_returns_metadata_only_directory_rows()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use locket_store::{DeviceRecord, Store, TeamRecord};
    use serde_json::json;

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("project-main", "main", 100)?;
    store.insert_device(&DeviceRecord {
        id: "device-local".to_owned(),
        project_id: "project-main".to_owned(),
        member_id: None,
        name: "Justin Laptop".to_owned(),
        label: "Justin Laptop".to_owned(),
        signing_public_key: vec![1; 32],
        sealing_public_key: vec![2; 32],
        fingerprint: "abcdef123456".to_owned(),
        safety_words: vec!["alpha".to_owned(), "bravo".to_owned()],
        local: true,
        created_at: 110,
        last_seen_at: Some(120),
        revoked_at: None,
    })?;
    store.insert_device(&DeviceRecord {
        id: "device-revoked".to_owned(),
        project_id: "project-main".to_owned(),
        member_id: None,
        name: "Old Laptop".to_owned(),
        label: "Old Laptop".to_owned(),
        signing_public_key: vec![3; 32],
        sealing_public_key: vec![4; 32],
        fingerprint: "deadbeef".to_owned(),
        safety_words: vec!["charlie".to_owned(), "delta".to_owned()],
        local: false,
        created_at: 130,
        last_seen_at: None,
        revoked_at: Some(140),
    })?;
    store.insert_team(&TeamRecord {
        id: "team-main".to_owned(),
        project_id: "project-main".to_owned(),
        name: "Main Team".to_owned(),
        created_at: 150,
        updated_at: 150,
    })?;
    store.insert_team_member(
        "member-owner",
        "team-main",
        Some("device-local"),
        "Justin",
        "owner",
        160,
    )?;
    store.remove_team_member("member-owner", 170)?;

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "req-device-members",
        AgentMethod::ListDeviceMembers,
        json!({
            "store_path": store_path,
            "project_id": "project-main",
            "redact_names": true,
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&request, &state).await else {
        unreachable!("valid ListDeviceMembers payload must succeed");
    };

    let rendered = success.payload().to_string();
    assert!(!rendered.contains("Justin Laptop"));
    assert!(!rendered.contains("Old Laptop"));
    assert!(!rendered.contains("abcdef123456"));
    assert!(!rendered.contains("Justin"));

    let rows = success.payload().get("rows").and_then(serde_json::Value::as_array).unwrap();
    assert_eq!(rows.len(), 3);
    assert_eq!(rows[0]["kind"], "device");
    assert_eq!(rows[0]["status"], "active");
    assert_eq!(rows[0]["local_device"], true);
    assert!(rows[0]["name"].as_str().unwrap().starts_with("device-"));
    assert!(rows[0]["fingerprint"].as_str().unwrap().starts_with("fingerprint-"));
    assert_eq!(rows[1]["status"], "revoked");
    assert_eq!(rows[2]["kind"], "member");
    assert_eq!(rows[2]["role"], "owner");
    assert_eq!(rows[2]["status"], "removed");
    assert_eq!(rows[2]["trusted_device_count"], 1);
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn status_lazily_evicts_expired_unlock_entries() {
    use crate::server::AgentSocketState;
    use crate::unlock_cache::{UnlockEntry, UnlockMethod};
    use std::time::Duration;

    let state = AgentSocketState::locked("test-version");
    state.unlock_cache.lock().await.insert(
        "p-1".to_owned(),
        UnlockEntry::new(b"k".to_vec(), 0, Duration::from_secs(1), UnlockMethod::Passphrase),
    );

    tokio::time::advance(std::time::Duration::from_secs(2)).await;
    let snapshot = state.status_snapshot(2_000_000_000).await;

    assert_eq!(snapshot.lock_state, LockState::Locked);
    assert_eq!(snapshot.unlock_ttl_seconds, None);
    assert!(state.unlock_cache.lock().await.is_empty());
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn daemon_verification_gates_unlock_grants_and_client_registration()
-> Result<(), Box<dyn std::error::Error>> {
    use locket_platform::MemoryLocalUserVerifier;
    use std::sync::Arc;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p", "fixture", 1)?;
    store.insert_profile_if_absent("dev", "p", "dev", false, 1)?;
    store.insert_profile_if_absent("prod", "p", "prod", true, 1)?;

    let rejected = crate::AgentSocketState::locked("test")
        .with_canonical_store_path(path.clone())
        .with_daemon_user_verification(true)
        .with_user_verifier(Arc::new(MemoryLocalUserVerifier::denying()));
    let approved =
        rejected.clone().with_user_verifier(Arc::new(MemoryLocalUserVerifier::allowing()));
    approved.seed_master_key("p", &[42; 32])?;
    let binding = locket_platform::current_process_binding()?;
    let peer = crate::PeerIdentity::new(approved.daemon_uid, Some(binding.pid), 77);
    let make = |method, payload| RequestEnvelope::new("approval", method, payload);
    let unlock = make(AgentMethod::Unlock, json!({"project_id":"p", "ttl_seconds":120}));
    let grant = |action, profile, confirm_dangerous| {
        make(
            AgentMethod::RequestGrant,
            json!({
                "project_id":"p", "profile_id": profile, "action": action, "ttl_seconds":30,
                "confirm_dangerous":confirm_dangerous,
                "binding": {"pid":binding.pid, "process_start_time":binding.process_start_time},
            }),
        )
    };
    let register = make(
        AgentMethod::RegisterClient,
        json!({
            "project_id":"p", "store_path":path, "name":"fixture",
            "public_key":vec![0_u8; 32], "storage":"external",
            "allowed_actions":["run-policy"], "allowed_policies":["test-policy"],
        }),
    );
    let assert_denied = |response: ResponseEnvelope, code| {
        assert!(
            matches!(&response, ResponseEnvelope::Error(error) if error.error == code),
            "{response:?}"
        );
    };
    assert_denied(
        crate::dispatch_with_peer(&unlock, &rejected, Some(peer)).await,
        "UserVerificationFailed",
    );
    assert_denied(
        crate::dispatch_with_peer(&grant("Reveal", "dev", false), &approved, Some(peer)).await,
        "UnlockRequired",
    );
    assert_denied(
        crate::dispatch_with_peer(&unlock, &approved, Some(peer)).await,
        "AuditIntegrityFailed",
    );
    assert!(approved.unlock_cache.lock().await.is_empty());
    insert_wrapped_audit_key(&store, "p", &[42; 32], &[11; 32])?;
    store.connection().execute_batch(
        "CREATE TRIGGER require_committable_audit BEFORE INSERT ON audit_log
         WHEN NEW.action IN ('UNLOCK', 'AGENT_GRANT') BEGIN SELECT RAISE(ABORT, 'fixture denied'); END",
    )?;
    assert_denied(crate::dispatch_with_peer(&unlock, &approved, Some(peer)).await, "CorruptDb");
    assert!(approved.unlock_cache.lock().await.is_empty());
    store.connection().execute_batch("DROP TRIGGER require_committable_audit")?;
    assert!(matches!(
        crate::dispatch_with_peer(&unlock, &approved, Some(peer)).await,
        ResponseEnvelope::Success(_)
    ));
    store.connection().execute_batch(
        "CREATE TRIGGER deny_grant_audit BEFORE INSERT ON audit_log
         WHEN NEW.action = 'AGENT_GRANT' BEGIN SELECT RAISE(ABORT, 'fixture denied'); END",
    )?;
    assert_denied(
        crate::dispatch_with_peer(&grant("Reveal", "dev", false), &approved, Some(peer)).await,
        "AuditIntegrityFailed",
    );
    assert!(approved.grants.lock().await.is_empty());
    store.connection().execute_batch("DROP TRIGGER deny_grant_audit")?;
    for action in ["Reveal", "Copy", "Export"] {
        let request = grant(action, "dev", false);
        assert_denied(
            crate::dispatch_with_peer(&request, &rejected, Some(peer)).await,
            "UserVerificationFailed",
        );
        let response = crate::dispatch_with_peer(&request, &approved, Some(peer)).await;
        let ResponseEnvelope::Success(success) = response else {
            return Err(format!("{response:?}").into());
        };
        let id = success.payload()["grant_id"].as_str().ok_or("missing grant ID")?.to_owned();
        let grants = approved.grants.lock().await;
        let record = grants.get(&id).ok_or("grant missing from table")?;
        assert_eq!(record.observed_peer_pid, peer.pid);
        assert_eq!(record.observed_connection_id, Some(77));
        assert_eq!(record.binding.process_start_time, binding.process_start_time);
        drop(grants);
    }
    assert_denied(
        crate::dispatch_with_peer(&grant("Copy", "prod", false), &approved, Some(peer)).await,
        "ConfirmationFailed",
    );
    assert!(matches!(
        crate::dispatch_with_peer(&grant("Copy", "prod", true), &approved, Some(peer)).await,
        ResponseEnvelope::Success(_)
    ));
    assert_denied(
        crate::dispatch_with_peer(&register, &rejected, Some(peer)).await,
        "UserVerificationFailed",
    );
    assert!(matches!(
        crate::dispatch_with_peer(&register, &approved, Some(peer)).await,
        ResponseEnvelope::Success(_)
    ));
    let rows = store.list_exportable_audit_rows("p")?;
    assert_eq!(rows.len(), 6);
    for row in rows {
        let metadata: serde_json::Value = serde_json::from_str(&row.metadata_json)?;
        let verification = &metadata["user_verification"];
        assert_eq!(verification["verified"], true);
        assert_eq!(verification["method"], "test");
        assert!(verification["verified_at_unix_nanos"].as_i64().is_some_and(|time| time > 0));
    }
    assert!(store.verify_audit_chain_read_only("p", &[11; 32])?.hmac_ok);
    Ok(())
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn daemon_verification_gates_resolve_and_prepare_exec_and_binds_policy()
-> Result<(), Box<dyn std::error::Error>> {
    use locket_platform::MemoryLocalUserVerifier;
    use std::sync::Arc;

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p", "fixture", 1)?;
    store.insert_profile_if_absent("dev", "p", "dev", false, 1)?;
    store.insert_profile_if_absent("prod", "p", "prod", true, 1)?;
    insert_wrapped_audit_key(&store, "p", &[42; 32], &[11; 32])?;

    let rejected = crate::AgentSocketState::locked("test")
        .with_canonical_store_path(path.clone())
        .with_daemon_user_verification(true)
        .with_user_verifier(Arc::new(MemoryLocalUserVerifier::denying()));
    let approved =
        rejected.clone().with_user_verifier(Arc::new(MemoryLocalUserVerifier::allowing()));
    approved.seed_master_key("p", &[42; 32])?;
    let policy_snapshot = |name: &str| crate::CommandPolicySnapshot {
        project_id: "p".to_owned(),
        name: name.to_owned(),
        command_kind: "argv".to_owned(),
        command_preview: name.to_owned(),
        required_secrets: vec!["API_KEY".to_owned()],
        optional_secrets: Vec::new(),
        allowed_secrets: vec!["API_KEY".to_owned()],
        confirm: false,
        require_user_verification: false,
        require_agent: true,
        allow_remote_docker: false,
        ttl_seconds: 60,
        env_mode: "minimal".to_owned(),
        override_mode: "locket".to_owned(),
        updated_at_unix_nanos: 1,
    };
    approved
        .set_command_policies_for_tests(vec![
            policy_snapshot("policy-a"),
            policy_snapshot("policy-b"),
        ])
        .await;

    let binding = locket_platform::current_process_binding()?;
    let peer = crate::PeerIdentity::new(approved.daemon_uid, Some(binding.pid), 91);
    let unlock = RequestEnvelope::new(
        "unlock",
        AgentMethod::Unlock,
        json!({"project_id": "p", "ttl_seconds": 120}),
    );
    assert!(matches!(
        crate::dispatch_with_peer(&unlock, &approved, Some(peer)).await,
        ResponseEnvelope::Success(_)
    ));

    let grant_req = |action: &str, policy: Option<&str>| {
        let mut payload = json!({
            "project_id": "p",
            "profile_id": "dev",
            "action": action,
            "ttl_seconds": 30,
            "confirm_dangerous": false,
            "binding": {"pid": binding.pid, "process_start_time": binding.process_start_time},
        });
        if let Some(policy) = policy
            && let Some(map) = payload.as_object_mut()
        {
            map.insert("policy_name".to_owned(), json!(policy));
        }
        RequestEnvelope::new("grant", AgentMethod::RequestGrant, payload)
    };
    for (action, policy) in [
        ("ResolveReference", Some("policy-a")),
        ("PrepareExec", Some("policy-a")),
        ("ScanKnownValues", None),
        ("TeamSync", None),
    ] {
        let response =
            crate::dispatch_with_peer(&grant_req(action, policy), &rejected, Some(peer)).await;
        assert!(
            matches!(&response, ResponseEnvelope::Error(error) if error.error == "UserVerificationFailed"),
            "{action} must require daemon verification: {response:?}"
        );
    }

    let prepare_req = |profile: &str, policy: &str, confirm_dangerous: bool| {
        RequestEnvelope::new(
            "prepare",
            AgentMethod::PrepareExec,
            json!({
                "project_id": "p",
                "profile_id": profile,
                "policy_name": policy,
                "confirm_dangerous": confirm_dangerous,
                "binding": {"pid": binding.pid, "process_start_time": binding.process_start_time},
            }),
        )
    };
    let denied_prepare =
        crate::dispatch_with_peer(&prepare_req("dev", "policy-a", false), &rejected, Some(peer))
            .await;
    assert!(
        matches!(&denied_prepare, ResponseEnvelope::Error(error) if error.error == "UserVerificationFailed"),
        "PrepareExec must require daemon verification: {denied_prepare:?}"
    );
    let unconfirmed_prod =
        crate::dispatch_with_peer(&prepare_req("prod", "policy-a", false), &approved, Some(peer))
            .await;
    assert!(
        matches!(&unconfirmed_prod, ResponseEnvelope::Error(error) if error.error == "ConfirmationFailed"),
        "PrepareExec on dangerous profile must require confirmation: {unconfirmed_prod:?}"
    );

    store.connection().execute_batch(
        "CREATE TRIGGER deny_prepare_audit BEFORE INSERT ON audit_log
         WHEN NEW.action = 'AGENT_GRANT' BEGIN SELECT RAISE(ABORT, 'fixture denied'); END",
    )?;
    assert!(matches!(
        crate::dispatch_with_peer(&prepare_req("dev", "policy-a", false), &approved, Some(peer)).await,
        ResponseEnvelope::Error(error) if error.error == "AuditIntegrityFailed"
    ));
    assert!(approved.grants.lock().await.is_empty());
    store.connection().execute_batch("DROP TRIGGER deny_prepare_audit")?;

    let ResponseEnvelope::Success(prepared) =
        crate::dispatch_with_peer(&prepare_req("dev", "policy-a", false), &approved, Some(peer))
            .await
    else {
        return Err("approved PrepareExec should succeed".into());
    };
    let grant_id = prepared.payload()["grant_id"].as_str().ok_or("missing grant_id")?.to_owned();
    assert_eq!(
        approved
            .grants
            .lock()
            .await
            .get(&grant_id)
            .and_then(|record| record.observed_connection_id),
        Some(91)
    );

    // Same-PID PrepareExec with a stale start-time token must fail closed.
    let stale_prepare = RequestEnvelope::new(
        "prepare-stale",
        AgentMethod::PrepareExec,
        json!({
            "project_id": "p",
            "profile_id": "dev",
            "policy_name": "policy-a",
            "confirm_dangerous": false,
            "binding": {"pid": binding.pid, "process_start_time": "stale-start-token"},
        }),
    );
    let ResponseEnvelope::Error(stale_err) =
        crate::dispatch_with_peer(&stale_prepare, &approved, Some(peer)).await
    else {
        return Err("stale-start-token PrepareExec must fail".into());
    };
    assert_eq!(stale_err.error, "AccessDenied");

    // Using the policy-a PrepareExec grant to resolve under policy-b must fail closed.
    let cross_policy = RequestEnvelope::new(
        "resolve-cross",
        AgentMethod::ResolveReference,
        json!({
            "reference": "lk://dev/API_KEY",
            "project_id": "p",
            "profile_id": "dev",
            "policy_name": "policy-b",
            "store_path": path,
            "grant_id": grant_id,
            "binding": {"pid": binding.pid, "process_start_time": binding.process_start_time},
        }),
    );
    let ResponseEnvelope::Error(cross_err) =
        crate::dispatch_with_peer(&cross_policy, &approved, Some(peer)).await
    else {
        return Err("cross-policy ResolveReference must fail".into());
    };
    assert_eq!(cross_err.error, "GrantRequired");

    // Approved dangerous PrepareExec succeeds and records verified AGENT_GRANT audit row.
    assert!(matches!(
        crate::dispatch_with_peer(&prepare_req("prod", "policy-a", true), &approved, Some(peer))
            .await,
        ResponseEnvelope::Success(_)
    ));

    // Commit-time revocation check rolls back nonce and audit if client was revoked concurrently.
    let client = locket_store::AutomationClientRecord {
        id: "lk_client_race".to_owned(),
        project_id: "p".to_owned(),
        name: "race-ci".to_owned(),
        public_key: vec![0_u8; 32],
        fingerprint: "fp-race".to_owned(),
        storage: "external".to_owned(),
        allowed_actions: vec!["run-policy".to_owned()],
        allowed_policies: vec!["policy-a".to_owned()],
        created_at: 1,
        last_used_at: None,
        revoked_at: Some(2),
    };
    store.insert_automation_client(&client)?;
    let before_audit: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE project_id = 'p'",
        [],
        |row| row.get(0),
    )?;
    let nonce = locket_store::AutomationClientNonceRecord {
        client_id: client.id,
        nonce: [9_u8; 24],
        request_timestamp: 3,
        seen_at: 3,
        expires_at: 100,
    };
    let race_meta = json!({
        "schema_version": 1,
        "action": "CLIENT_AUTH",
        "status": "SUCCESS",
        "command": "agent client-auth",
        "project_id": "p",
        "client_id": "lk_client_race",
    });
    let race_audit = locket_store::AuditWrite {
        project_id: "p",
        profile_id: None,
        action: "CLIENT_AUTH",
        status: "SUCCESS",
        secret_name: None,
        command: Some("agent client-auth"),
        metadata_json: &race_meta,
        timestamp: 3,
    };
    let err = store
        .record_automation_client_auth_with_audit(&nonce, 3, &[11; 32], &race_audit)
        .expect_err("revoked client auth commit must fail closed");
    assert!(matches!(err, locket_store::StoreError::AutomationClientRevoked { .. }));
    let (nonce_count, after_audit): (i64, i64) = store.connection().query_row(
        "SELECT (SELECT COUNT(*) FROM automation_client_nonces WHERE client_id = 'lk_client_race'),
                (SELECT COUNT(*) FROM audit_log WHERE project_id = 'p')",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!((nonce_count, after_audit), (0, before_audit));

    assert!(store.verify_audit_chain_read_only("p", &[11; 32])?.hmac_ok);
    Ok(())
}

#[tokio::test]
async fn stored_unlock_verification_policy_is_enforced_without_daemon_default()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p", "fixture", 1)?;
    store.connection().execute(
        "UPDATE projects SET user_verification_policy_json = ?1 WHERE id = 'p'",
        [json!({"unlock":true}).to_string()],
    )?;
    let state = crate::AgentSocketState::locked("test").with_canonical_store_path(path);
    state.seed_master_key("p", &[42; 32])?;
    let unlock = RequestEnvelope::new(
        "unlock",
        AgentMethod::Unlock,
        json!({"project_id":"p", "ttl_seconds":60}),
    );
    let response = crate::dispatch(&unlock, &state).await;
    assert!(
        matches!(&response, ResponseEnvelope::Error(error) if error.error == "UserVerificationFailed"),
        "{response:?}"
    );
    assert!(state.unlock_cache.lock().await.is_empty());
    Ok(())
}

#[cfg(unix)]
#[test]
fn verified_store_rejects_database_and_sidecar_symlinks() -> Result<(), Box<dyn std::error::Error>>
{
    use std::os::unix::fs::symlink;
    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&path)?;
    store.initialize_schema()?;
    drop(store);
    let alias = directory.path().join("alias.db");
    symlink(&path, &alias)?;
    assert!(crate::keys::open_verified_store(&alias, None).is_err());
    let (_, identity) = crate::keys::open_verified_store(&path, None)?;
    let fixture = directory.path().join("fixture");
    std::fs::write(&fixture, b"fixture")?;
    for suffix in ["wal", "shm"] {
        let sidecar = directory.path().join(format!("store.db-{suffix}"));
        symlink(&fixture, &sidecar)?;
        assert!(crate::keys::open_verified_store(&path, Some(&identity)).is_err());
        std::fs::remove_file(sidecar)?;
    }
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn request_grant_returns_id_bound_to_caller_process() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "req-1",
        AgentMethod::RequestGrant,
        json!({
            "project_id": "p-1",
            "profile_id": "prof-1",
            "action": "RunPolicy",
            "ttl_seconds": 30,
            "binding": test_process_binding()
        }),
    );
    let response = dispatch_as_current_process(&request, &state).await;

    let ResponseEnvelope::Success(success) = response else {
        unreachable!("expected success envelope");
    };
    let grant_id = success.payload.get("grant_id").and_then(|v| v.as_str()).unwrap_or_default();
    assert!(!grant_id.is_empty(), "grant id must not be empty");
    let record = {
        let grants = state.grants.lock().await;
        assert_eq!(grants.len(), 1);
        grants.get(grant_id).cloned().unwrap_or_else(|| unreachable!("issued grant is stored"))
    };
    assert_eq!(record.project_id, "p-1");
    assert_eq!(record.profile_id, "prof-1");
    assert_eq!(record.action, crate::grant::GrantAction::RunPolicy);
    assert_eq!(record.ttl_seconds, 30);
    assert_eq!(record.binding, test_process_binding());
}

#[tokio::test(flavor = "current_thread")]
async fn request_grant_uses_saved_policy_ttl_when_policy_name_is_present() {
    use crate::CommandPolicySnapshot;
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state
        .set_command_policies_for_tests(vec![CommandPolicySnapshot {
            project_id: "p-1".to_owned(),
            name: "deploy".to_owned(),
            command_kind: "argv".to_owned(),
            command_preview: "pnpm deploy".to_owned(),
            required_secrets: vec!["DATABASE_URL".to_owned()],
            optional_secrets: Vec::new(),
            allowed_secrets: vec!["DATABASE_URL".to_owned()],
            confirm: false,
            require_user_verification: false,
            require_agent: false,
            allow_remote_docker: false,
            ttl_seconds: 300,
            env_mode: "minimal".to_owned(),
            override_mode: "locket".to_owned(),
            updated_at_unix_nanos: 1,
        }])
        .await;
    let request = RequestEnvelope::new(
        "req-policy-ttl",
        AgentMethod::RequestGrant,
        json!({
            "project_id": "p-1",
            "profile_id": "prof-1",
            "policy_name": "deploy",
            "action": "RunPolicy",
            "ttl_seconds": 1,
            "binding": test_process_binding()
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch_as_current_process(&request, &state).await
    else {
        unreachable!("policy-backed grant should succeed");
    };
    let grant_id = success.payload.get("grant_id").and_then(|v| v.as_str()).unwrap_or_default();
    let record = {
        let grants = state.grants.lock().await;
        grants.get(grant_id).cloned().unwrap_or_else(|| unreachable!("issued grant is stored"))
    };
    assert_eq!(record.ttl_seconds, 300);
    assert_eq!(
        record.expires_at_unix_nanos.saturating_sub(record.issued_at_unix_nanos),
        300_000_000_000
    );
}

#[tokio::test(flavor = "current_thread")]
async fn request_grant_fails_closed_when_policy_name_is_missing() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "req-policy-missing",
        AgentMethod::RequestGrant,
        json!({
            "project_id": "p-1",
            "profile_id": "prof-1",
            "policy_name": "deploy",
            "action": "RunPolicy",
            "ttl_seconds": 30,
            "binding": test_process_binding()
        }),
    );
    let ResponseEnvelope::Error(error) = dispatch_as_current_process(&request, &state).await else {
        unreachable!("missing policy must fail");
    };
    assert_eq!(error.error, "PolicyNotFound");
    assert!(state.grants.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_grant_drops_record_and_unknown_returns_grant_required() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state.grants.lock().await.insert(test_grant_record("g-1", i128::MAX));

    let revoke =
        RequestEnvelope::new("r-1", AgentMethod::RevokeGrant, json!({ "grant_id": "g-1" }));
    let response = dispatch_as_current_process(&revoke, &state).await;
    assert!(matches!(response, ResponseEnvelope::Success(_)));
    assert!(state.grants.lock().await.is_empty());

    let revoke_missing =
        RequestEnvelope::new("r-2", AgentMethod::RevokeGrant, json!({ "grant_id": "missing" }));
    let response = dispatch_as_current_process(&revoke_missing, &state).await;
    let ResponseEnvelope::Error(error) = response else {
        unreachable!("expected error envelope for unknown grant");
    };
    assert_eq!(error.error, "GrantRequired");
}

#[tokio::test(flavor = "current_thread")]
async fn expire_grant_drops_already_expired_record() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state.grants.lock().await.insert(test_grant_record("g-2", 1));

    let request =
        RequestEnvelope::new("r-1", AgentMethod::ExpireGrant, json!({ "grant_id": "g-2" }));
    let response = dispatch_as_current_process(&request, &state).await;
    assert!(matches!(response, ResponseEnvelope::Success(_)));
    assert!(state.grants.lock().await.is_empty());
}

#[tokio::test(flavor = "current_thread")]
async fn expire_grant_leaves_live_grant_intact() {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::AgentSocketState;
    use serde_json::json;

    let state = AgentSocketState::locked("test-version");
    state.grants.lock().await.insert(test_grant_record("g-live", i128::MAX));

    let request =
        RequestEnvelope::new("r-1", AgentMethod::ExpireGrant, json!({ "grant_id": "g-live" }));
    let response = dispatch_as_current_process(&request, &state).await;

    let ResponseEnvelope::Error(error) = response else {
        unreachable!("ExpireGrant on a live grant must return an error envelope");
    };
    assert_eq!(error.error, "ProtocolError");
    assert!(
        state.grants.lock().await.get("g-live").is_some(),
        "live grant must not be revoked by ExpireGrant"
    );
}

fn automation_signing_key() -> ed25519_dalek::SigningKey {
    ed25519_dalek::SigningKey::from_bytes(&[7_u8; 32])
}

fn seed_automation_client_store(
    store_path: &std::path::Path,
    public_key: &[u8; 32],
) -> Result<locket_store::Store, Box<dyn std::error::Error>> {
    let mut store = locket_store::Store::open(store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("lk_proj_auth", "auth", 1)?;
    store.insert_profile_if_absent("lk_prof_auth", "lk_proj_auth", "dev", false, 1)?;
    insert_snapshot_fixture_audit_key(&store, "lk_proj_auth")?;
    store.insert_automation_client(&locket_store::AutomationClientRecord {
        id: "lk_client_auth".to_owned(),
        project_id: "lk_proj_auth".to_owned(),
        name: "ci".to_owned(),
        public_key: public_key.to_vec(),
        fingerprint: "auth-fingerprint".to_owned(),
        storage: "external".to_owned(),
        allowed_actions: vec!["run-policy".to_owned()],
        allowed_policies: vec!["deploy".to_owned()],
        created_at: 1,
        last_used_at: None,
        revoked_at: None,
    })?;
    Ok(store)
}

fn write_profile_test_config(
    path: &std::path::Path,
    project_id: &str,
    profile_name: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    let config = locket_core::ProjectConfig::new(
        locket_core::ProjectId::new(project_id)?,
        "agent profile".to_owned(),
        locket_core::ProfileName::new(profile_name)?,
    );
    std::fs::write(path, toml::to_string_pretty(&config)?)?;
    Ok(())
}

fn read_profile_test_config(
    path: &std::path::Path,
) -> Result<locket_core::ProjectConfig, Box<dyn std::error::Error>> {
    Ok(toml::from_str(&std::fs::read_to_string(path)?)?)
}

fn seed_profile_test_store(
    store_path: &std::path::Path,
    project_id: &str,
) -> Result<locket_store::Store, Box<dyn std::error::Error>> {
    let mut store = locket_store::Store::open(store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent(project_id, "agent profile", 1)?;
    store.insert_profile_if_absent("lk_prof_dev", project_id, "dev", false, 1)?;
    store.insert_profile_if_absent("lk_prof_prod", project_id, "prod", true, 2)?;
    store.insert_profile_if_absent("lk_prof_staging", project_id, "staging", false, 3)?;
    insert_snapshot_fixture_audit_key(&store, project_id)?;
    Ok(store)
}

async fn unlock_auth_project(state: &crate::server::AgentSocketState) {
    use crate::unlock_cache::{UnlockEntry, UnlockMethod};
    use std::time::Duration;

    state.unlock_cache.lock().await.insert(
        "lk_proj_auth".to_owned(),
        UnlockEntry::new(
            vec![42_u8; 32],
            crate::server::current_unix_nanos(),
            Duration::from_secs(60),
            UnlockMethod::Passphrase,
        ),
    );
    install_automation_test_policy(state).await;
}

async fn install_automation_test_policy(state: &crate::server::AgentSocketState) {
    state
        .set_command_policies_for_tests(vec![crate::CommandPolicySnapshot {
            project_id: "lk_proj_auth".to_owned(),
            name: "deploy".to_owned(),
            command_kind: "argv".to_owned(),
            command_preview: "deploy".to_owned(),
            required_secrets: Vec::new(),
            optional_secrets: Vec::new(),
            allowed_secrets: Vec::new(),
            confirm: false,
            require_user_verification: false,
            require_agent: true,
            allow_remote_docker: false,
            ttl_seconds: 30,
            env_mode: "minimal".to_owned(),
            override_mode: "locket".to_owned(),
            updated_at_unix_nanos: 1,
        }])
        .await;
}

async fn unlock_profile_test_state(state: &crate::server::AgentSocketState, project_id: &str) {
    use crate::unlock_cache::{UnlockEntry, UnlockMethod};
    use std::time::Duration;

    state.unlock_cache.lock().await.insert(
        project_id.to_owned(),
        UnlockEntry::new(
            vec![42_u8; 32],
            crate::server::current_unix_nanos(),
            Duration::from_secs(60),
            UnlockMethod::Passphrase,
        ),
    );
}

fn auth_now_i64() -> i64 {
    i64::try_from(crate::server::current_unix_nanos()).unwrap_or(i64::MAX)
}

fn canonical_test_hash(
    request: &crate::RequestEnvelope,
) -> Result<[u8; 32], Box<dyn std::error::Error>> {
    use sha2::Digest;

    let mut value = serde_json::to_value(request)?;
    if let Some(payload) = value.get_mut("payload").and_then(serde_json::Value::as_object_mut) {
        payload.remove("auth");
    }
    let mut bytes = Vec::new();
    write_test_canonical_json(&value, &mut bytes)?;
    Ok(sha2::Sha256::digest(&bytes).into())
}

fn write_test_canonical_json(
    value: &serde_json::Value,
    out: &mut Vec<u8>,
) -> Result<(), Box<dyn std::error::Error>> {
    match value {
        serde_json::Value::Null => out.extend_from_slice(b"null"),
        serde_json::Value::Bool(true) => out.extend_from_slice(b"true"),
        serde_json::Value::Bool(false) => out.extend_from_slice(b"false"),
        serde_json::Value::Number(number) => out.extend_from_slice(number.to_string().as_bytes()),
        serde_json::Value::String(text) => {
            out.extend_from_slice(serde_json::to_string(text)?.as_bytes());
        }
        serde_json::Value::Array(items) => {
            out.push(b'[');
            for (index, item) in items.iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_test_canonical_json(item, out)?;
            }
            out.push(b']');
        }
        serde_json::Value::Object(map) => {
            out.push(b'{');
            let sorted: std::collections::BTreeMap<_, _> = map.iter().collect();
            for (index, (key, item)) in sorted.into_iter().enumerate() {
                if index > 0 {
                    out.push(b',');
                }
                write_test_canonical_json(&serde_json::Value::String(key.clone()), out)?;
                out.push(b':');
                write_test_canonical_json(item, out)?;
            }
            out.push(b'}');
        }
    }
    Ok(())
}

fn sign_auth_payload(
    signing_key: &ed25519_dalek::SigningKey,
    request: &crate::RequestEnvelope,
    client_id: &str,
    challenge_id: &str,
    nonce: &str,
    request_timestamp: i64,
) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    use ed25519_dalek::Signer;

    let nonce_bytes = data_encoding::BASE64URL_NOPAD.decode(nonce.as_bytes())?;
    let canonical_hash = canonical_test_hash(request)?;
    let mut signed = Vec::new();
    signed.extend_from_slice(b"locket-client-auth-v1");
    signed.extend_from_slice(client_id.as_bytes());
    signed.extend_from_slice(challenge_id.as_bytes());
    signed.extend_from_slice(&nonce_bytes);
    signed.extend_from_slice(request_timestamp.to_string().as_bytes());
    signed.extend_from_slice(request.id.as_bytes());
    signed.extend_from_slice(&canonical_hash);
    let signature = signing_key.sign(&signed);
    Ok(json!({
        "client_id": client_id,
        "challenge_id": challenge_id,
        "nonce": nonce,
        "request_timestamp": request_timestamp,
        "signature": data_encoding::BASE64URL_NOPAD.encode(&signature.to_bytes()),
    }))
}

async fn sign_automation_request(
    state: &crate::server::AgentSocketState,
    request: RequestEnvelope,
) -> Result<RequestEnvelope, Box<dyn std::error::Error>> {
    sign_automation_request_for_client(state, request, "lk_client_auth").await
}

async fn sign_automation_request_for_client(
    state: &crate::server::AgentSocketState,
    mut request: RequestEnvelope,
    client_id: &str,
) -> Result<RequestEnvelope, Box<dyn std::error::Error>> {
    let hello =
        RequestEnvelope::new("hello", AgentMethod::ClientHello, json!({ "client_id": client_id }));
    let ResponseEnvelope::Success(challenge) = crate::server::dispatch(&hello, state).await else {
        return Err("ClientHello should succeed".into());
    };
    let auth = sign_auth_payload(
        &automation_signing_key(),
        &request,
        client_id,
        challenge.payload["challenge_id"].as_str().ok_or("challenge id")?,
        challenge.payload["nonce"].as_str().ok_or("challenge nonce")?,
        auth_now_i64(),
    )?;
    request.payload["auth"] = auth;
    Ok(request)
}

fn automation_grant_request(store_path: &std::path::Path, action: &str) -> RequestEnvelope {
    RequestEnvelope::new(
        "signed-grant",
        AgentMethod::RequestGrant,
        json!({
            "project_id": "lk_proj_auth",
            "profile_id": "lk_prof_auth",
            "store_path": store_path,
            "requested_action": "run-policy",
            "policy_name": "deploy",
            "action": action,
            "ttl_seconds": 30,
            "binding": test_process_binding()
        }),
    )
}

fn assert_no_successful_automation_auth(
    store: &locket_store::Store,
) -> Result<(), Box<dyn std::error::Error>> {
    let (nonce_count, last_used_at, success_count): (i64, Option<i64>, i64) =
        store.connection().query_row(
            "SELECT (SELECT COUNT(*) FROM automation_client_nonces), last_used_at,
             (SELECT COUNT(*) FROM audit_log WHERE action = 'CLIENT_AUTH' AND status = 'SUCCESS')
             FROM automation_clients WHERE id = 'lk_client_auth'",
            [],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
        )?;
    assert_eq!((nonce_count, last_used_at, success_count), (0, None, 0));
    Ok(())
}

#[tokio::test]
async fn automation_client_auth_rejects_reveal_grant_hidden_as_run_policy()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let store = seed_automation_client_store(
        &store_path,
        automation_signing_key().verifying_key().as_bytes(),
    )?;
    let state = crate::server::AgentSocketState::locked("auth-test");
    unlock_auth_project(&state).await;

    for policy in [None, Some("deploy")] {
        let mut request = automation_grant_request(&store_path, "Reveal");
        if let Some(policy) = policy {
            request.payload["policy_name"] = json!(policy);
        } else {
            request.payload.as_object_mut().ok_or("payload")?.remove("policy_name");
        }
        let signed = sign_automation_request(&state, request).await?;
        let response = dispatch_as_current_process(&signed, &state).await;
        assert!(state.grants.lock().await.is_empty(), "unauthorized Reveal grant was issued");
        assert!(matches!(response, ResponseEnvelope::Error(_)), "{response:?}");
        assert_no_successful_automation_auth(&store)?;
    }
    Ok(())
}

#[tokio::test]
async fn automation_client_auth_rejects_method_mismatch_before_mutation()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let store = seed_automation_client_store(
        &store_path,
        automation_signing_key().verifying_key().as_bytes(),
    )?;
    let state = crate::server::AgentSocketState::locked("auth-test");
    unlock_auth_project(&state).await;
    state.grants.lock().await.insert(test_grant_record("existing", i128::MAX));
    let grants_before = state.grants.lock().await.clone();
    let mut request = automation_grant_request(&store_path, "RunPolicy");
    request.kind = "Lock".to_owned();
    let signed = sign_automation_request(&state, request).await?;
    let response = dispatch_as_current_process(&signed, &state).await;
    assert_eq!(*state.grants.lock().await, grants_before, "denied RPC mutated grants");
    assert!(
        state.unlock_cache.lock().await.lookup("lk_proj_auth").is_some(),
        "denied RPC cleared the unlock cache"
    );
    assert!(matches!(response, ResponseEnvelope::Error(_)), "{response:?}");
    assert_no_successful_automation_auth(&store)?;
    Ok(())
}

#[tokio::test]
async fn automation_client_auth_requires_policy_scope() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let store = seed_automation_client_store(
        &store_path,
        automation_signing_key().verifying_key().as_bytes(),
    )?;
    let state = crate::server::AgentSocketState::locked("auth-test");
    unlock_auth_project(&state).await;
    for policy in [None, Some(json!(null)), Some(json!("")), Some(json!(17))] {
        let mut request = automation_grant_request(&store_path, "RunPolicy");
        if let Some(policy) = policy {
            request.payload["policy_name"] = policy;
        } else {
            request.payload.as_object_mut().ok_or("payload")?.remove("policy_name");
        }
        let signed = sign_automation_request(&state, request).await?;
        let response = dispatch_as_current_process(&signed, &state).await;
        assert!(state.grants.lock().await.is_empty(), "unscoped grant was issued");
        assert!(matches!(response, ResponseEnvelope::Error(_)), "{response:?}");
        assert_no_successful_automation_auth(&store)?;
    }
    Ok(())
}

#[tokio::test]
async fn automation_client_auth_rejects_unknown_method_and_actions()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let store = seed_automation_client_store(
        &store_path,
        automation_signing_key().verifying_key().as_bytes(),
    )?;
    let state = crate::server::AgentSocketState::locked("auth-test");
    unlock_auth_project(&state).await;
    for (method, action, requested_action) in [
        ("UnknownMethod", "RunPolicy", "run-policy"),
        ("Status", "RunPolicy", "run-policy"),
        ("RequestGrant", "UnknownAction", "run-policy"),
        ("RequestGrant", "RunPolicy", "unknown-action"),
        ("RequestGrant", "PrepareExec", "prepare-exec"),
        ("RequestGrant", "ScanKnownValues", "run-policy"),
        ("RequestGrant", "Copy", "run-policy"),
        ("RequestGrant", "Export", "run-policy"),
        ("RequestGrant", "SetSecret", "run-policy"),
        ("RequestGrant", "ImportDotenv", "run-policy"),
        ("RequestGrant", "ApplyPolicy", "run-policy"),
        ("RequestGrant", "TeamSync", "run-policy"),
    ] {
        let mut request = automation_grant_request(&store_path, action);
        request.kind = method.to_owned();
        request.payload["requested_action"] = json!(requested_action);
        let signed = sign_automation_request(&state, request).await?;
        let response = dispatch_as_current_process(&signed, &state).await;
        assert!(matches!(response, ResponseEnvelope::Error(_)), "{response:?}");
        assert!(state.grants.lock().await.is_empty());
        assert_no_successful_automation_auth(&store)?;
    }
    Ok(())
}

#[tokio::test]
async fn automation_client_auth_accepts_permitted_grant_flows()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let store = seed_automation_client_store(
        &store_path,
        automation_signing_key().verifying_key().as_bytes(),
    )?;
    let state = crate::server::AgentSocketState::locked("auth-test");
    unlock_auth_project(&state).await;
    for (action, requested_action) in [
        ("RunPolicy", "run-policy"),
        ("PrepareExec", "run-policy"),
        ("ResolveReference", "run-policy"),
        ("ResolveReference", "resolve-reference"),
        ("ScanKnownValues", "scan-known-values"),
        ("ScanKnownValues", "redact"),
        ("Redact", "redact"),
    ] {
        // Each control has only the permission needed for its flow.
        store.connection().execute(
            "UPDATE automation_clients SET allowed_actions_json = ?1 WHERE id = 'lk_client_auth'",
            [serde_json::to_string(&[requested_action])?],
        )?;
        let mut request = automation_grant_request(&store_path, action);
        request.payload["requested_action"] = json!(requested_action);
        let signed = sign_automation_request(&state, request).await?;
        let response = dispatch_as_current_process(&signed, &state).await;
        let ResponseEnvelope::Success(success) = response else {
            return Err(format!("{requested_action} / {action}: {response:?}").into());
        };
        let grant_id = success.payload["grant_id"].as_str().ok_or("grant id")?;
        let grant = state.grants.lock().await.revoke(grant_id).ok_or("issued grant missing")?;
        assert_eq!(serde_json::to_value(grant.action)?, json!(action));
    }
    Ok(())
}

#[tokio::test]
async fn automation_client_auth_allows_resolution_and_scanning_but_requires_grants()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let store = seed_automation_client_store(
        &store_path,
        automation_signing_key().verifying_key().as_bytes(),
    )?;
    let state = crate::server::AgentSocketState::locked("auth-test");
    unlock_auth_project(&state).await;
    for (method, requested_action) in [
        (AgentMethod::ResolveReference, "run-policy"),
        (AgentMethod::ResolveReference, "resolve-reference"),
        (AgentMethod::ScanKnownValues, "scan-known-values"),
        (AgentMethod::ScanKnownValues, "redact"),
    ] {
        store.connection().execute(
            "UPDATE automation_clients SET allowed_actions_json = ?1 WHERE id = 'lk_client_auth'",
            [serde_json::to_string(&[requested_action])?],
        )?;
        let request = RequestEnvelope::new(
            "signed-operation",
            method,
            json!({
                "project_id": "lk_proj_auth", "profile_id": "lk_prof_auth",
                "store_path": store_path, "policy_name": "deploy",
                "requested_action": requested_action, "reference": "lk://dev/TOKEN",
                "require_known": true
            }),
        );
        let signed = sign_automation_request(&state, request).await?;
        let response = dispatch_as_current_process(&signed, &state).await;
        let ResponseEnvelope::Error(error) = response else {
            return Err("signed operation should still require a grant".into());
        };
        assert_eq!(error.error, "GrantRequired", "{method:?} / {requested_action}");
        assert!(state.grants.lock().await.is_empty());
    }
    let successful_auths: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'CLIENT_AUTH' AND status = 'SUCCESS'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(successful_auths, 4);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn automation_client_auth_accepts_signed_request_and_audits()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let signing_key = automation_signing_key();
    let verifying_key = signing_key.verifying_key();
    seed_automation_client_store(&store_path, verifying_key.as_bytes())?;

    let state = AgentSocketState::locked("test-version");
    unlock_auth_project(&state).await;
    let hello = RequestEnvelope::new(
        "hello",
        AgentMethod::ClientHello,
        json!({ "client_id": "lk_client_auth" }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&hello, &state).await else {
        return Err("ClientHello should succeed".into());
    };
    let challenge_id = success.payload["challenge_id"].as_str().ok_or("missing challenge_id")?;
    let nonce = success.payload["nonce"].as_str().ok_or("missing nonce")?;
    assert_eq!(data_encoding::BASE64URL_NOPAD.decode(nonce.as_bytes())?.len(), 24);

    let payload = json!({
        "project_id": "lk_proj_auth",
        "profile_id": "lk_prof_auth",
        "store_path": store_path,
        "requested_action": "run-policy",
        "policy_name": "deploy"
    });
    let unsigned = RequestEnvelope::new("signed-1", AgentMethod::PrepareExec, payload.clone());
    let mut signed_payload = payload;
    signed_payload.as_object_mut().ok_or("payload object")?.insert(
        "auth".to_owned(),
        sign_auth_payload(
            &signing_key,
            &unsigned,
            "lk_client_auth",
            challenge_id,
            nonce,
            auth_now_i64(),
        )?,
    );
    let signed = RequestEnvelope::new("signed-1", AgentMethod::PrepareExec, signed_payload);
    let ResponseEnvelope::Success(_) = dispatch_as_current_process(&signed, &state).await else {
        return Err("signed request should authenticate and dispatch".into());
    };
    let grants_before_replay = state.grants.lock().await.clone();
    assert_eq!(grants_before_replay.len(), 1);
    let ResponseEnvelope::Error(replay_error) = dispatch_as_current_process(&signed, &state).await
    else {
        return Err("reusing a signed challenge must fail".into());
    };
    assert_eq!(replay_error.error, "AutomationClientNotTrusted");
    assert_eq!(*state.grants.lock().await, grants_before_replay);

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let nonce_count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM automation_client_nonces WHERE client_id = 'lk_client_auth'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(nonce_count, 1);
    let last_used_at: Option<i64> = store.connection().query_row(
        "SELECT last_used_at FROM automation_clients WHERE id = 'lk_client_auth'",
        [],
        |row| row.get(0),
    )?;
    assert!(last_used_at.is_some());
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'CLIENT_AUTH'",
        [],
        |row| row.get(0),
    )?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata["status"], json!("SUCCESS"));
    assert_eq!(metadata["client_id"], json!("lk_client_auth"));
    assert_eq!(metadata["request_id"], json!("signed-1"));
    assert_eq!(metadata["requested_action"], json!("run-policy"));
    assert_eq!(metadata["requested_policy"], json!("deploy"));
    assert_eq!(metadata["auth_result"], json!("verified"));
    assert!(metadata.get("secret_name").is_none());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn set_active_profile_switches_profile_revokes_project_grants_and_audits()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::grant::{GrantAction, GrantBinding, GrantRecord, GrantRecordFields};
    use crate::method::AgentMethod;
    use crate::profile::SetActiveProfileResponse;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let config_path = directory.path().join("locket.toml");
    let project_id = "lk_proj_agent_profile";
    seed_profile_test_store(&store_path, project_id)?;
    write_profile_test_config(&config_path, project_id, "dev")?;

    let policy_notes =
        "\n# Keep team commands\n[commands.dev]\nargv = [\"npm\", \"dev\"]\nrequire_agent = true\n";
    let original_config = std::fs::read_to_string(&config_path)?;
    std::fs::write(&config_path, format!("{original_config}{policy_notes}"))?;

    let state = AgentSocketState::locked("test-version");
    unlock_profile_test_state(&state, project_id).await;
    state.grants.lock().await.insert(GrantRecord::new(GrantRecordFields {
        grant_id: "lk_grant_profile".to_owned(),
        project_id: project_id.to_owned(),
        profile_id: "lk_prof_dev".to_owned(),
        action: GrantAction::RunPolicy,
        binding: GrantBinding::new(std::process::id(), "0"),
        issued_at_unix_nanos: 0,
        ttl_seconds: 30,
        expires_at_unix_nanos: i128::MAX,
    }));
    state.grants.lock().await.insert(GrantRecord::new(GrantRecordFields {
        grant_id: "lk_grant_other".to_owned(),
        project_id: "lk_proj_other".to_owned(),
        profile_id: "lk_prof_other".to_owned(),
        action: GrantAction::RunPolicy,
        binding: GrantBinding::new(std::process::id(), "0"),
        issued_at_unix_nanos: 0,
        ttl_seconds: 30,
        expires_at_unix_nanos: i128::MAX,
    }));

    let request = RequestEnvelope::new(
        "set-profile",
        AgentMethod::SetActiveProfile,
        json!({
            "config_path": config_path,
            "store_path": store_path,
            "project_id": project_id,
            "profile_name": "staging",
            "privacy_redact_names": true,
            "root_hash": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&request, &state).await else {
        panic!("SetActiveProfile should succeed");
    };
    let payload: SetActiveProfileResponse = serde_json::from_value(success.payload)?;
    assert!(payload.changed);
    assert_eq!(payload.profile_name, "staging");
    assert!(payload.profile_label.starts_with("profile-"));
    assert_eq!(payload.prior_profile_name, "dev");
    assert_eq!(payload.live_grants_revoked, 1);
    assert!(state.grants.lock().await.get("lk_grant_profile").is_none());
    assert!(state.grants.lock().await.get("lk_grant_other").is_some());

    let config = read_profile_test_config(&directory.path().join("locket.toml"))?;
    assert_eq!(config.default_profile.as_str(), "staging");

    let saved = std::fs::read_to_string(&config_path)?;
    assert!(saved.contains("# Keep team commands"));
    assert!(locket_core::PolicyDocument::from_toml_str(&saved)?.commands["dev"].require_agent);

    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let (profile_id, command, secret_name, metadata): (
        Option<String>,
        Option<String>,
        Option<String>,
        String,
    ) = store.connection().query_row(
        "SELECT profile_id, command, secret_name, metadata_json
         FROM audit_log
         WHERE action = 'PROFILE_CHANGE'
         ORDER BY sequence DESC LIMIT 1",
        [],
        |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
    )?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(profile_id.as_deref(), Some("lk_prof_staging"));
    assert_eq!(command.as_deref(), Some("agent set-active-profile"));
    assert_eq!(secret_name, None);
    assert_eq!(metadata["action"], json!("PROFILE_CHANGE"));
    assert_eq!(metadata["status"], json!("SUCCESS"));
    assert_eq!(metadata["operation"], json!("use"));
    assert_eq!(metadata["command"], json!("agent set-active-profile"));
    assert_eq!(metadata["project_id"], json!(project_id));
    assert_eq!(metadata["prior_profile_name"], json!("dev"));
    assert_eq!(metadata["new_profile_name"], json!("staging"));
    assert_eq!(metadata["new_profile_id"], json!("lk_prof_staging"));
    assert_eq!(metadata["live_grants_revoked"], json!(1));
    assert_eq!(metadata["root_hash"].as_str().map(str::len), Some(64));
    assert!(metadata.get("secret_name").is_none());
    Ok(())
}

#[tokio::test]
async fn set_active_profile_preserves_config_and_grants_when_audit_rejects_switch()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let config_path = directory.path().join("locket.toml");
    let project_id = "lk_proj_agent_profile";
    seed_profile_test_store(&store_path, project_id)?;
    write_profile_test_config(&config_path, project_id, "dev")?;
    let initial = std::fs::read(&config_path)?;
    let store = locket_store::Store::open(&store_path)?;
    store.connection().execute_batch(
        "CREATE TRIGGER deny_profile_change BEFORE INSERT ON audit_log
         WHEN NEW.action = 'PROFILE_CHANGE' BEGIN SELECT RAISE(ABORT, 'fixture denied'); END",
    )?;
    let state = crate::AgentSocketState::locked("test");
    unlock_profile_test_state(&state, project_id).await;
    let mut grant = test_grant_record("profile-grant", i128::MAX);
    grant.project_id = project_id.to_owned();
    grant.profile_id = "lk_prof_dev".to_owned();
    state.grants.lock().await.insert(grant);

    let mut request = RequestEnvelope::new(
        "profile",
        AgentMethod::SetActiveProfile,
        json!({
            "config_path": config_path, "store_path": store_path, "project_id": project_id,
            "profile_name": "dev", "privacy_redact_names": true,
        }),
    );
    assert!(matches!(crate::dispatch(&request, &state).await, ResponseEnvelope::Success(success)
        if success.payload["changed"] == false && success.payload["live_grants_revoked"] == 0));
    request.payload["profile_name"] = json!("staging");
    assert!(matches!(crate::dispatch(&request, &state).await, ResponseEnvelope::Error(error)
        if error.error == "CorruptDb"));
    assert_eq!(std::fs::read(&config_path)?, initial);
    assert!(state.grants.lock().await.get("profile-grant").is_some());
    assert_eq!(store.list_recent_audit_actions(project_id, 5)?, Vec::<String>::new());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn set_active_profile_locked_vault_fails_before_writing()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let config_path = directory.path().join("locket.toml");
    let project_id = "lk_proj_agent_profile";
    seed_profile_test_store(&store_path, project_id)?;
    write_profile_test_config(&config_path, project_id, "dev")?;

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "set-profile-locked",
        AgentMethod::SetActiveProfile,
        json!({
            "config_path": config_path,
            "store_path": store_path,
            "project_id": project_id,
            "profile_name": "staging"
        }),
    );
    let ResponseEnvelope::Error(error) = dispatch(&request, &state).await else {
        panic!("locked SetActiveProfile should fail");
    };
    assert_eq!(error.error, "UnlockRequired");
    let config = read_profile_test_config(&directory.path().join("locket.toml"))?;
    assert_eq!(config.default_profile.as_str(), "dev");
    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROFILE_CHANGE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn automation_client_auth_rejects_policy_mismatch_and_replay()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::auth::IssuedChallenge;
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let signing_key = automation_signing_key();
    let verifying_key = signing_key.verifying_key();
    seed_automation_client_store(&store_path, verifying_key.as_bytes())?;

    let state = AgentSocketState::locked("test-version");
    unlock_auth_project(&state).await;
    let bad_policy_payload = json!({
        "project_id": "lk_proj_auth",
        "profile_id": "lk_prof_auth",
        "store_path": store_path,
        "requested_action": "run-policy",
        "policy_name": "prod"
    });
    let bad_unsigned =
        RequestEnvelope::new("signed-deny", AgentMethod::PrepareExec, bad_policy_payload.clone());
    state.automation_challenges.lock().await.insert(
        "deny-challenge".to_owned(),
        IssuedChallenge {
            client_id_digest: <sha2::Sha256 as sha2::Digest>::digest(b"lk_client_auth").into(),
            nonce: [1; 24],
            issued_at: crate::server::current_unix_nanos(),
        },
    );
    let mut bad_signed_payload = bad_policy_payload;
    bad_signed_payload.as_object_mut().ok_or("payload object")?.insert(
        "auth".to_owned(),
        sign_auth_payload(
            &signing_key,
            &bad_unsigned,
            "lk_client_auth",
            "deny-challenge",
            &data_encoding::BASE64URL_NOPAD.encode(&[1; 24]),
            auth_now_i64(),
        )?,
    );
    let bad_signed =
        RequestEnvelope::new("signed-deny", AgentMethod::PrepareExec, bad_signed_payload);
    let ResponseEnvelope::Error(error) = dispatch(&bad_signed, &state).await else {
        return Err("policy mismatch should fail".into());
    };
    assert_eq!(error.error, "AutomationClientNotTrusted");
    assert!(state.grants.lock().await.is_empty());
    assert_no_successful_automation_auth(&locket_store::Store::open(&store_path)?)?;

    let replay_payload = json!({
        "project_id": "lk_proj_auth",
        "profile_id": "lk_prof_auth",
        "store_path": directory.path().join("store.db"),
        "requested_action": "run-policy",
        "policy_name": "deploy"
    });
    let replay_unsigned =
        RequestEnvelope::new("signed-replay", AgentMethod::PrepareExec, replay_payload.clone());
    state.automation_challenges.lock().await.insert(
        "replay-challenge".to_owned(),
        IssuedChallenge {
            client_id_digest: <sha2::Sha256 as sha2::Digest>::digest(b"lk_client_auth").into(),
            nonce: [2; 24],
            issued_at: crate::server::current_unix_nanos(),
        },
    );
    let nonce_record = locket_store::AutomationClientNonceRecord {
        client_id: "lk_client_auth".to_owned(),
        nonce: [2; 24],
        request_timestamp: auth_now_i64(),
        seen_at: auth_now_i64(),
        expires_at: i64::MAX,
    };
    let replay_store = locket_store::Store::open(directory.path().join("store.db"))?;
    replay_store.insert_automation_client_nonce(&nonce_record)?;
    let mut replay_signed_payload = replay_payload;
    replay_signed_payload.as_object_mut().ok_or("payload object")?.insert(
        "auth".to_owned(),
        sign_auth_payload(
            &signing_key,
            &replay_unsigned,
            "lk_client_auth",
            "replay-challenge",
            &data_encoding::BASE64URL_NOPAD.encode(&[2; 24]),
            nonce_record.request_timestamp,
        )?,
    );
    let replay_signed =
        RequestEnvelope::new("signed-replay", AgentMethod::PrepareExec, replay_signed_payload);
    let ResponseEnvelope::Error(error) = dispatch(&replay_signed, &state).await else {
        return Err("replayed nonce should fail".into());
    };
    assert_eq!(error.error, "AutomationClientReplayDetected");
    assert!(state.grants.lock().await.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn set_active_profile_rejects_invalid_missing_and_unconfirmed_dangerous_profile()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::envelope::{RequestEnvelope, ResponseEnvelope};
    use crate::method::AgentMethod;
    use crate::server::{AgentSocketState, dispatch};
    use serde_json::json;

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let config_path = directory.path().join("locket.toml");
    let project_id = "lk_proj_agent_profile";
    seed_profile_test_store(&store_path, project_id)?;
    write_profile_test_config(&config_path, project_id, "dev")?;

    let state = AgentSocketState::locked("test-version");
    unlock_profile_test_state(&state, project_id).await;

    let invalid = RequestEnvelope::new(
        "set-profile-invalid",
        AgentMethod::SetActiveProfile,
        json!({
            "config_path": config_path,
            "store_path": store_path,
            "project_id": project_id,
            "profile_name": "Prod"
        }),
    );
    let ResponseEnvelope::Error(error) = dispatch(&invalid, &state).await else {
        panic!("invalid profile name should fail");
    };
    assert_eq!(error.error, "InvalidProfileName");

    let missing = RequestEnvelope::new(
        "set-profile-missing",
        AgentMethod::SetActiveProfile,
        json!({
            "config_path": directory.path().join("locket.toml"),
            "store_path": directory.path().join("store.db"),
            "project_id": project_id,
            "profile_name": "qa"
        }),
    );
    let ResponseEnvelope::Error(error) = dispatch(&missing, &state).await else {
        panic!("missing profile should fail");
    };
    assert_eq!(error.error, "ProfileNotFound");

    let dangerous = RequestEnvelope::new(
        "set-profile-dangerous",
        AgentMethod::SetActiveProfile,
        json!({
            "config_path": directory.path().join("locket.toml"),
            "store_path": directory.path().join("store.db"),
            "project_id": project_id,
            "profile_name": "prod",
            "confirmation": "wrong"
        }),
    );
    let ResponseEnvelope::Error(error) = dispatch(&dangerous, &state).await else {
        panic!("unconfirmed dangerous profile should fail");
    };
    assert_eq!(error.error, "ConfirmationFailed");

    let mut wrong_context = dangerous.clone();
    let foreign_config = directory.path().join("foreign.toml");
    write_profile_test_config(&foreign_config, "lk_proj_other_context", "dev")?;
    wrong_context.payload["config_path"] = json!(foreign_config);
    assert!(matches!(dispatch(&wrong_context, &state).await, ResponseEnvelope::Error(error)
        if error.error == "MetadataInvalid" && error.message.contains("project_id does not match")));
    let unsupported = std::fs::read_to_string(&config_path)?
        .replace("schema_version = 1", "schema_version = 999");
    std::fs::write(&foreign_config, unsupported)?;
    assert!(matches!(dispatch(&wrong_context, &state).await, ResponseEnvelope::Error(error)
        if error.error == "MetadataInvalid" && error.message.contains("unsupported")));
    let config = read_profile_test_config(&directory.path().join("locket.toml"))?;
    assert_eq!(config.default_profile.as_str(), "dev");
    let store = locket_store::Store::open(directory.path().join("store.db"))?;
    let count: i64 = store.connection().query_row(
        "SELECT COUNT(*) FROM audit_log WHERE action = 'PROFILE_CHANGE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(count, 0);
    Ok(())
}

#[cfg(unix)]
mod server_tests {
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    use super::*;
    use crate::{
        AgentMethod, AgentSocketConfig, AgentSocketState, ConnectionOutcome, RequestEnvelope,
        ResponseEnvelope, SocketServerError, bind_socket_listener, decode_response_frame,
        encode_frame, handle_connection, socket_permission_mode,
    };
    use serde_json::Value;
    use tempfile::tempdir;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::UnixStream;

    /// Tempfile's `tempdir()` may inherit `0o755` from the system temp
    /// root on macOS/Linux. The agent rejects parent directories with
    /// any group/other bits set, so test setup must explicitly tighten
    /// the directory to `0o700` before binding.
    fn tighten_directory(path: &Path) -> std::io::Result<()> {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700))
    }

    #[tokio::test]
    async fn binds_socket_with_owner_only_permissions() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "0.0.0-test");
        let _listener = bind_socket_listener(&config)?;

        let Some(mode) = socket_permission_mode(&socket_path) else {
            return Err("agent socket must exist after bind".into());
        };
        assert_eq!(mode, 0o600, "agent socket must be user-only");

        let parent_mode = std::fs::metadata(directory.path())?.permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o700, "agent socket parent must be user-only");
        Ok(())
    }

    #[tokio::test]
    async fn second_listener_on_same_path_fails_with_socket_in_use()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "0.0.0-test");
        let _first = bind_socket_listener(&config)?;

        let second = bind_socket_listener(&config);
        let Err(SocketServerError::AgentSocketInUse { path }) = second else {
            return Err(
                format!("second bind should fail with AgentSocketInUse, got {second:?}").into()
            );
        };
        assert_eq!(path, socket_path);
        Ok(())
    }

    #[tokio::test]
    async fn status_request_round_trips_through_handler() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "0.0.0-test");
        let listener = bind_socket_listener(&config)?;
        let state = AgentSocketState::locked(config.agent_version.clone());

        let server_state = state.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => return Err(error),
            };
            Ok(handle_connection(stream, server_state).await)
        });

        let mut client = UnixStream::connect(&socket_path).await?;
        let request = RequestEnvelope::new("req-1", AgentMethod::Status, Value::Null);
        let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
        client.write_all(&frame).await?;
        client.flush().await?;

        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 1024];
        let response = loop {
            let read = client.read(&mut chunk).await?;
            buffer.extend_from_slice(&chunk[..read]);
            if let Ok((response, _)) = decode_response_frame(&buffer, DEFAULT_MAX_MESSAGE_SIZE) {
                break response;
            }
            if read == 0 {
                return Err("server closed before sending a response".into());
            }
        };
        let ResponseEnvelope::Success(success) = response else {
            return Err(format!("expected Status success, got {response:?}").into());
        };
        assert_eq!(success.id, "req-1");
        assert_eq!(success.payload["lock_state"], "locked");
        assert_eq!(success.payload["agent_version"], "0.0.0-test");

        // Closing the client lets the connection loop return and the
        // server task finish cleanly.
        drop(client);
        let outcome = server.await??;
        assert_eq!(outcome, ConnectionOutcome::PeerClosed);
        Ok(())
    }

    #[tokio::test]
    async fn unknown_methods_return_protocol_error_envelopes()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "0.0.0-test");
        let listener = bind_socket_listener(&config)?;
        let state = AgentSocketState::locked(config.agent_version.clone());

        let server_state = state.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => return Err(error),
            };
            Ok(handle_connection(stream, server_state).await)
        });

        let mut client = UnixStream::connect(&socket_path).await?;
        // Construct an envelope with a `kind` value that does not parse to a
        // known `AgentMethod`. This exercises the dispatcher's catch-all
        // `ProtocolError` arm without depending on any specific method
        // remaining unimplemented.
        let request = RequestEnvelope {
            v: PROTOCOL_VERSION,
            id: "req-2".into(),
            kind: "DefinitelyNotAnRpc".into(),
            payload: Value::Null,
            client_version: None,
        };
        let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
        client.write_all(&frame).await?;
        client.flush().await?;

        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 1024];
        let response = loop {
            let read = client.read(&mut chunk).await?;
            buffer.extend_from_slice(&chunk[..read]);
            if let Ok((response, _)) = decode_response_frame(&buffer, DEFAULT_MAX_MESSAGE_SIZE) {
                break response;
            }
            if read == 0 {
                return Err("server closed before sending a response".into());
            }
        };
        let ResponseEnvelope::Error(error) = response else {
            return Err(format!("expected ProtocolError envelope, got {response:?}").into());
        };
        assert_eq!(error.id, "req-2");
        assert_eq!(error.error, "ProtocolError");
        assert!(!error.retryable);

        drop(client);
        server.await??;
        Ok(())
    }

    #[tokio::test]
    async fn bind_refuses_when_parent_directory_has_group_or_other_bits()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        // Pre-existing parent with `0o755` — explicitly wider than the
        // agent allows. The bind must refuse rather than silently
        // tighten another principal's directory.
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o755))?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "0.0.0-test");

        let result = bind_socket_listener(&config);
        let Err(SocketServerError::SocketPathTooWide { path, mode, expected }) = result else {
            return Err(format!("expected SocketPathTooWide, got {result:?}").into());
        };
        assert_eq!(path, directory.path());
        assert_eq!(mode, 0o755);
        assert_eq!(expected, 0o700);
        // Nothing should have been bound.
        assert!(!socket_path.exists(), "socket must not be created when parent is too wide");
        Ok(())
    }

    #[tokio::test]
    async fn bind_succeeds_when_parent_already_owner_only() -> Result<(), Box<dyn std::error::Error>>
    {
        let directory = tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "0.0.0-test");
        let _listener = bind_socket_listener(&config)?;

        let parent_mode = std::fs::metadata(directory.path())?.permissions().mode() & 0o777;
        assert_eq!(parent_mode, 0o700);
        assert_eq!(socket_permission_mode(&socket_path), Some(0o600));
        Ok(())
    }

    #[tokio::test]
    async fn bind_creates_missing_parent_with_owner_only_permissions()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        std::fs::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700))?;
        let nested = directory.path().join("agent");
        let socket_path = nested.join("agent.sock");
        let config = AgentSocketConfig::new(socket_path, "0.0.0-test");

        let _listener = bind_socket_listener(&config)?;
        let nested_mode = std::fs::metadata(&nested)?.permissions().mode() & 0o777;
        assert_eq!(nested_mode, 0o700, "freshly created parent must be owner-only");
        Ok(())
    }

    #[tokio::test]
    async fn handle_connection_rejects_cross_user_peer() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "0.0.0-test");
        let listener = bind_socket_listener(&config)?;
        let state = AgentSocketState::with_daemon_uid("0.0.0-test", 1000).with_test_peer_uid(1001);

        let server_state = state.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => return Err(error),
            };
            Ok(handle_connection(stream, server_state).await)
        });

        let mut client = UnixStream::connect(&socket_path).await?;
        let request = RequestEnvelope::new("req-1", AgentMethod::Status, Value::Null);
        let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
        // The server should drop the stream before reading any frame
        // — write may succeed into the kernel buffer, but the read
        // attempt below must observe EOF or a reset (Linux can reset
        // sockets with unread input), without producing response bytes.
        let _ = client.write_all(&frame).await;
        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 1024];
        loop {
            let read = match client.read(&mut chunk).await {
                Ok(read) => read,
                Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => break,
                Err(error) => return Err(error.into()),
            };
            if read == 0 {
                break;
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
        assert!(
            buffer.is_empty(),
            "rejected peer must not receive any response bytes, got {buffer:?}"
        );

        let outcome = server.await??;
        assert!(
            matches!(
                &outcome,
                ConnectionOutcome::Rejected {
                    reason: SocketServerError::PeerCredentialDenied { .. },
                }
            ),
            "expected ConnectionOutcome::Rejected with PeerCredentialDenied, got {outcome:?}"
        );
        Ok(())
    }

    #[tokio::test]
    async fn handle_connection_accepts_spoofed_same_user_peer()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "0.0.0-test");
        let listener = bind_socket_listener(&config)?;
        let state = AgentSocketState::with_daemon_uid(config.agent_version.clone(), 1000)
            .with_test_peer_uid(1000);

        let server_state = state.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => return Err(error),
            };
            Ok(handle_connection(stream, server_state).await)
        });

        let mut client = UnixStream::connect(&socket_path).await?;
        let request = RequestEnvelope::new("req-1", AgentMethod::Status, Value::Null);
        let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
        client.write_all(&frame).await?;
        client.flush().await?;

        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 1024];
        let response = loop {
            let read = client.read(&mut chunk).await?;
            buffer.extend_from_slice(&chunk[..read]);
            if let Ok((response, _)) = decode_response_frame(&buffer, DEFAULT_MAX_MESSAGE_SIZE) {
                break response;
            }
            if read == 0 {
                return Err("server closed before sending a response".into());
            }
        };
        let ResponseEnvelope::Success(success) = response else {
            return Err(format!("expected Status success, got {response:?}").into());
        };
        assert_eq!(success.id, "req-1");

        drop(client);
        let outcome = server.await??;
        assert_eq!(outcome, ConnectionOutcome::PeerClosed);
        Ok(())
    }

    #[tokio::test]
    async fn handle_connection_accepts_same_uid_peer() -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "0.0.0-test");
        let listener = bind_socket_listener(&config)?;
        // The default constructor captures the live process UID, so
        // a same-process UnixStream::connect() satisfies the peer
        // check.
        let state = AgentSocketState::locked(config.agent_version.clone());

        let server_state = state.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => return Err(error),
            };
            Ok(handle_connection(stream, server_state).await)
        });

        let mut client = UnixStream::connect(&socket_path).await?;
        let request = RequestEnvelope::new("req-1", AgentMethod::Status, Value::Null);
        let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
        client.write_all(&frame).await?;
        client.flush().await?;

        let mut buffer = Vec::new();
        let mut chunk = [0_u8; 1024];
        let response = loop {
            let read = client.read(&mut chunk).await?;
            buffer.extend_from_slice(&chunk[..read]);
            if let Ok((response, _)) = decode_response_frame(&buffer, DEFAULT_MAX_MESSAGE_SIZE) {
                break response;
            }
            if read == 0 {
                return Err("server closed before sending a response".into());
            }
        };
        let ResponseEnvelope::Success(success) = response else {
            return Err(format!("expected Status success, got {response:?}").into());
        };
        assert_eq!(success.id, "req-1");

        drop(client);
        let outcome = server.await??;
        assert_eq!(outcome, ConnectionOutcome::PeerClosed);
        Ok(())
    }

    /// Reads a single response frame from the client socket, growing
    /// `buffer` as needed. Returns `None` when the server closes the
    /// connection without sending a frame.
    async fn read_one_response_frame(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
    ) -> Result<Option<ResponseEnvelope>, Box<dyn std::error::Error>> {
        loop {
            if let Ok((response, consumed)) =
                decode_response_frame(buffer, DEFAULT_MAX_MESSAGE_SIZE)
            {
                buffer.drain(..consumed);
                return Ok(Some(response));
            }
            let mut chunk = [0_u8; 256];
            let read = client.read(&mut chunk).await?;
            if read == 0 {
                return Ok(None);
            }
            buffer.extend_from_slice(&chunk[..read]);
        }
    }

    async fn write_request_frame(
        client: &mut UnixStream,
        request: &RequestEnvelope,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let frame = encode_frame(request, DEFAULT_MAX_MESSAGE_SIZE)?;
        client.write_all(&frame).await?;
        client.flush().await?;
        Ok(())
    }

    async fn read_required_response_frame(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
        label: &str,
    ) -> Result<ResponseEnvelope, Box<dyn std::error::Error>> {
        read_one_response_frame(client, buffer)
            .await?
            .ok_or_else(|| format!("server closed before {label} response").into())
    }

    fn expect_success(
        response: ResponseEnvelope,
        label: &str,
    ) -> Result<SuccessEnvelope, Box<dyn std::error::Error>> {
        let ResponseEnvelope::Success(success) = response else {
            return Err(format!("expected {label} success, got {response:?}").into());
        };
        Ok(success)
    }

    async fn request_success_frame(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
        request: &RequestEnvelope,
        label: &str,
    ) -> Result<SuccessEnvelope, Box<dyn std::error::Error>> {
        write_request_frame(client, request).await?;
        let response = read_required_response_frame(client, buffer, label).await?;
        expect_success(response, label)
    }

    async fn assert_locked_status(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let status_locked = request_success_frame(
            client,
            buffer,
            &RequestEnvelope::new("status-locked", AgentMethod::Status, Value::Null),
            "initial Status",
        )
        .await?;
        assert_eq!(status_locked.payload["lock_state"], "locked");
        assert_eq!(status_locked.payload["live_grant_count"], 0);
        Ok(())
    }

    async fn unlock_agent_for_e2e(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        request_success_frame(
            client,
            buffer,
            &RequestEnvelope::new(
                "unlock",
                AgentMethod::Unlock,
                serde_json::json!({
                    "project_id": "project-main",
                    "ttl_seconds": 60,
                    "method": "OsKeychain"
                }),
            ),
            "Unlock",
        )
        .await?;
        Ok(())
    }

    async fn assert_unlocked_status(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let status_unlocked = request_success_frame(
            client,
            buffer,
            &RequestEnvelope::new("status-unlocked", AgentMethod::Status, Value::Null),
            "unlocked Status",
        )
        .await?;
        assert_eq!(status_unlocked.payload["lock_state"], "unlocked");
        let ttl = status_unlocked.payload["unlock_ttl_seconds"].as_u64().unwrap_or_default();
        assert!((1..=60).contains(&ttl), "unlock ttl should remain live, got {ttl}");
        Ok(())
    }

    async fn request_e2e_grant(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
    ) -> Result<String, Box<dyn std::error::Error>> {
        let binding = locket_platform::current_process_binding()?;
        let grant = request_success_frame(
            client,
            buffer,
            &RequestEnvelope::new(
                "grant",
                AgentMethod::RequestGrant,
                serde_json::json!({
                    "project_id": "project-main",
                    "profile_id": "profile-main",
                    "action": "RunPolicy",
                    "ttl_seconds": 30,
                    "binding": {
                        "pid": binding.pid,
                        "process_start_time": binding.process_start_time
                    }
                }),
            ),
            "RequestGrant",
        )
        .await?;
        let grant_id = grant.payload["grant_id"].as_str().unwrap_or_default().to_owned();
        assert_ne!(grant_id, "");
        Ok(grant_id)
    }

    async fn assert_live_grant_count(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let status_granted = request_success_frame(
            client,
            buffer,
            &RequestEnvelope::new("status-granted", AgentMethod::Status, Value::Null),
            "granted Status",
        )
        .await?;
        assert_eq!(status_granted.payload["live_grant_count"], 1);
        Ok(())
    }

    async fn revoke_e2e_grant(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
        grant_id: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        request_success_frame(
            client,
            buffer,
            &RequestEnvelope::new(
                "revoke",
                AgentMethod::RevokeGrant,
                serde_json::json!({ "grant_id": grant_id }),
            ),
            "RevokeGrant",
        )
        .await?;
        Ok(())
    }

    async fn assert_subscription_status(
        client: &mut UnixStream,
        buffer: &mut Vec<u8>,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let subscription = request_success_frame(
            client,
            buffer,
            &RequestEnvelope::new("subscribe", AgentMethod::SubscribeStatus, serde_json::json!({})),
            "SubscribeStatus",
        )
        .await?;
        assert_eq!(subscription.id, "subscribe");
        assert_eq!(subscription.payload["kind"], "status");
        assert_eq!(subscription.payload["lock_state"], "unlocked");
        assert_eq!(subscription.payload["live_grant_count"], 0);
        Ok(())
    }

    #[tokio::test]
    async fn e2e_agent_rpc_drives_status_unlock_grants_and_subscription()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Duration;

        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "e2e-agent-rpc-test");
        let listener = bind_socket_listener(&config)?;
        let state = AgentSocketState::locked(config.agent_version.clone());
        state.seed_master_key("project-main", &[3; 32]).expect("seed master key");
        state.set_test_heartbeat_interval(Duration::from_secs(60)).await;

        let server_state = state.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => return Err(error),
            };
            Ok(handle_connection(stream, server_state).await)
        });

        let mut client = UnixStream::connect(&socket_path).await?;
        let mut buffer = Vec::new();

        assert_locked_status(&mut client, &mut buffer).await?;
        unlock_agent_for_e2e(&mut client, &mut buffer).await?;
        assert_unlocked_status(&mut client, &mut buffer).await?;
        let grant_id = request_e2e_grant(&mut client, &mut buffer).await?;
        assert_live_grant_count(&mut client, &mut buffer).await?;
        revoke_e2e_grant(&mut client, &mut buffer, &grant_id).await?;
        assert_subscription_status(&mut client, &mut buffer).await?;

        write_request_frame(
            &mut client,
            &RequestEnvelope::new(
                "subscribe",
                AgentMethod::CancelSubscription,
                serde_json::json!({}),
            ),
        )
        .await?;
        drop(client);

        let outcome = server.await??;
        assert_eq!(outcome, ConnectionOutcome::PeerClosed);
        Ok(())
    }

    #[tokio::test]
    async fn subscribe_status_writes_initial_event_then_heartbeat_over_socket()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Duration;

        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "test-version");
        let listener = bind_socket_listener(&config)?;
        let state = AgentSocketState::locked(config.agent_version.clone());
        state.set_test_heartbeat_interval(Duration::from_millis(20)).await;

        let server_state = state.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => return Err(error),
            };
            Ok(handle_connection(stream, server_state).await)
        });

        let mut client = UnixStream::connect(&socket_path).await?;
        let request =
            RequestEnvelope::new("sub-1", AgentMethod::SubscribeStatus, serde_json::json!({}));
        let frame = encode_frame(&request, DEFAULT_MAX_MESSAGE_SIZE)?;
        client.write_all(&frame).await?;
        client.flush().await?;

        let mut buffer = Vec::new();
        let Some(initial) = read_one_response_frame(&mut client, &mut buffer).await? else {
            return Err("server closed before sending the initial status event".into());
        };
        let ResponseEnvelope::Success(initial_success) = initial else {
            return Err(format!("expected initial Success, got {initial:?}").into());
        };
        assert_eq!(initial_success.id, "sub-1");
        let initial_kind =
            initial_success.payload().get("kind").and_then(Value::as_str).unwrap_or_default();
        assert_eq!(initial_kind, "status");

        let Some(heartbeat) = read_one_response_frame(&mut client, &mut buffer).await? else {
            return Err("server closed before sending a heartbeat".into());
        };
        let ResponseEnvelope::Success(heartbeat_success) = heartbeat else {
            return Err(format!("expected heartbeat Success, got {heartbeat:?}").into());
        };
        let heartbeat_kind =
            heartbeat_success.payload().get("kind").and_then(Value::as_str).unwrap_or_default();
        assert_eq!(heartbeat_kind, "heartbeat");

        drop(client);
        let _ = server.await?;
        Ok(())
    }

    #[tokio::test]
    async fn cancel_subscription_closes_stream_cleanly() -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Duration;

        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "v");
        let listener = bind_socket_listener(&config)?;
        let state = AgentSocketState::locked(config.agent_version.clone());
        // Long heartbeat so the test does not race a heartbeat against
        // the cancel response — we want the cancel itself to drive the
        // close.
        state.set_test_heartbeat_interval(Duration::from_secs(60)).await;

        let server_state = state.clone();
        let server = tokio::spawn(async move {
            let (stream, _) = match listener.accept().await {
                Ok(pair) => pair,
                Err(error) => return Err(error),
            };
            Ok(handle_connection(stream, server_state).await)
        });

        let mut client = UnixStream::connect(&socket_path).await?;
        let subscribe = encode_frame(
            &RequestEnvelope::new("s-1", AgentMethod::SubscribeStatus, serde_json::json!({})),
            DEFAULT_MAX_MESSAGE_SIZE,
        )?;
        client.write_all(&subscribe).await?;
        client.flush().await?;

        let mut buffer = Vec::new();
        let Some(_initial) = read_one_response_frame(&mut client, &mut buffer).await? else {
            return Err("server closed before sending the initial status event".into());
        };

        let cancel = encode_frame(
            &RequestEnvelope::new("s-1", AgentMethod::CancelSubscription, serde_json::json!({})),
            DEFAULT_MAX_MESSAGE_SIZE,
        )?;
        client.write_all(&cancel).await?;
        client.flush().await?;
        drop(client);

        let outcome = server.await??;
        assert_eq!(outcome, ConnectionOutcome::PeerClosed);
        Ok(())
    }

    fn malformed_request_frames() -> Result<Vec<Vec<u8>>, ProtocolError> {
        let mut unsupported = RequestEnvelope::new("version", AgentMethod::Status, Value::Null);
        unsupported.v = PROTOCOL_VERSION + 1;
        Ok(vec![
            u32::MAX.to_le_bytes().to_vec(),
            vec![1, 0, 0, 0, b'{'],
            encode_frame(&unsupported, DEFAULT_MAX_MESSAGE_SIZE)?,
        ])
    }

    async fn assert_malformed_request_closes_open_client(
        malformed: &[u8],
        subscription: bool,
        coalesced: bool,
    ) -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Duration;
        use tokio::time::timeout;

        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let config = AgentSocketConfig::new(socket_path.clone(), "framing-test");
        let listener = bind_socket_listener(&config)?;
        let state = AgentSocketState::locked("framing-test");
        state.set_test_heartbeat_interval(Duration::from_secs(60)).await;
        let mut server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            Ok::<_, std::io::Error>(handle_connection(stream, state).await)
        });
        let mut client = UnixStream::connect(&socket_path).await?;
        let mut frame = Vec::new();
        if subscription {
            frame = encode_frame(
                &RequestEnvelope::new("subscribe", AgentMethod::SubscribeStatus, json!({})),
                DEFAULT_MAX_MESSAGE_SIZE,
            )?;
            if !coalesced {
                client.write_all(&frame).await?;
                frame.clear();
                let mut buffer = Vec::new();
                timeout(
                    Duration::from_secs(1),
                    read_required_response_frame(&mut client, &mut buffer, "subscription"),
                )
                .await??;
            }
        }
        frame.extend_from_slice(malformed);
        client.write_all(&frame).await?;

        // Keep the write half open. EOF from the peer must not be needed
        // to discover an oversized prefix, invalid JSON or invalid version.
        let result = timeout(Duration::from_secs(1), &mut server).await;
        if result.is_err() {
            server.abort();
            let _ = server.await;
        }
        assert!(result.is_ok(), "permanent decode error waited for client EOF");
        assert_eq!(result???, ConnectionOutcome::Errored);
        let mut remaining = Vec::new();
        timeout(Duration::from_secs(1), client.read_to_end(&mut remaining)).await??;
        Ok(())
    }

    #[tokio::test]
    async fn request_transport_rejects_oversized_prefix_without_eof()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_malformed_request_closes_open_client(&malformed_request_frames()?[0], false, false)
            .await
    }

    #[tokio::test]
    async fn request_transport_rejects_invalid_json_without_eof()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_malformed_request_closes_open_client(&malformed_request_frames()?[1], false, false)
            .await
    }

    #[tokio::test]
    async fn request_transport_rejects_unsupported_version_without_eof()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_malformed_request_closes_open_client(&malformed_request_frames()?[2], false, false)
            .await
    }

    #[tokio::test]
    async fn subscription_transport_rejects_oversized_prefix_without_eof()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_malformed_request_closes_open_client(&malformed_request_frames()?[0], true, false)
            .await
    }

    #[tokio::test]
    async fn subscription_transport_rejects_invalid_json_without_eof()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_malformed_request_closes_open_client(&malformed_request_frames()?[1], true, false)
            .await
    }

    #[tokio::test]
    async fn subscription_transport_rejects_unsupported_version_without_eof()
    -> Result<(), Box<dyn std::error::Error>> {
        assert_malformed_request_closes_open_client(&malformed_request_frames()?[2], true, false)
            .await
    }

    #[tokio::test]
    async fn subscription_transport_rejects_coalesced_malformed_frames_without_eof()
    -> Result<(), Box<dyn std::error::Error>> {
        for frame in malformed_request_frames()? {
            assert_malformed_request_closes_open_client(&frame, true, true).await?;
        }
        Ok(())
    }

    #[tokio::test]
    async fn request_transport_preserves_fragmented_and_coalesced_frames()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Duration;
        use tokio::time::timeout;

        let directory = tempdir()?;
        tighten_directory(directory.path())?;
        let socket_path = directory.path().join("agent.sock");
        let listener = bind_socket_listener(&AgentSocketConfig::new(socket_path.clone(), "v"))?;
        let server = tokio::spawn(async move {
            let (stream, _) = listener.accept().await?;
            Ok::<_, std::io::Error>(handle_connection(stream, AgentSocketState::locked("v")).await)
        });
        let mut client = UnixStream::connect(&socket_path).await?;
        let frame = encode_frame(
            &RequestEnvelope::new("first", AgentMethod::Status, Value::Null),
            DEFAULT_MAX_MESSAGE_SIZE,
        )?;
        let mut buffer = Vec::new();
        client.write_all(&frame[..2]).await?;
        assert!(
            timeout(Duration::from_millis(30), read_one_response_frame(&mut client, &mut buffer))
                .await
                .is_err()
        );
        client.write_all(&frame[2..frame.len() - 1]).await?;
        assert!(
            timeout(Duration::from_millis(30), read_one_response_frame(&mut client, &mut buffer))
                .await
                .is_err()
        );
        let mut tail = vec![frame[frame.len() - 1]];
        tail.extend(encode_frame(
            &RequestEnvelope::new("second", AgentMethod::Status, Value::Null),
            DEFAULT_MAX_MESSAGE_SIZE,
        )?);
        client.write_all(&tail).await?;
        for id in ["first", "second"] {
            let response = timeout(
                Duration::from_secs(1),
                read_required_response_frame(&mut client, &mut buffer, id),
            )
            .await??;
            assert_eq!(expect_success(response, id)?.id, id);
        }
        drop(client);
        assert_eq!(timeout(Duration::from_secs(1), server).await???, ConnectionOutcome::PeerClosed);
        Ok(())
    }

    #[tokio::test]
    async fn subscription_transport_preserves_fragmented_cancel_and_coalesced_frames()
    -> Result<(), Box<dyn std::error::Error>> {
        use std::time::Duration;
        use tokio::time::timeout;

        for coalesced in [false, true] {
            let directory = tempdir()?;
            tighten_directory(directory.path())?;
            let socket_path = directory.path().join("agent.sock");
            let listener = bind_socket_listener(&AgentSocketConfig::new(socket_path.clone(), "v"))?;
            let mut server = tokio::spawn(async move {
                let (stream, _) = listener.accept().await?;
                Ok::<_, std::io::Error>(
                    handle_connection(stream, AgentSocketState::locked("v")).await,
                )
            });
            let mut client = UnixStream::connect(&socket_path).await?;
            let mut subscribe = encode_frame(
                &RequestEnvelope::new("sub", AgentMethod::SubscribeStatus, json!({})),
                DEFAULT_MAX_MESSAGE_SIZE,
            )?;
            let cancel = encode_frame(
                &RequestEnvelope::new("cancel", AgentMethod::CancelSubscription, json!({})),
                DEFAULT_MAX_MESSAGE_SIZE,
            )?;
            if coalesced {
                subscribe.extend(cancel);
                client.write_all(&subscribe).await?;
            } else {
                client.write_all(&subscribe).await?;
                let mut buffer = Vec::new();
                timeout(
                    Duration::from_secs(1),
                    read_required_response_frame(&mut client, &mut buffer, "subscription"),
                )
                .await??;
                client.write_all(&cancel[..2]).await?;
                assert!(timeout(Duration::from_millis(30), &mut server).await.is_err());
                client.write_all(&cancel[2..cancel.len() - 1]).await?;
                assert!(timeout(Duration::from_millis(30), &mut server).await.is_err());
                client.write_all(&cancel[cancel.len() - 1..]).await?;
            }
            assert_eq!(
                timeout(Duration::from_secs(1), server).await???,
                ConnectionOutcome::PeerClosed
            );
        }
        Ok(())
    }
}

#[tokio::test(flavor = "current_thread")]
async fn register_command_policies_replaces_project_snapshot_and_runs_prepare_exec()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-pump", "pump project", 1)?;
    store.insert_profile_if_absent("prof-1", "p-pump", "dev", false, 1)?;
    insert_snapshot_fixture_audit_key(&store, "p-pump")?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    unlock_profile_test_state(&state, "p-pump").await;
    {
        let mut cache = state.unlock_cache.lock().await;
        let entry = cache.lookup("p-pump").expect("entry");
        let key = entry.key_bytes().to_vec();
        cache.insert(
            "p-pump".to_owned(),
            crate::unlock_cache::UnlockEntry::new(
                key,
                crate::server::current_unix_nanos(),
                std::time::Duration::from_secs(60),
                crate::unlock_cache::UnlockMethod::Passphrase,
            )
            .with_audit_context(crate::unlock_cache::UnlockAuditContext {
                store_path: store_path.clone(),
                profile_id: None,
            }),
        );
    }

    let request = RequestEnvelope::new(
        "pump-1",
        AgentMethod::RegisterCommandPolicies,
        json!({
            "project_id": "p-pump",
            "store_path": store_path,
            "policies": [{
                "project_id": "p-pump",
                "name": "deploy",
                "command_kind": "argv",
                "command_preview": "pnpm deploy",
                "required_secrets": ["DATABASE_URL"],
                "optional_secrets": [],
                "allowed_secrets": ["DATABASE_URL"],
                "confirm": false,
                "require_user_verification": false,
                "require_agent": false,
                "allow_remote_docker": false,
                "ttl_seconds": 600,
                "env_mode": "minimal",
                "override_mode": "locket",
                "updated_at_unix_nanos": 100,
            }],
        }),
    );
    let response = dispatch(&request, &state).await;
    match response {
        ResponseEnvelope::Success(_) => {}
        ResponseEnvelope::Error(ref err) => {
            unreachable!("dispatch returned error: code={} message={}", err.error, err.message);
        }
    }

    let snapshot = state.command_policies.lock().await;
    let entry =
        snapshot.iter().find(|s| s.project_id == "p-pump" && s.name == "deploy").expect("snapshot");
    assert_eq!(entry.ttl_seconds, 600);

    drop(snapshot);
    let prepare_request = RequestEnvelope::new(
        "pe-1",
        AgentMethod::PrepareExec,
        json!({
            "project_id": "p-pump",
            "profile_id": "prof-1",
            "policy_name": "deploy",
            "binding": test_process_binding()
        }),
    );
    let ResponseEnvelope::Success(success) =
        dispatch_as_current_process(&prepare_request, &state).await
    else {
        unreachable!("PrepareExec for pumped policy must succeed");
    };
    let decoded: crate::prepare_exec::PrepareExecResponse =
        serde_json::from_value(success.payload)?;
    assert_eq!(decoded.allowed_env_names, vec!["DATABASE_URL"]);
    assert_eq!(decoded.command_kind, "argv");
    assert_eq!(decoded.ttl_seconds, 600);
    assert!(decoded.grant_id.starts_with("lk_grant_"));

    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn register_command_policies_requires_unlock() -> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-locked", "locked project", 1)?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    let request = RequestEnvelope::new(
        "pump-locked",
        AgentMethod::RegisterCommandPolicies,
        json!({
            "project_id": "p-locked",
            "store_path": store_path,
            "policies": [],
        }),
    );
    let ResponseEnvelope::Error(error) = dispatch(&request, &state).await else {
        return Err("locked vault must reject pump".into());
    };
    assert_eq!(error.error, "UnlockRequired");
    assert!(state.command_policies.lock().await.is_empty());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn policy_doctor_validates_candidate_references_without_values()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-doctor", "doctor project", 1)?;
    store.insert_profile_if_absent("prof-dev", "p-doctor", "dev", false, 1)?;
    store.connection().execute(
        "INSERT INTO secrets(
           id, project_id, profile_id, name, source, origin, required, current_version,
           state, created_at, updated_at
         )
         VALUES ('sec-db', 'p-doctor', 'prof-dev', 'DATABASE_URL', 'user-local',
                 'manual', 0, 1, 'active', 1, 1)",
        [],
    )?;
    store.connection().execute(
        "INSERT INTO secret_versions(secret_id, version, source, origin, state, created_at)
         VALUES ('sec-db', 1, 'user-local', 'manual', 'current', 1)",
        [],
    )?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    unlock_profile_test_state(&state, "p-doctor").await;

    let request = RequestEnvelope::new(
        "doctor-1",
        AgentMethod::PolicyDoctor,
        json!({
            "project_id": "p-doctor",
            "profile_id": "prof-dev",
            "store_path": store_path,
            "policy": {
                "project_id": "p-doctor",
                "name": "deploy",
                "command_kind": "argv",
                "command_preview": "echo lk://dev/DATABASE_URL",
                "required_secrets": ["DATABASE_URL", "API_KEY"],
                "optional_secrets": [],
                "allowed_secrets": ["DATABASE_URL", "API_KEY"],
                "confirm": false,
                "require_user_verification": false,
                "require_agent": true,
                "allow_remote_docker": false,
                "ttl_seconds": 600,
                "env_mode": "minimal",
                "override_mode": "locket",
                "updated_at_unix_nanos": 10,
            },
            "references": ["lk://dev/DATABASE_URL"],
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&request, &state).await else {
        return Err("PolicyDoctor must pass for active authorized reference".into());
    };
    assert_eq!(success.payload["status"], "pass");
    assert_eq!(success.payload["references_ok"], 1);
    assert_eq!(success.payload["references_failed"].as_array().map(Vec::len), Some(0));
    assert_eq!(success.payload["env_mode_resolve"], json!(["DATABASE_URL"]));
    assert_eq!(success.payload["env_mode_passthrough"], json!(["API_KEY"]));
    assert!(!success.payload.to_string().contains("postgres://"));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn policy_doctor_accepts_a_reference_served_by_a_shared_link()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-doctor-link", "doctor project", 1)?;
    store.insert_profile_if_absent("prof-dev", "p-doctor-link", "dev", false, 1)?;
    store.insert_project_if_absent("p-shared", "@shared", 1)?;
    store.insert_profile_if_absent("prof-shared", "p-shared", "default", false, 1)?;
    // No local row: the name resolves only through its `@shared` link.
    store.connection().execute_batch(
        "INSERT INTO secrets(
           id, project_id, profile_id, name, source, origin, required, current_version,
           state, created_at, updated_at
         )
         VALUES ('sec-shared', 'p-shared', 'prof-shared', 'GLOBAL_DB', 'user-local',
                 'manual', 0, 1, 'active', 1, 1);
         INSERT INTO secret_versions(secret_id, version, source, origin, state, created_at)
         VALUES ('sec-shared', 1, 'user-local', 'manual', 'current', 1);
         INSERT INTO secret_links(
           id, project_id, profile_id, local_name, target_project_id, target_profile_id,
           target_secret_id, created_at, updated_at
         )
         VALUES ('lk_link_doctor', 'p-doctor-link', 'prof-dev', 'DATABASE_URL', 'p-shared',
                 'prof-shared', 'sec-shared', 1, 1);",
    )?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    unlock_profile_test_state(&state, "p-doctor-link").await;
    let request = RequestEnvelope::new(
        "doctor-link",
        AgentMethod::PolicyDoctor,
        json!({
            "project_id": "p-doctor-link",
            "profile_id": "prof-dev",
            "store_path": store_path,
            "policy": {
                "project_id": "p-doctor-link",
                "name": "deploy",
                "command_kind": "argv",
                "command_preview": "echo lk://dev/DATABASE_URL",
                "required_secrets": ["DATABASE_URL"],
                "optional_secrets": [],
                "allowed_secrets": ["DATABASE_URL"],
                "confirm": false,
                "require_user_verification": false,
                "require_agent": true,
                "allow_remote_docker": false,
                "ttl_seconds": 600,
                "env_mode": "minimal",
                "override_mode": "locket",
                "updated_at_unix_nanos": 10,
            },
            "references": ["lk://dev/DATABASE_URL"],
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&request, &state).await else {
        return Err("PolicyDoctor must return a report".into());
    };
    assert_eq!(success.payload["status"], "pass", "{}", success.payload);
    assert_eq!(success.payload["references_ok"], 1);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn policy_doctor_reports_denied_and_missing_references()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-doctor-fail", "doctor project", 1)?;
    store.insert_profile_if_absent("prof-dev", "p-doctor-fail", "dev", false, 1)?;
    drop(store);

    let state = AgentSocketState::locked("test-version");

    let mut request = RequestEnvelope::new(
        "doctor-fail",
        AgentMethod::PolicyDoctor,
        json!({
            "project_id": "p-doctor-fail",
            "profile_id": "prof-dev",
            "store_path": store_path,
            "policy": {
                "project_id": "p-doctor-fail",
                "name": "deploy",
                "command_kind": "argv",
                "command_preview": "echo 'lk://dev/DATABASE_URL' lk://dev/API_KEY `lk://` lk://absent/DATABASE_URL",
                "required_secrets": ["DATABASE_URL"],
                "optional_secrets": [],
                "allowed_secrets": ["DATABASE_URL"],
                "confirm": false,
                "require_user_verification": false,
                "require_agent": true,
                "allow_remote_docker": false,
                "ttl_seconds": 600,
                "env_mode": "minimal",
                "override_mode": "locket",
                "updated_at_unix_nanos": 10,
            },
        }),
    );
    assert!(matches!(dispatch(&request, &state).await, ResponseEnvelope::Error(error)
        if error.error == "UnlockRequired"));
    unlock_profile_test_state(&state, "p-doctor-fail").await;
    let mut foreign = request.clone();
    foreign.payload["policy"]["project_id"] = json!("other-project");
    assert!(matches!(dispatch(&foreign, &state).await, ResponseEnvelope::Error(error)
        if error.error == "ProtocolError"));
    foreign = request.clone();
    foreign.payload["store_path"] = json!(directory.path().join("missing").join("other.db"));
    assert!(matches!(dispatch(&foreign, &state).await, ResponseEnvelope::Error(error)
        if error.error == "AccessDenied"));
    request.payload["policy"]["ttl_seconds"] = json!(u64::MAX);
    let ResponseEnvelope::Success(success) = dispatch(&request, &state).await else {
        return Err("PolicyDoctor must return a report for failed references".into());
    };
    assert_eq!(success.payload["status"], "fail");
    assert_eq!(
        success.payload["references_failed"],
        json!(["lk://dev/DATABASE_URL", "lk://dev/API_KEY", "lk://", "lk://absent/DATABASE_URL"])
    );
    assert_eq!(success.payload["ttl_seconds"], u32::MAX);
    assert_eq!(success.payload["env_mode_denied"], json!(["API_KEY"]));
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
#[allow(clippy::too_many_lines)] // Compare denied and committed publication against the same audit chain.
async fn register_command_policies_does_not_drop_other_projects()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::CommandPolicySnapshot;
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-a", "a", 1)?;
    insert_snapshot_fixture_audit_key(&store, "p-a")?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    state
        .set_command_policies_for_tests(vec![CommandPolicySnapshot {
            project_id: "p-b".to_owned(),
            name: "b-policy".to_owned(),
            command_kind: "argv".to_owned(),
            command_preview: "echo".to_owned(),
            required_secrets: vec![],
            optional_secrets: vec![],
            allowed_secrets: vec![],
            confirm: false,
            require_user_verification: false,
            require_agent: false,
            allow_remote_docker: false,
            ttl_seconds: 60,
            env_mode: "minimal".to_owned(),
            override_mode: "locket".to_owned(),
            updated_at_unix_nanos: 1,
        }])
        .await;
    {
        let mut cache = state.unlock_cache.lock().await;
        cache.insert(
            "p-a".to_owned(),
            crate::unlock_cache::UnlockEntry::new(
                vec![42_u8; 32],
                crate::server::current_unix_nanos(),
                std::time::Duration::from_secs(60),
                crate::unlock_cache::UnlockMethod::Passphrase,
            )
            .with_audit_context(crate::unlock_cache::UnlockAuditContext {
                store_path: store_path.clone(),
                profile_id: None,
            }),
        );
    }

    let request = RequestEnvelope::new(
        "pump-a",
        AgentMethod::RegisterCommandPolicies,
        json!({
            "project_id": "p-a",
            "store_path": store_path,
            "policies": [{
                "project_id": "p-a",
                "name": "a-policy",
                "command_kind": "argv",
                "command_preview": "echo a",
                "required_secrets": [],
                "optional_secrets": [],
                "allowed_secrets": [],
                "confirm": false,
                "require_user_verification": false,
                "require_agent": false,
                "allow_remote_docker": false,
                "ttl_seconds": 60,
                "env_mode": "minimal",
                "override_mode": "locket",
                "updated_at_unix_nanos": 2,
            }],
        }),
    );
    {
        let mut cache = state.unlock_cache.lock().await;
        let entry = cache.evict("p-a").ok_or("test unlock missing")?;
        cache.insert(
            "p-a".to_owned(),
            crate::UnlockEntry::new(
                vec![42; 31],
                crate::server::current_unix_nanos(),
                std::time::Duration::from_secs(60),
                crate::UnlockMethod::Passphrase,
            ),
        );
        drop(cache);
        assert!(matches!(dispatch(&request, &state).await, ResponseEnvelope::Error(error)
            if error.error == "CorruptDb" && error.message == "invalid cached key"));
        state.unlock_cache.lock().await.insert("p-a".to_owned(), entry);
    }
    let store = locket_store::Store::open(&store_path)?;
    let mut denied = request.clone();
    denied.payload["project_id"] = json!("locked-project");
    assert!(matches!(dispatch(&denied, &state).await, ResponseEnvelope::Error(error)
        if error.error == "UnlockRequired"));
    denied = request.clone();
    denied.payload["store_path"] = json!(directory.path().join("missing/other.db"));
    assert!(matches!(dispatch(&denied, &state).await, ResponseEnvelope::Error(error)
        if error.error == "CorruptDb" && error.message.contains("open")));
    let foreign_path = directory.path().join("empty.db");
    let mut foreign = locket_store::Store::open(&foreign_path)?;
    foreign.initialize_schema()?;
    denied.payload["store_path"] = json!(foreign_path);
    assert!(matches!(dispatch(&denied, &state).await, ResponseEnvelope::Error(error)
        if error.error == "CorruptDb" && error.message.contains("audit key")));

    store.connection().execute_batch(
        "CREATE TRIGGER deny_policy_audit BEFORE INSERT ON audit_log
         WHEN NEW.action = 'POLICY_UPDATE' BEGIN SELECT RAISE(ABORT, 'fixture denied'); END",
    )?;
    assert!(matches!(dispatch(&request, &state).await, ResponseEnvelope::Error(error)
        if error.error == "CorruptDb" && error.message.contains("append")));
    assert!(state.command_policies.lock().await.iter().all(|policy| policy.project_id != "p-a"));
    assert_eq!(store.list_recent_audit_actions("p-a", 5)?, Vec::<String>::new());
    store.connection().execute_batch("DROP TRIGGER deny_policy_audit")?;
    assert!(matches!(dispatch(&request, &state).await, ResponseEnvelope::Success(_)));

    let snapshot_counts = {
        let snapshots = state.command_policies.lock().await;
        [
            snapshots.iter().filter(|s| s.project_id == "p-a").count(),
            snapshots.iter().filter(|s| s.project_id == "p-b").count(),
        ]
    };
    assert_eq!(snapshot_counts, [1, 1]);
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn register_client_inserts_record_and_appends_audit() -> Result<(), Box<dyn std::error::Error>>
{
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-clients", "clients project", 1)?;
    insert_snapshot_fixture_audit_key(&store, "p-clients")?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    unlock_profile_test_state(&state, "p-clients").await;

    let public_key = [7_u8; 32];
    let request = RequestEnvelope::new(
        "rc-1",
        AgentMethod::RegisterClient,
        json!({
            "project_id": "p-clients",
            "store_path": store_path,
            "name": "ci",
            "public_key": public_key.to_vec(),
            "storage": "external",
            "allowed_actions": ["run-policy"],
            "allowed_policies": ["deploy"],
            "created_by_locket": false,
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&request, &state).await else {
        return Err("RegisterClient should succeed".into());
    };
    let client_id = success.payload["client_id"].as_str().expect("client_id").to_owned();
    let fingerprint = success.payload["fingerprint"].as_str().expect("fingerprint").to_owned();
    assert!(client_id.starts_with("lk_client_"));
    assert_ne!(fingerprint, "");

    let store = locket_store::Store::open(&store_path)?;
    let row = store.get_automation_client("p-clients", &client_id)?.expect("client row written");
    assert_eq!(row.name, "ci");
    assert_eq!(row.public_key, public_key.to_vec());
    assert_eq!(row.allowed_actions, vec!["run-policy".to_owned()]);
    assert_eq!(row.allowed_policies, vec!["deploy".to_owned()]);
    assert!(row.revoked_at.is_none());

    let audit_rows = store.connection().query_row::<i64, _, _>(
        "SELECT COUNT(*) FROM audit_log WHERE project_id = 'p-clients' AND action = 'CLIENT_ADD'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(audit_rows, 1, "CLIENT_ADD audit row should be appended");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn register_client_requires_unlock() -> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-locked-clients", "locked", 1)?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    let public_key = [1_u8; 32].to_vec();
    let request = RequestEnvelope::new(
        "rc-locked",
        AgentMethod::RegisterClient,
        json!({
            "project_id": "p-locked-clients",
            "store_path": store_path,
            "name": "ci",
            "public_key": public_key,
            "storage": "external",
            "allowed_actions": ["run-policy"],
            "allowed_policies": ["deploy"],
        }),
    );
    let ResponseEnvelope::Error(error) = dispatch(&request, &state).await else {
        return Err("locked vault must reject RegisterClient".into());
    };
    assert_eq!(error.error, "UnlockRequired");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn register_client_rejects_invalid_metadata() -> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-bad-clients", "bad", 1)?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    unlock_profile_test_state(&state, "p-bad-clients").await;

    let public_key = [1_u8; 32].to_vec();
    let request = RequestEnvelope::new(
        "rc-bad",
        AgentMethod::RegisterClient,
        json!({
            "project_id": "p-bad-clients",
            "store_path": store_path,
            "name": "ci",
            "public_key": public_key,
            "storage": "external",
            "allowed_actions": ["run-policy"],
            "allowed_policies": ["deploy"],
        }),
    );
    let canary = "client-request-metadata-canary";
    for (field, invalid, message) in [
        ("name", json!(" "), "client name cannot be empty"),
        ("name", json!("BadName"), "client name must match ^[a-z][a-z0-9_-]{0,63}$"),
        ("allowed_actions", json!([]), "at least one allowed_action is required"),
        ("allowed_actions", json!(["reveal", canary]), "unsupported automation-client action"),
        ("allowed_policies", json!([]), "at least one allowed_policy is required"),
        ("allowed_policies", json!(["*"]), "wildcard or empty client policies are not supported"),
        ("storage", json!(canary), "unsupported automation client private-key storage"),
    ] {
        let mut invalid_request = request.clone();
        invalid_request.payload[field] = invalid;
        assert!(matches!(dispatch(&invalid_request, &state).await,
            ResponseEnvelope::Error(error)
                if error.error == "MetadataInvalid" && error.message == message));
    }
    let store = locket_store::Store::open(&store_path)?;
    assert_eq!(store.list_recent_audit_actions("p-bad-clients", 10)?, Vec::<String>::new());
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_client_marks_row_and_appends_audit() -> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-rev", "revoke project", 1)?;
    insert_snapshot_fixture_audit_key(&store, "p-rev")?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    unlock_profile_test_state(&state, "p-rev").await;

    let public_key = [9_u8; 32].to_vec();
    let register = RequestEnvelope::new(
        "reg",
        AgentMethod::RegisterClient,
        json!({
            "project_id": "p-rev",
            "store_path": store_path,
            "name": "ci",
            "public_key": public_key,
            "storage": "external",
            "allowed_actions": ["run-policy"],
            "allowed_policies": ["deploy"],
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&register, &state).await else {
        return Err("RegisterClient should succeed".into());
    };
    let client_id = success.payload["client_id"].as_str().expect("client_id").to_owned();

    let revoke = RequestEnvelope::new(
        "rev",
        AgentMethod::RevokeClient,
        json!({
            "project_id": "p-rev",
            "store_path": store_path,
            "client": client_id.clone(),
        }),
    );
    let canary = "client-selector-secret-canary";
    let mut unknown = revoke.clone();
    unknown.payload["client"] = json!(canary);
    assert!(matches!(dispatch(&unknown, &state).await, ResponseEnvelope::Error(error)
        if error.error == "PolicyNotFound" && !error.message.contains(canary)));

    let db = locket_store::Store::open(&store_path)?;
    db.connection().execute_batch(
        "CREATE TRIGGER deny_client_revoke_audit BEFORE INSERT ON audit_log
         WHEN NEW.action = 'CLIENT_REVOKE' BEGIN SELECT RAISE(ABORT, 'fixture denied'); END",
    )?;
    assert!(matches!(dispatch(&revoke, &state).await, ResponseEnvelope::Error(error)
        if error.error == "CorruptDb"));
    assert!(
        db.get_automation_client("p-rev", &client_id)?
            .ok_or("client missing")?
            .revoked_at
            .is_none()
    );
    db.connection().execute_batch("DROP TRIGGER deny_client_revoke_audit")?;
    let ResponseEnvelope::Success(success) = dispatch(&revoke, &state).await else {
        return Err("RevokeClient should succeed".into());
    };
    assert_eq!(success.payload["client_id"], serde_json::Value::String(client_id.clone()));
    assert_eq!(success.payload["newly_revoked"], serde_json::Value::Bool(true));

    let store = locket_store::Store::open(&store_path)?;
    let row = store.get_automation_client("p-rev", &client_id)?.expect("client row");
    assert!(row.revoked_at.is_some(), "client must be marked revoked");

    let audit_rows = store.connection().query_row::<i64, _, _>(
        "SELECT COUNT(*) FROM audit_log WHERE project_id = 'p-rev' AND action = 'CLIENT_REVOKE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(audit_rows, 1, "CLIENT_REVOKE audit row should be appended");

    // Idempotent re-revocation: second call returns newly_revoked=false and
    // does not append an additional audit row.
    let second = RequestEnvelope::new(
        "rev2",
        AgentMethod::RevokeClient,
        json!({
            "project_id": "p-rev",
            "store_path": store_path,
            "client": client_id,
        }),
    );
    let ResponseEnvelope::Success(success) = dispatch(&second, &state).await else {
        return Err("second RevokeClient should still succeed".into());
    };
    assert_eq!(success.payload["newly_revoked"], serde_json::Value::Bool(false));
    let audit_rows_after = store.connection().query_row::<i64, _, _>(
        "SELECT COUNT(*) FROM audit_log WHERE project_id = 'p-rev' AND action = 'CLIENT_REVOKE'",
        [],
        |row| row.get(0),
    )?;
    assert_eq!(audit_rows_after, 1, "CLIENT_REVOKE audit row stays at one");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn revoke_client_returns_policy_not_found_for_unknown_client()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p-missing", "missing", 1)?;
    insert_snapshot_fixture_audit_key(&store, "p-missing")?;
    drop(store);

    let state = AgentSocketState::locked("test-version");
    unlock_profile_test_state(&state, "p-missing").await;

    let request = RequestEnvelope::new(
        "rev-missing",
        AgentMethod::RevokeClient,
        json!({
            "project_id": "p-missing",
            "store_path": store_path,
            "client": "lk_client_does_not_exist",
        }),
    );
    let ResponseEnvelope::Error(error) = dispatch(&request, &state).await else {
        return Err("missing client must surface PolicyNotFound".into());
    };
    assert_eq!(error.error, "PolicyNotFound");
    Ok(())
}

#[tokio::test(flavor = "current_thread")]
async fn desktop_mutations_require_grants_before_reading_any_input() {
    for kind in ["ImportDotenv", "ApplyPolicy", "ApproveCommandPolicies"] {
        let state = crate::AgentSocketState::locked("test");
        let request = crate::RequestEnvelope {
            v: crate::PROTOCOL_VERSION,
            id: "mutation".into(),
            kind: kind.into(),
            payload: serde_json::json!({
                "store_path": "/unreadable/store.db", "project_root": "/unreadable/root",
                "project_id": "project", "profile_id": "profile", "env_path": "/unreadable/env",
                "overwrite": false, "literal": false, "mode": "delete", "original_name": "dev",
                "operation": "refresh", "policies": [{"name": "dev", "source_digest": "0"}],
                "policy": {"project_id":"project","name":"dev","command_kind":"argv","command_preview":"node","required_secrets":[],"optional_secrets":[],"allowed_secrets":[],"confirm":false,"require_user_verification":false,"require_agent":false,"allow_remote_docker":false,"ttl_seconds":30,"env_mode":"minimal","override_mode":"locket","updated_at_unix_nanos":0}
            }),
            client_version: None,
        };
        let crate::ResponseEnvelope::Error(error) = crate::dispatch(&request, &state).await else {
            panic!("expected denial")
        };
        assert_eq!(error.error, "GrantRequired", "{kind}");
    }
}

fn insert_snapshot_fixture_audit_key(
    store: &locket_store::Store,
    project: &str,
) -> Result<(), Box<dyn std::error::Error>> {
    insert_wrapped_audit_key(store, project, &[42; 32], &[11; 32])
}

pub fn insert_wrapped_audit_key(
    store: &locket_store::Store,
    project: &str,
    master_key: &locket_crypto::KeyBytes,
    audit_key: &locket_crypto::KeyBytes,
) -> Result<(), Box<dyn std::error::Error>> {
    use locket_crypto::{
        HkdfWrapInfo, KeyPurpose, KeyWrapAad, KeyWrapPurpose, derive_wrapping_key_v1,
        key_wrap_aad_v1, wrap_key_material_v1,
    };
    let id = format!("lk_key_snapshot_{project}");
    let purpose = KeyPurpose::Audit;
    let wrapping = derive_wrapping_key_v1(master_key, &HkdfWrapInfo::new(project, None, purpose))?;
    let aad =
        key_wrap_aad_v1(&KeyWrapAad::new(project, &id, None, 0, KeyWrapPurpose::from(purpose)))?;
    let wrapped = wrap_key_material_v1(&wrapping, audit_key, &aad)?;
    store.insert_key(&locket_store::KeyRecord {
        id,
        project_id: project.into(),
        profile_id: None,
        purpose: purpose.as_str().into(),
        wrapped_material: wrapped.ciphertext,
        nonce: wrapped.nonce,
        created_at: 1,
    })?;
    Ok(())
}

#[test]
fn pending_profile_reconcile_is_a_registered_typed_method() -> Result<(), Box<dyn std::error::Error>>
{
    let request: crate::RequestEnvelope = serde_json::from_value(
        serde_json::json!({"v":1,"id":"reconcile","kind":"TeamSyncReconcile","payload":{"project_id":"project","incoming_profile_id":"incoming","action":{"kind":"rename_profile","local_profile_id":"local","new_name":"local-preserved"}}}),
    )?;
    assert_eq!(request.method()?.as_str(), "TeamSyncReconcile");
    Ok(())
}

struct AgentAuditFixture {
    _directory: tempfile::TempDir,
    config_path: std::path::PathBuf,
    store_path: std::path::PathBuf,
    state: crate::server::AgentSocketState,
}

impl AgentAuditFixture {
    const PROJECT: &str = "lk_proj_auth";
    const AUDIT_KEY: locket_crypto::KeyBytes = [11; 32];

    async fn unlocked() -> Result<Self, Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let config_path = directory.path().join("locket.toml");
        let store_path = directory.path().join("store.db");
        seed_profile_test_store(&store_path, Self::PROJECT)?;
        write_profile_test_config(&config_path, Self::PROJECT, "dev")?;
        let state = crate::server::AgentSocketState::locked("audit-test");
        state.seed_master_key(Self::PROJECT, &[42; 32])?;
        let fixture = Self { _directory: directory, config_path, store_path, state };
        fixture
            .success(
                AgentMethod::Unlock,
                json!({
                    "ttl_seconds": 60,
                    "audit": {"store_path": fixture.store_path, "profile_id": "lk_prof_dev"},
                }),
            )
            .await;
        install_automation_test_policy(&fixture.state).await;
        Ok(fixture)
    }

    fn request(&self, method: AgentMethod, mut payload: serde_json::Value) -> RequestEnvelope {
        payload["project_id"] = json!(Self::PROJECT);
        payload["store_path"] = json!(self.store_path);
        RequestEnvelope::new(method.as_str(), method, payload)
    }

    async fn success(&self, method: AgentMethod, payload: serde_json::Value) -> serde_json::Value {
        match crate::dispatch(&self.request(method, payload), &self.state).await {
            ResponseEnvelope::Success(response) => response.payload,
            ResponseEnvelope::Error(error) => panic!("{} failed: {error:?}", method.as_str()),
        }
    }

    fn client_payload() -> serde_json::Value {
        json!({
            "name": "ci",
            "storage": "external",
            "public_key": automation_signing_key().verifying_key().to_bytes(),
            "allowed_actions": ["run-policy"],
            "allowed_policies": ["deploy"],
        })
    }

    async fn signed_grant(
        &self,
        client_id: &str,
    ) -> Result<RequestEnvelope, Box<dyn std::error::Error>> {
        let mut grant = automation_grant_request(&self.store_path, "RunPolicy");
        grant.payload["profile_id"] = json!("lk_prof_staging");
        sign_automation_request_for_client(&self.state, grant, client_id).await
    }

    fn profile_change(&self) -> serde_json::Value {
        json!({"config_path": self.config_path, "profile_name": "staging"})
    }

    fn config_change(&self) -> serde_json::Value {
        json!({
            "config_path": self.config_path,
            "profile_name": "staging",
            "changes": {"privacy_redact_names": true, "dangerous_profile": true},
        })
    }

    fn ide_session() -> serde_json::Value {
        json!({"session_id": "ide-test", "profile_id": "lk_prof_staging", "env_names": ["API_KEY"]})
    }
}

#[tokio::test]
async fn lock_evicts_registered_ide_sessions() -> Result<(), Box<dyn std::error::Error>> {
    for source in ["project", "all", "sleep"] {
        let fixture = AgentAuditFixture::unlocked().await?;
        fixture.success(AgentMethod::RegisterIdeEnvSession, AgentAuditFixture::ide_session()).await;
        let lookup = json!({"session_id": "ide-test"});
        fixture.success(AgentMethod::IdeEnvSession, lookup.clone()).await;
        fixture.state.ide_env_sessions.lock().await.insert(
            "other-session".to_owned(),
            crate::IdeEnvSessionEntry {
                project_id: "other-project".to_owned(),
                env_names: Vec::new(),
                expires_at_unix_nanos: i128::MAX,
            },
        );
        match source {
            "sleep" => {
                fixture
                    .state
                    .lock_for_native_session_event(
                        crate::session_lock::SessionLockSource::SystemSleep,
                        true,
                        crate::server::current_unix_nanos(),
                    )
                    .await?;
            }
            "project" => {
                fixture.success(AgentMethod::Lock, json!({})).await;
            }
            _ => {
                let lock =
                    RequestEnvelope::new("lock-all", AgentMethod::Lock, serde_json::Value::Null);
                assert!(matches!(
                    crate::dispatch(&lock, &fixture.state).await,
                    ResponseEnvelope::Success(_)
                ));
            }
        }
        assert_eq!(fixture.state.ide_env_sessions.lock().await.is_empty(), source != "project");
        let response =
            crate::dispatch(&fixture.request(AgentMethod::IdeEnvSession, lookup), &fixture.state)
                .await;
        assert!(
            matches!(response, ResponseEnvelope::Error(error) if error.error == "IdeEnvSessionUnavailable")
        );
    }
    Ok(())
}

#[tokio::test]
async fn unlock_and_grant_reject_invalid_ttls() -> Result<(), Box<dyn std::error::Error>> {
    let state = crate::server::AgentSocketState::locked("ttl-test");
    state.seed_master_key("ttl-project", &[42; 32])?;
    for (method, invalid, maximum) in
        [(AgentMethod::Unlock, 86_401, 86_400), (AgentMethod::RequestGrant, 3_601, 3_600)]
    {
        for ttl in [0, invalid, u64::MAX, maximum] {
            let request = RequestEnvelope::new(
                method.as_str(),
                method,
                json!({
                    "project_id": "ttl-project",
                    "profile_id": "ttl-profile",
                    "action": "Reveal",
                    "binding": test_process_binding(),
                    "ttl_seconds": ttl,
                }),
            );
            let response = dispatch_as_current_process(&request, &state).await;
            if ttl == maximum {
                assert!(matches!(response, ResponseEnvelope::Success(_)), "{response:?}");
            } else {
                assert!(
                    matches!(response, ResponseEnvelope::Error(error) if error.error == "MetadataInvalid")
                );
            }
        }
    }
    let desktop = RequestEnvelope::new(
        "single-use-desktop",
        AgentMethod::RequestGrant,
        json!({"project_id":"ttl-project", "profile_id":"ttl-profile", "action":"CreateProfile",
            "binding": test_process_binding(), "ttl_seconds":3600}),
    );
    assert!(
        matches!(dispatch_as_current_process(&desktop, &state).await, ResponseEnvelope::Success(success)
        if success.payload["ttl_seconds"] == 30)
    );
    let document = locket_core::PolicyDocument::from_toml_str(
        "schema_version = 1\n[commands.deploy]\nargv = ['deploy']\n",
    )?;
    let mut snapshot =
        crate::CommandPolicySnapshot::from_policy("ttl-project", &document.commands["deploy"], 1);
    snapshot.ttl_seconds = 3601;
    state.set_command_policies_for_tests(vec![snapshot]).await;
    let mut run = desktop;
    run.payload["action"] = json!("RunPolicy");
    run.payload["policy_name"] = json!("deploy");
    let prior_grants = state.grants.lock().await.len();
    assert!(
        matches!(dispatch_as_current_process(&run, &state).await, ResponseEnvelope::Error(error)
        if error.error == "MetadataInvalid" && error.message.contains("policy grant TTL"))
    );
    assert_eq!(state.grants.lock().await.len(), prior_grants);
    Ok(())
}

#[tokio::test]
async fn audit_rpcs_share_the_wrapped_project_audit_key() -> Result<(), Box<dyn std::error::Error>>
{
    let fixture = AgentAuditFixture::unlocked().await?;
    fixture.success(AgentMethod::SetActiveProfile, fixture.profile_change()).await;
    fixture.success(AgentMethod::WriteConfig, fixture.config_change()).await;
    let client: crate::RegisterClientResponse = serde_json::from_value(
        fixture.success(AgentMethod::RegisterClient, AgentAuditFixture::client_payload()).await,
    )?;
    let signed_grant = fixture.signed_grant(&client.client_id).await?;
    assert!(matches!(
        dispatch_as_current_process(&signed_grant, &fixture.state).await,
        ResponseEnvelope::Success(_)
    ));
    fixture.success(AgentMethod::RevokeClient, json!({"client": client.client_id})).await;
    fixture.success(AgentMethod::RegisterIdeEnvSession, AgentAuditFixture::ide_session()).await;

    let verified: VerifyAuditResponse =
        serde_json::from_value(fixture.success(AgentMethod::VerifyAudit, json!({})).await)?;
    let listed: ListAuditResponse =
        serde_json::from_value(fixture.success(AgentMethod::ListAudit, json!({})).await)?;
    let expected = [
        "UNLOCK",
        "PROFILE_CHANGE",
        "CONFIG_UPDATE",
        "PROFILE_CHANGE",
        "CLIENT_ADD",
        "CLIENT_AUTH",
        "CLIENT_REVOKE",
        "AGENT_GRANT",
    ];
    assert_eq!(listed.rows.iter().map(|row| row.action.as_str()).collect::<Vec<_>>(), expected);
    assert_eq!((verified.hmac_ok, verified.rows_verified), (Some(true), 8));
    assert_eq!((listed.chain_status.hmac_ok, listed.chain_status.rows_verified), (Some(true), 8));
    let mut store = locket_store::Store::open(&fixture.store_path)?;
    assert_eq!(
        store.verify_audit_chain_and_append(
            AgentAuditFixture::PROJECT,
            &AgentAuditFixture::AUDIT_KEY,
            auth_now_i64(),
        )?,
        8,
    );
    let chain = store
        .verify_audit_chain_read_only(AgentAuditFixture::PROJECT, &AgentAuditFixture::AUDIT_KEY)?;
    assert_eq!((chain.hmac_ok, chain.rows_verified), (true, 9));
    Ok(())
}

#[tokio::test]
async fn audit_rpcs_fail_closed_with_missing_or_invalid_project_audit_key()
-> Result<(), Box<dyn std::error::Error>> {
    let fixture = AgentAuditFixture::unlocked().await?;
    let client: crate::RegisterClientResponse = serde_json::from_value(
        fixture.success(AgentMethod::RegisterClient, AgentAuditFixture::client_payload()).await,
    )?;
    let store = locket_store::Store::open(&fixture.store_path)?;
    let original_config = std::fs::read(&fixture.config_path)?;
    for (sql, reason) in [
        (
            "UPDATE keys SET wrapped_material = zeroblob(length(wrapped_material))",
            "authentication failed",
        ),
        ("DELETE FROM keys", "is missing"),
    ] {
        store.connection().execute(sql, [])?;
        let mut new_client = AgentAuditFixture::client_payload();
        new_client["name"] = json!("other-ci");
        for request in [
            fixture.request(AgentMethod::VerifyAudit, json!({})),
            fixture.request(AgentMethod::ListAudit, json!({})),
            fixture.request(AgentMethod::SetActiveProfile, fixture.profile_change()),
            fixture.request(AgentMethod::WriteConfig, fixture.config_change()),
            fixture.request(AgentMethod::RegisterClient, new_client),
            fixture.request(AgentMethod::RevokeClient, json!({"client": client.client_id})),
            fixture.request(AgentMethod::RegisterIdeEnvSession, AgentAuditFixture::ide_session()),
            fixture.signed_grant(&client.client_id).await?,
            {
                let mut denied = fixture.signed_grant(&client.client_id).await?;
                denied.payload["auth"]["signature"] = json!("invalid");
                denied
            },
        ] {
            let ResponseEnvelope::Error(error) = crate::dispatch(&request, &fixture.state).await
            else {
                panic!("{} succeeded without an audit key", request.kind);
            };
            assert_eq!(error.error, "AuditIntegrityFailed", "{}", request.kind);
            assert!(error.message.contains(reason), "{}", error.message);
        }
    }
    assert_eq!(std::fs::read(&fixture.config_path)?, original_config);
    assert!(fixture.state.ide_env_sessions.lock().await.is_empty());
    assert!(fixture.state.grants.lock().await.is_empty());
    let (clients, revoked_at, last_used_at, nonces, audit_rows): (i64, Option<i64>, Option<i64>, i64, i64) =
        store.connection().query_row(
            "SELECT (SELECT COUNT(*) FROM automation_clients), revoked_at, last_used_at,
                    (SELECT COUNT(*) FROM automation_client_nonces), (SELECT COUNT(*) FROM audit_log)
             FROM automation_clients WHERE id = ?1",
            [&client.client_id],
            |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?, row.get(4)?)),
        )?;
    assert_eq!((clients, revoked_at, last_used_at, nonces, audit_rows), (1, None, None, 0, 2));
    let staging = store
        .get_profile_by_name(AgentAuditFixture::PROJECT, "staging")?
        .ok_or("missing staging fixture")?;
    assert!(!staging.dangerous);
    Ok(())
}

#[tokio::test]
async fn automation_auth_audits_an_invalid_signature() -> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let store = seed_automation_client_store(
        &store_path,
        automation_signing_key().verifying_key().as_bytes(),
    )?;
    let state = crate::server::AgentSocketState::locked("auth-test");
    unlock_auth_project(&state).await;
    let mut request =
        sign_automation_request(&state, automation_grant_request(&store_path, "RunPolicy")).await?;
    request.payload["auth"]["signature"] = json!(data_encoding::BASE64URL_NOPAD.encode(&[0; 64]));

    let ResponseEnvelope::Error(error) = crate::dispatch(&request, &state).await else {
        panic!("invalid signature authenticated");
    };
    assert_eq!(error.error, "AutomationClientNotTrusted");
    assert_no_successful_automation_auth(&store)?;
    assert!(state.grants.lock().await.is_empty());
    let metadata: String = store.connection().query_row(
        "SELECT metadata_json FROM audit_log WHERE action = 'CLIENT_AUTH' AND status = 'DENIED'",
        [],
        |row| row.get(0),
    )?;
    let metadata: serde_json::Value = serde_json::from_str(&metadata)?;
    assert_eq!(metadata["failure_reason"], "invalid_signature");
    assert!(
        store.verify_audit_chain_read_only("lk_proj_auth", &AgentAuditFixture::AUDIT_KEY)?.hmac_ok
    );
    Ok(())
}

#[tokio::test]
async fn automation_auth_reports_audit_storage_error_without_misclassifying_replay()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let store = seed_automation_client_store(
        &store_path,
        automation_signing_key().verifying_key().as_bytes(),
    )?;
    let state = crate::server::AgentSocketState::locked("auth-test");
    unlock_auth_project(&state).await;
    let first_request =
        sign_automation_request(&state, automation_grant_request(&store_path, "RunPolicy")).await?;
    assert!(matches!(
        dispatch_as_current_process(&first_request, &state).await,
        ResponseEnvelope::Success(_)
    ));
    let first_used = store
        .get_automation_client("lk_proj_auth", "lk_client_auth")?
        .ok_or("missing client fixture")?
        .last_used_at;
    store.connection().execute(
        "CREATE UNIQUE INDEX one_auth_audit ON audit_log(action) WHERE action = 'CLIENT_AUTH'",
        [],
    )?;

    let second_request =
        sign_automation_request(&state, automation_grant_request(&store_path, "RunPolicy")).await?;
    let ResponseEnvelope::Error(error) = crate::dispatch(&second_request, &state).await else {
        panic!("authentication succeeded despite failed audit write");
    };
    assert_eq!(error.error, "CorruptDb");
    assert_eq!(state.grants.lock().await.len(), 1);
    let (nonce_count, last_used_at): (i64, Option<i64>) = store.connection().query_row(
        "SELECT (SELECT COUNT(*) FROM automation_client_nonces), last_used_at
         FROM automation_clients WHERE id = 'lk_client_auth'",
        [],
        |row| Ok((row.get(0)?, row.get(1)?)),
    )?;
    assert_eq!((nonce_count, last_used_at), (1, first_used));
    Ok(())
}

#[tokio::test]
async fn policy_doctor_respects_source_precedence_and_deprecation_grace()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let project_id = "p-doctor-precedence";
    let mut store = locket_store::Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent(project_id, "doctor project", 1)?;
    store.insert_profile_if_absent("prof-dev", project_id, "dev", false, 1)?;
    for (id, name, source, version, state, grace_until) in [
        ("machine", "SOURCE_KEY", "machine-local", 2, "current", None),
        ("team", "SOURCE_KEY", "team-managed", 1, "current", None),
        ("user-first", "USER_KEY", "user-local", 2, "current", None),
        ("team-second", "USER_KEY", "team-managed", 1, "current", None),
        ("expired", "EXPIRED_KEY", "user-local", 1, "deprecated", Some(1)),
        ("graced", "GRACED_KEY", "user-local", 1, "deprecated", Some(i64::MAX)),
    ] {
        store.connection().execute(
            "INSERT INTO secrets(
               id, project_id, profile_id, name, source, origin, required, current_version,
               state, created_at, updated_at
             ) VALUES (?1, ?2, 'prof-dev', ?3, ?4, 'manual', 0, ?5, 'active', 1, 1)",
            (id, project_id, name, source, version),
        )?;
        store.connection().execute(
            "INSERT INTO secret_versions(secret_id, version, source, origin, state, created_at, grace_until)
             VALUES (?1, ?2, ?3, 'manual', ?4, 1, ?5)",
            (id, version, source, state, grace_until),
        )?;
    }
    let state = crate::server::AgentSocketState::locked("doctor-test");
    unlock_profile_test_state(&state, project_id).await;
    let failures = [
        "lk://dev/SOURCE_KEY@v1",
        "lk://dev/USER_KEY@v1",
        "lk://dev/EXPIRED_KEY@v1",
        "lk://dev/GRACED_KEY",
    ];
    let references = failures
        .into_iter()
        .chain([
            "lk://dev/SOURCE_KEY",
            "lk://dev/SOURCE_KEY@v1?source=team-managed",
            "lk://dev/USER_KEY@v2",
            "lk://dev/GRACED_KEY@v1",
        ])
        .collect::<Vec<_>>();
    let request = RequestEnvelope::new(
        "doctor-precedence",
        AgentMethod::PolicyDoctor,
        json!({
            "project_id": project_id,
            "profile_id": "prof-dev",
            "store_path": store_path,
            "policy": {
                "project_id": project_id,
                "name": "deploy",
                "command_kind": "argv",
                "command_preview": "deploy",
                "required_secrets": [],
                "optional_secrets": [],
                "allowed_secrets": ["SOURCE_KEY", "USER_KEY", "EXPIRED_KEY", "GRACED_KEY"],
                "confirm": false,
                "require_user_verification": false,
                "require_agent": true,
                "allow_remote_docker": false,
                "ttl_seconds": 60,
                "env_mode": "minimal",
                "override_mode": "locket",
                "updated_at_unix_nanos": 1,
            },
            "references": references,
        }),
    );
    let ResponseEnvelope::Success(success) = crate::dispatch(&request, &state).await else {
        return Err("PolicyDoctor did not return a report".into());
    };
    let report: crate::PolicyDoctorResponse = serde_json::from_value(success.payload)?;
    assert_eq!(report.status, "fail");
    assert_eq!(report.references_failed, failures);
    assert_eq!(report.references_ok, 4);
    Ok(())
}

#[tokio::test]
async fn invalid_request_payloads_produce_typed_redacted_errors() {
    use crate::server::{AgentSocketState, dispatch};

    let state = AgentSocketState::locked("dispatch test");
    let canary = "unexpected-private-input-f615";
    for (method, payload) in [
        (AgentMethod::Status, json!({"project_id": canary.len()})),
        (AgentMethod::Lock, json!(canary)),
        (AgentMethod::Shutdown, json!(canary)),
        (AgentMethod::Unlock, json!(canary)),
        (AgentMethod::UnlockBatch, json!(canary)),
        (AgentMethod::RequestGrant, json!(canary)),
        (AgentMethod::ExpireGrant, json!(canary)),
        (AgentMethod::RevokeGrant, json!(canary)),
        (AgentMethod::RegisterCommandPolicies, json!(canary)),
        (AgentMethod::PolicyDoctor, json!(canary)),
        (AgentMethod::ListPolicies, json!(canary)),
        (AgentMethod::ListRuntimeSessions, json!(canary)),
        (AgentMethod::ListDeviceMembers, json!(canary)),
        (AgentMethod::ListSecrets, json!(canary)),
        (AgentMethod::ListVersions, json!(canary)),
        (AgentMethod::ListAudit, json!(canary)),
        (AgentMethod::VerifyAudit, json!(canary)),
        (AgentMethod::ListProjects, json!(canary)),
        (AgentMethod::DiscoverSecrets, json!(canary)),
        (AgentMethod::ReadConfig, json!(canary)),
        (AgentMethod::WriteConfig, json!(canary)),
        (AgentMethod::SetActiveProfile, json!(canary)),
        (AgentMethod::RegisterClient, json!(canary)),
        (AgentMethod::RevokeClient, json!(canary)),
        (AgentMethod::CreateProfile, json!(canary)),
        (AgentMethod::DeleteSecret, json!(canary)),
        (AgentMethod::CopySecretToShared, json!(canary)),
    ] {
        let expected = match method {
            AgentMethod::CreateProfile
            | AgentMethod::DeleteSecret
            | AgentMethod::CopySecretToShared => "MetadataInvalid",
            _ => "ProtocolError",
        };
        let request = RequestEnvelope::new("bad-payload", method, payload);
        let response = dispatch(&request, &state).await;
        assert!(
            matches!(&response, ResponseEnvelope::Error(error)
            if error.id == request.id && error.error == expected
            && !error.message.contains(canary)),
            "{method:?}: {response:?}"
        );
    }
}

#[tokio::test]
async fn metadata_rpcs_enforce_vault_identity_and_report_corrupt_metadata()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::server::{AgentSocketState, dispatch};
    use locket_store::Store;

    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let mut store = Store::open(&store_path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("metadata-project", "Synthetic vault", 1)?;
    store.insert_profile_if_absent("metadata-profile", "metadata-project", "dev", false, 1)?;
    store.connection().execute_batch(
        "INSERT INTO secrets(id,project_id,profile_id,name,source,origin,required,current_version,state,created_at,updated_at)
         VALUES ('metadata-token','metadata-project','metadata-profile','ACTUAL_TOKEN','user-local','manual',0,1,'active',1,1);
         INSERT INTO secret_versions(secret_id,version,source,origin,state,created_at)
         VALUES ('metadata-token',1,'user-local','manual','current',1);",
    )?;
    let state =
        AgentSocketState::locked("metadata test").with_canonical_store_path(store_path.clone());
    let alternate = directory.path().join("alternate.db");
    let mut alternate_db = Store::open(&alternate)?;
    alternate_db.initialize_schema()?;
    let payload = json!({
        "store_path": store_path, "project_id": "metadata-project", "profile_id": "metadata-profile",
        "now_unix_nanos": 100, "redact_names": true
    });
    for method in [
        AgentMethod::ListVersions,
        AgentMethod::ListSecrets,
        AgentMethod::ListDeviceMembers,
        AgentMethod::ListProjects,
        AgentMethod::DiscoverSecrets,
    ] {
        let mut foreign = payload.clone();
        foreign["store_path"] = json!(alternate);
        let request = RequestEnvelope::new("foreign", method, foreign);
        assert!(matches!(dispatch(&request, &state).await, ResponseEnvelope::Error(error)
            if error.error == "AccessDenied"));
    }

    let mut no_project = payload.clone();
    no_project["project"] = json!("private-not-a-project");
    let missing = RequestEnvelope::new("missing", AgentMethod::DiscoverSecrets, no_project);
    assert!(matches!(dispatch(&missing, &state).await, ResponseEnvelope::Error(error)
        if error.error == "ProjectNotFound" && !error.message.contains("private-not-a-project")));
    store.insert_project_if_absent("other-metadata", "Synthetic vault", 1)?;
    let mut duplicate = payload.clone();
    duplicate["project"] = json!("Synthetic vault");
    let redacted =
        RequestEnvelope::new("redacted-duplicate", AgentMethod::DiscoverSecrets, duplicate.clone());
    assert!(matches!(dispatch(&redacted, &state).await, ResponseEnvelope::Error(error)
        if error.error == "ProjectNotFound"));
    duplicate["redact_names"] = json!(false);
    let ambiguous = RequestEnvelope::new("ambiguous", AgentMethod::DiscoverSecrets, duplicate);
    assert!(matches!(dispatch(&ambiguous, &state).await, ResponseEnvelope::Error(error)
        if error.error == "AmbiguousProject"));
    let versions = RequestEnvelope::new("versions", AgentMethod::ListVersions, payload.clone());
    let ResponseEnvelope::Success(success) = dispatch(&versions, &state).await else {
        return Err("metadata-only version listing rejected".into());
    };
    assert_eq!(success.payload["rows"][0]["version"], 1);
    assert_eq!(success.payload["rows"][0]["pinned_reference_eligible"], true);
    assert!(!success.payload.to_string().contains("ACTUAL_TOKEN"));

    store
        .connection()
        .execute_batch("DROP TABLE secret_versions; DROP TABLE secrets; DROP TABLE devices;")?;
    for method in [
        AgentMethod::ListVersions,
        AgentMethod::ListSecrets,
        AgentMethod::ListDeviceMembers,
        AgentMethod::DiscoverSecrets,
    ] {
        let request = RequestEnvelope::new("corrupt", method, payload.clone());
        assert!(
            matches!(dispatch(&request, &state).await, ResponseEnvelope::Error(error)
            if error.error == "CorruptDb"),
            "{method:?}"
        );
    }
    Ok(())
}

#[tokio::test]
async fn unlock_denies_missing_or_invalid_fallback_without_disclosing_passphrase()
-> Result<(), Box<dyn std::error::Error>> {
    use locket_platform::{MemoryMasterKeyStore, PassphraseFallbackMasterKeyStore};
    use std::sync::Arc;

    let dir = tempfile::tempdir()?;
    let passphrase = "passphrase-error-canary-d572";
    let project = "invalid-fallback";
    let state = crate::AgentSocketState::with_stores(
        "test",
        0,
        Arc::new(MemoryMasterKeyStore::default()),
        Arc::new(PassphraseFallbackMasterKeyStore::new(dir.path())),
    );
    let request = RequestEnvelope::new(
        "unlock",
        AgentMethod::Unlock,
        json!({
            "project_id": project, "passphrase": passphrase, "ttl_seconds": 30,
        }),
    );
    assert!(matches!(crate::dispatch(&request, &state).await, ResponseEnvelope::Error(error)
        if error.error == "UnlockRequired" && !error.message.contains(passphrase)));
    std::fs::write(
        dir.path().join(format!("{project}.toml")),
        r#"
version = 999
algorithm = "none"
kdf_profile_id = ""
salt = ""
m_cost = 0
t_cost = 0
p_cost = 0
output_len = 0
nonce = ""
wrapped_master_key = ""
created_at = 0
"#,
    )?;
    assert!(matches!(crate::dispatch(&request, &state).await, ResponseEnvelope::Error(error)
        if error.error == "IntegrityFailure" && !error.message.contains(passphrase)));
    assert!(state.unlock_cache.lock().await.is_empty());
    assert!(state.grants.lock().await.is_empty());
    Ok(())
}

#[tokio::test]
async fn automation_auth_rejects_stale_requests_expired_challenges_and_nonce_mismatches()
-> Result<(), Box<dyn std::error::Error>> {
    let directory = tempfile::tempdir()?;
    let store_path = directory.path().join("store.db");
    let store = seed_automation_client_store(
        &store_path,
        automation_signing_key().verifying_key().as_bytes(),
    )?;
    let state = crate::AgentSocketState::locked("challenge test");
    unlock_auth_project(&state).await;
    for (fault, message, reason) in [
        ("request", "request timestamp expired", "expired"),
        ("challenge", "challenge expired", "expired"),
        ("nonce", "challenge mismatch", "challenge_mismatch"),
    ] {
        let mut request =
            sign_automation_request(&state, automation_grant_request(&store_path, "RunPolicy"))
                .await?;
        let id =
            request.payload["auth"]["challenge_id"].as_str().ok_or("challenge missing")?.to_owned();
        let nonce = request.payload["auth"]["nonce"].as_str().ok_or("nonce missing")?.to_owned();
        match fault {
            "request" => request.payload["auth"]["request_timestamp"] = json!(0),
            "challenge" => {
                state
                    .automation_challenges
                    .lock()
                    .await
                    .get_mut(&id)
                    .ok_or("challenge lost")?
                    .issued_at = 0;
            }
            _ => {
                request.payload["auth"]["nonce"] =
                    json!(data_encoding::BASE64URL_NOPAD.encode(&[0; 24]));
            }
        }
        let response = crate::dispatch(&request, &state).await;
        assert!(matches!(response, ResponseEnvelope::Error(error)
            if error.error == "AutomationClientNotTrusted"
                && error.message.contains(message)
                && !error.message.contains(&nonce)));
        let audit: String = store.connection().query_row(
            "SELECT metadata_json FROM audit_log
             WHERE action = 'CLIENT_AUTH' AND status = 'DENIED'
             ORDER BY sequence DESC LIMIT 1",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(serde_json::from_str::<serde_json::Value>(&audit)?["failure_reason"], reason);
        assert!(!audit.contains(&nonce));
    }
    assert_no_successful_automation_auth(&store)?;
    assert!(state.grants.lock().await.is_empty());
    assert!(
        store.verify_audit_chain_read_only("lk_proj_auth", &AgentAuditFixture::AUDIT_KEY)?.hmac_ok
    );
    Ok(())
}

#[tokio::test]
async fn daemon_unlock_fails_closed_on_invalid_verification_policy_and_honors_trusted_roots()
-> Result<(), Box<dyn std::error::Error>> {
    use sha2::{Digest, Sha256};

    let directory = tempfile::tempdir()?;
    let path = directory.path().join("store.db");
    let mut store = locket_store::Store::open(&path)?;
    store.initialize_schema()?;
    store.insert_project_if_absent("p", "verification", 1)?;
    let user_config = directory.path().join("settings.toml");
    let state = crate::AgentSocketState::locked("test")
        .with_canonical_store_path(path)
        .with_user_config_path(user_config.clone());
    state.seed_master_key("p", &[42; 32])?;
    let unlock = RequestEnvelope::new(
        "unlock",
        AgentMethod::Unlock,
        json!({"project_id":"p", "ttl_seconds":60}),
    );

    std::fs::write(&user_config, "[user_verification_required_for]\nunlock = true\n")?;
    assert!(matches!(crate::dispatch(&unlock, &state).await, ResponseEnvelope::Error(error)
        if error.error == "UserVerificationFailed"));
    std::fs::write(&user_config, "[user_verification_required_for]\nunlock = false\n")?;
    let canary = "verification-policy-plaintext-canary";
    for invalid in [canary.to_owned(), json!({"unlock":canary}).to_string()] {
        store.connection().execute(
            "UPDATE projects SET user_verification_policy_json = ?1 WHERE id = 'p'",
            [invalid],
        )?;
        assert!(matches!(crate::dispatch(&unlock, &state).await, ResponseEnvelope::Error(error)
            if error.error == "AccessDenied" && !error.message.contains(canary)));
        assert!(state.unlock_cache.lock().await.is_empty());
    }
    store
        .connection()
        .execute("UPDATE projects SET user_verification_policy_json = '{}' WHERE id = 'p'", [])?;
    let root = directory.path().join("project");
    std::fs::create_dir(&root)?;
    let root = root.canonicalize()?;
    let missing = root.join("removed-folder");
    store.trust_project_root("p", &[99; 32], missing.to_str(), 1)?;
    let hash = Sha256::digest(root.to_string_lossy().as_bytes()).into();
    store.trust_project_root("p", &hash, root.to_str(), 1)?;
    std::fs::write(root.join("locket.toml"), "[user_verification_required_for]\nunlock = true\n")?;
    assert!(matches!(crate::dispatch(&unlock, &state).await, ResponseEnvelope::Error(error)
        if error.error == "UserVerificationFailed"));
    assert!(state.unlock_cache.lock().await.is_empty());
    assert!(state.grants.lock().await.is_empty());
    Ok(())
}

#[tokio::test]
async fn regression_status_counts_only_grants_that_have_not_expired() {
    let state = crate::AgentSocketState::locked("test");
    let now = 1_000;
    let mut grants = state.grants.lock().await;
    grants.insert(test_grant_record("expired", now - 1));
    grants.insert(test_grant_record("at-deadline", now));
    grants.insert(test_grant_record("live", now + 1));
    let mut other = test_grant_record("other-project", now + 1);
    other.project_id = "p-2".into();
    grants.insert(other);
    drop(grants);

    assert_eq!(state.status_snapshot(now).await.live_grant_count, 2);
    assert_eq!(state.status_snapshot_for_project("p-1", now).await.live_grant_count, 1);
    assert_eq!(state.status_snapshot_for_project("p-2", now).await.live_grant_count, 1);
    assert_eq!(state.status_snapshot(now + 1).await.live_grant_count, 0);
}

#[test]
fn regression_rejects_response_envelopes_whose_body_disagrees_with_the_status()
-> Result<(), ProtocolError> {
    for response in [
        json!({"v":PROTOCOL_VERSION, "id":"bad-success", "ok":false, "payload":null}),
        json!({"v":PROTOCOL_VERSION, "id":"bad-error", "ok":true, "error":"AccessDenied",
               "message":"access denied", "retryable":false}),
    ] {
        let frame = encode_frame(&response, DEFAULT_MAX_MESSAGE_SIZE)?;
        assert!(matches!(
            decode_response_frame(&frame, DEFAULT_MAX_MESSAGE_SIZE),
            Err(ProtocolError::Json(_)),
        ));
    }
    let mut error = ErrorEnvelope::new("bad-version", "AccessDenied", "access denied", false);
    error.v = 99;
    let frame = encode_frame(&error, DEFAULT_MAX_MESSAGE_SIZE)?;
    assert!(matches!(
        decode_response_frame(&frame, DEFAULT_MAX_MESSAGE_SIZE),
        Err(ProtocolError::UnsupportedVersion { version: 99 }),
    ));
    Ok(())
}

#[tokio::test(start_paused = true)]
async fn regression_project_expiry_keeps_cache_eviction_ordered_with_grant_revocation()
-> Result<(), Box<dyn std::error::Error>> {
    let state = crate::AgentSocketState::locked("test");
    let now = 1_000_000_000;
    state.unlock_cache.lock().await.insert(
        "p-1".into(),
        crate::UnlockEntry::new(
            vec![7; 32],
            0,
            std::time::Duration::from_secs(1),
            crate::UnlockMethod::Passphrase,
        ),
    );
    tokio::time::advance(std::time::Duration::from_secs(1)).await;
    let mut grants = state.grants.lock().await;
    grants.insert(test_grant_record("expiring-vault", now * 2));
    let expiry = state.expire_unlocks(now);
    let mut expiry = std::pin::pin!(expiry);
    tokio::select! {
        biased;
        result = &mut expiry => panic!("expiry completed before revoking grants: {result:?}"),
        () = async {} => {}
    }
    assert!(state.unlock_cache.try_lock().is_err());
    drop(grants);
    assert_eq!(expiry.await?, 1);
    assert!(state.unlock_cache.lock().await.is_empty());
    assert!(state.grants.lock().await.is_empty());
    Ok(())
}

type RecordedLocks = std::sync::Arc<std::sync::Mutex<Vec<crate::LockEvent>>>;

fn recording_lock_observer() -> (crate::LockObserver, RecordedLocks) {
    let events = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let sink = std::sync::Arc::clone(&events);
    let observer: crate::LockObserver = std::sync::Arc::new(move |event: &crate::LockEvent| {
        if let Ok(mut events) = sink.lock() {
            events.push(*event);
        }
    });
    (observer, events)
}

#[tokio::test(start_paused = true)]
async fn ttl_expiry_is_reported_as_ttl_expired_with_the_unlock_times()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::session_lock::SessionLockSource;

    let (observer, events) = recording_lock_observer();
    let state = crate::AgentSocketState::locked("test").with_lock_observer(observer);
    let unlocked_at: i128 = 1_000 * 1_000_000_000;
    for (project, ttl) in [("p-1", 3_600), ("p-2", 7_200)] {
        state.unlock_cache.lock().await.insert(
            project.into(),
            crate::UnlockEntry::new(
                vec![7; 32],
                unlocked_at,
                std::time::Duration::from_secs(ttl),
                crate::UnlockMethod::OsKeychain,
            ),
        );
    }
    let before = state.status_snapshot(unlocked_at).await;
    assert_eq!(before.unlocked_until_unix, Some(1_000 + 3_600), "earliest expiry");
    assert!(before.last_lock.is_none());

    // The sweep runs late; the record keeps the unlock's own expiry.
    tokio::time::advance(std::time::Duration::from_secs(3700)).await;
    let swept_at = unlocked_at + 3_700 * 1_000_000_000;
    assert_eq!(state.expire_unlocks(swept_at).await?, 1);
    let events = events.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].source, SessionLockSource::TtlExpired);
    assert_eq!(events[0].vaults_cleared, 1);

    let locked = state.status_snapshot_for_project("p-1", swept_at).await;
    assert_eq!(locked.lock_state, crate::LockState::Locked);
    assert!(locked.unlocked_until_unix.is_none());
    let last = locked.last_lock.ok_or("last lock")?;
    assert_eq!(last.source, SessionLockSource::TtlExpired);
    assert_eq!(last.locked_at_unix, 1_000 + 3_600);
    assert_eq!(last.unlocked_at_unix, Some(1_000));
    assert_eq!(last.ttl_seconds, Some(3_600));
    let json = serde_json::to_value(state.status_snapshot_for_project("p-1", swept_at).await)?;
    assert_eq!(json["last_lock"]["source"], "ttl_expired");

    let held = state.status_snapshot_for_project("p-2", swept_at).await;
    assert_eq!(held.unlocked_until_unix, Some(1_000 + 7_200));
    assert!(held.last_lock.is_none());

    // A later lock of the same project replaces the expiry record.
    state.lock_for_session_event(SessionLockSource::ScreenLock, swept_at).await?;
    let replaced = state.last_lock("p-2").await.ok_or("p-2 lock")?;
    assert_eq!(replaced.source, SessionLockSource::ScreenLock);
    assert_eq!(state.last_lock("p-1").await.ok_or("p-1")?.source, SessionLockSource::TtlExpired);
    Ok(())
}

#[tokio::test]
async fn lock_observer_sees_explicit_locks_but_not_empty_session_unlocks()
-> Result<(), Box<dyn std::error::Error>> {
    use crate::session_lock::SessionLockSource;

    let (observer, events) = recording_lock_observer();
    let state = crate::AgentSocketState::locked("test").with_lock_observer(observer);
    // A wake or screen unlock clears nothing and is not logged.
    state.lock_for_native_session_event(SessionLockSource::ScreenLock, false, 1).await?;
    assert!(events.lock().map_err(|_| "poisoned")?.is_empty());
    let lock = RequestEnvelope::new("lock", AgentMethod::Lock, json!({}));
    assert!(matches!(crate::dispatch(&lock, &state).await, ResponseEnvelope::Success(_)));
    let events = events.lock().map_err(|_| "poisoned")?.clone();
    assert_eq!(events.len(), 1, "{events:?}");
    assert_eq!(events[0].source, SessionLockSource::Explicit);
    assert_eq!(events[0].vaults_cleared, 0);
    Ok(())
}

mod unlock_batch_tests {
    use std::collections::BTreeMap;
    use std::path::PathBuf;
    use std::sync::{Arc, Mutex};

    use locket_crypto::KeyBytes;
    use locket_platform::{
        LocalUserVerification, LocalUserVerificationRequest, LocalUserVerifier, MasterKeyStore,
        MemoryLocalUserVerifier, PassphraseFallbackMasterKeyStore, PlatformError,
    };
    use locket_store::Store;
    use serde_json::Value;
    use zeroize::Zeroizing;

    use super::{AgentMethod, RequestEnvelope, ResponseEnvelope, insert_wrapped_audit_key, json};

    #[derive(Default)]
    struct ProjectKeys(Mutex<BTreeMap<String, Zeroizing<KeyBytes>>>);

    impl MasterKeyStore for ProjectKeys {
        fn store_master_key(&self, id: &str, key: &KeyBytes) -> Result<(), PlatformError> {
            self.0
                .lock()
                .map_err(|_| PlatformError::MemoryPoisoned)?
                .insert(id.to_owned(), Zeroizing::new(*key));
            Ok(())
        }

        fn load_master_key(&self, id: &str) -> Result<Zeroizing<KeyBytes>, PlatformError> {
            self.0
                .lock()
                .map_err(|_| PlatformError::MemoryPoisoned)?
                .get(id)
                .cloned()
                .ok_or(PlatformError::MasterKeyNotFound)
        }

        fn delete_master_key(&self, id: &str) -> Result<(), PlatformError> {
            self.0.lock().map_err(|_| PlatformError::MemoryPoisoned)?.remove(id);
            Ok(())
        }
    }

    struct RecordingVerifier {
        verifier: MemoryLocalUserVerifier,
        requests: Mutex<Vec<LocalUserVerificationRequest>>,
    }

    impl LocalUserVerifier for RecordingVerifier {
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
        path: PathBuf,
        store: Store,
        verifier: Arc<RecordingVerifier>,
        _directory: tempfile::TempDir,
    }

    impl Fixture {
        fn new(verifier: MemoryLocalUserVerifier) -> Result<Self, Box<dyn std::error::Error>> {
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("store.db");
            let mut store = Store::open(&path)?;
            store.initialize_schema()?;
            let keys = Arc::new(ProjectKeys::default());
            for (id, name, byte) in [("one", "Alpha", 7), ("two", "Beta", 8), ("three", "Gamma", 9)]
            {
                store.insert_project_if_absent(id, name, 1)?;
                store.insert_profile_if_absent(
                    &format!("{id}-profile"),
                    id,
                    "default",
                    false,
                    1,
                )?;
                keys.store_master_key(id, &[byte; 32])?;
                insert_wrapped_audit_key(&store, id, &[byte; 32], &[byte + 10; 32])?;
            }
            store.insert_project_if_absent("missing", "Missing key", 1)?;
            let verifier = Arc::new(RecordingVerifier { verifier, requests: Mutex::default() });
            let state = crate::AgentSocketState::with_stores(
                "batch test",
                crate::current_process_uid(),
                keys,
                Arc::new(PassphraseFallbackMasterKeyStore::new(directory.path().join("fallback"))),
            )
            .with_canonical_store_path(path.clone())
            .with_user_verifier(verifier.clone());
            Ok(Self { _directory: directory, state, path, store, verifier })
        }

        fn item(&self, project_id: &str, seconds: u64) -> Value {
            json!({
                "project_id": project_id, "ttl_seconds": seconds,
                "audit": {"store_path": self.path, "profile_id": format!("{project_id}-profile")}
            })
        }

        fn unlock(
            &self,
            projects: Vec<Value>,
            verify_user: bool,
        ) -> impl Future<Output = ResponseEnvelope> + Send + '_ {
            let state = &self.state;
            async move {
                crate::dispatch(
                    &RequestEnvelope::new(
                        "unlock",
                        AgentMethod::UnlockBatch,
                        json!({
                            "projects": projects, "verify_user": verify_user,
                        }),
                    ),
                    state,
                )
                .await
            }
        }

        fn audit_count(&self) -> u32 {
            self.store
                .connection()
                .query_row("SELECT COUNT(*) FROM audit_log WHERE action = 'UNLOCK'", [], |row| {
                    row.get(0)
                })
                .unwrap()
        }
    }

    fn assert_error(response: ResponseEnvelope, code: &str) {
        let ResponseEnvelope::Error(error) = response else {
            panic!("expected {code}, received {response:?}");
        };
        assert_eq!(error.error, code, "{error:?}");
    }

    #[tokio::test(start_paused = true)]
    async fn mixed_unlock_expiry_audits_each_cause_once_and_revokes_grants_and_ide_sessions()
    -> Result<(), Box<dyn std::error::Error>> {
        use crate::{GrantAction, GrantBinding, RequestGrantPayload, SessionLockSource};
        use std::time::Duration;

        let fixture = Fixture::new(MemoryLocalUserVerifier::allowing())?;
        let mut idle = fixture.item("one", 60);
        idle["idle_seconds"] = json!(5);
        let mut hard = fixture.item("two", 10);
        hard["idle_seconds"] = json!(20);
        let ResponseEnvelope::Success(_) = fixture.unlock(vec![idle, hard], false).await else {
            return Err("batch unlock failed".into());
        };
        let now = crate::server::current_unix_nanos();
        for (id, idle, max, remaining, source) in [
            ("one", 5, 60, 5, SessionLockSource::IdleExpired),
            ("two", 20, 10, 10, SessionLockSource::TtlExpired),
        ] {
            let status = fixture.state.status_snapshot_for_project(id, now).await;
            assert_eq!(status.unlock_idle_seconds, Some(idle));
            assert_eq!(status.unlock_max_seconds, Some(max));
            assert_eq!(status.unlock_ttl_seconds, Some(remaining));
            let cache = fixture.state.unlock_cache.lock().await;
            assert_eq!(cache.lookup(id).unwrap().expiry_source(), source);
            drop(cache);
            let profile_id = format!("{id}-profile");
            fixture.state.grants.lock().await.issue(
                RequestGrantPayload {
                    project_id: id.into(),
                    profile_id: profile_id.clone(),
                    policy_name: None,
                    action: GrantAction::ResolveReference,
                    confirm_dangerous: false,
                    ttl_seconds: 60,
                    binding: GrantBinding::new(123, "start"),
                },
                now,
                now + 60_000_000_000,
            )?;
            let register = RequestEnvelope::new(
                "ide",
                AgentMethod::RegisterIdeEnvSession,
                json!({
                    "session_id": id, "project_id": id, "profile_id": profile_id,
                    "env_names": ["TOKEN"], "store_path": fixture.path, "ttl_seconds": 60,
                }),
            );
            assert!(matches!(
                crate::dispatch(&register, &fixture.state).await,
                ResponseEnvelope::Success(_)
            ));
        }
        let before_idle =
            fixture.state.status_snapshot_for_project("one", now).await.unlocked_until_unix;
        let before_hard =
            fixture.state.status_snapshot_for_project("two", now).await.unlocked_until_unix;
        tokio::time::advance(Duration::from_secs(15)).await;
        assert_eq!(fixture.state.expire_unlocks(now + 15_000_000_000).await?, 2);
        assert_eq!(fixture.state.expire_unlocks(now + 15_000_000_000).await?, 0);
        assert!(fixture.state.grants.lock().await.is_empty());
        assert!(fixture.state.ide_env_sessions.lock().await.is_empty());

        for (id, cause, deadline) in [
            ("one", SessionLockSource::IdleExpired, before_idle),
            ("two", SessionLockSource::TtlExpired, before_hard),
        ] {
            let status = fixture.state.last_lock(id).await.ok_or("last lock")?;
            assert_eq!(status.source, cause);
            assert_eq!(Some(status.locked_at_unix), deadline);
            let rows: Vec<_> = fixture
                .store
                .list_exportable_audit_rows(id)?
                .into_iter()
                .filter(|row| row.action == "LOCK")
                .collect();
            assert_eq!(rows.len(), 1);
            let metadata: Value = serde_json::from_str(&rows[0].metadata_json)?;
            assert_eq!(metadata["source"], cause.as_str());
            assert_eq!(metadata["live_grants_revoked"], 1);
        }
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn unlock_requests_can_only_shorten_the_daemons_idle_timeout()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut fixture = Fixture::new(MemoryLocalUserVerifier::allowing())?;
        let path = fixture.path.with_file_name("config.toml");
        fixture.state = fixture.state.with_unlock_config_path(path.clone());
        std::fs::write(&path, "[agent]\nunlock_idle = '15m'\nunlock_ttl = '8h'\n")?;
        let status = || {
            fixture.state.status_snapshot_for_project("one", crate::server::current_unix_nanos())
        };
        for (idle_seconds, expected) in [(None, 900), (Some(1200), 900), (Some(200), 200)] {
            let mut request = fixture.item("one", 60);
            request.as_object_mut().unwrap().remove("ttl_seconds");
            if let Some(idle_seconds) = idle_seconds {
                request["idle_seconds"] = json!(idle_seconds);
            }
            let request = RequestEnvelope::new("unlock", AgentMethod::Unlock, request);
            assert!(matches!(
                crate::dispatch(&request, &fixture.state).await,
                ResponseEnvelope::Success(_)
            ));
            let snapshot = status().await;
            assert_eq!(snapshot.unlock_idle_seconds, Some(expected));
            assert_eq!(snapshot.unlock_max_seconds, Some(28_800));
        }

        let mut invalid = fixture.item("one", 60);
        invalid["idle_seconds"] = json!(0);
        assert_error(fixture.unlock(vec![invalid.clone()], false).await, "MetadataInvalid");
        let single = RequestEnvelope::new("unlock", AgentMethod::Unlock, invalid);
        assert_error(crate::dispatch(&single, &fixture.state).await, "MetadataInvalid");
        assert_eq!(status().await.unlock_idle_seconds, Some(200));

        std::fs::write(
            &path,
            "[agent]\nunlock_idle = 'off'\nunlock_max = '3h'\nunlock_ttl = '8h'\n",
        )?;
        let mut defaults = fixture.item("one", 60);
        defaults.as_object_mut().unwrap().remove("ttl_seconds");
        let ResponseEnvelope::Success(_) = fixture.unlock(vec![defaults], false).await else {
            return Err("unlock failed".into());
        };
        let off = status().await;
        assert_eq!(off.unlock_idle_seconds, None);
        assert_eq!(off.unlock_max_seconds, Some(10_800));
        Ok(())
    }

    #[tokio::test]
    async fn verifies_three_vaults_once_and_audits_independent_deadlines()
    -> Result<(), Box<dyn std::error::Error>> {
        let mut fixture = Fixture::new(MemoryLocalUserVerifier::allowing())?;
        fixture.state = fixture.state.with_daemon_user_verification(true);
        let targets = [("one", 30), ("two", 120), ("three", 480)];
        let response =
            fixture.unlock(targets.map(|(id, ttl)| fixture.item(id, ttl)).to_vec(), false).await;
        let ResponseEnvelope::Success(success) = response else {
            return Err(format!("batch unlock failed: {response:?}").into());
        };
        assert_eq!(
            *fixture.verifier.requests.lock().unwrap(),
            [LocalUserVerificationRequest::new(
                "unlock_batch",
                "Unlock 3 Locket vaults (Alpha, Beta, Gamma)"
            )],
        );
        assert_eq!(success.payload["batch_size"], 3);
        assert_eq!(success.payload["unlocked"].as_array().unwrap().len(), 3);
        assert_eq!(fixture.audit_count(), 3);
        let cache = fixture.state.unlock_cache.lock().await;
        let mut deadlines = Vec::new();
        let mut verification_times = Vec::new();
        for (index, (id, ttl)) in targets.into_iter().enumerate() {
            let entry = cache.lookup(id).unwrap();
            let expiry = entry.expires_at_unix_nanos();
            deadlines.push(expiry);
            assert_eq!(
                success.payload["unlocked"][index],
                json!({
                    "project_id": id, "ttl_seconds": ttl, "expires_at": expiry,
                    "unlocked_until_unix": expiry.div_euclid(1_000_000_000),
                })
            );
            let row = fixture.store.list_exportable_audit_rows(id)?.pop().unwrap();
            let metadata: Value = serde_json::from_str(&row.metadata_json)?;
            assert_eq!(row.action, "UNLOCK");
            assert_eq!(metadata["batch_size"], 3);
            assert_eq!(metadata["ttl_seconds"], ttl);
            assert_eq!(metadata["user_verification"]["satisfied"], true);
            verification_times
                .push(metadata["user_verification"]["verified_at_unix_nanos"].as_i64().unwrap());
        }
        assert_eq!(deadlines[1] - deadlines[0], 90_000_000_000);
        assert_eq!(deadlines[2] - deadlines[1], 360_000_000_000);
        assert!(verification_times.windows(2).all(|pair| pair[0] == pair[1]));
        drop(cache);
        // The batch reports its earliest expiry.
        assert_eq!(
            success.payload["unlocked_until_unix"],
            json!(deadlines[0].div_euclid(1_000_000_000))
        );

        let request =
            RequestEnvelope::new("lock-one", AgentMethod::Lock, json!({"project_id": "one"}));
        assert!(matches!(
            crate::dispatch(&request, &fixture.state).await,
            ResponseEnvelope::Success(_)
        ));
        let cache = fixture.state.unlock_cache.lock().await;
        assert!(cache.lookup("one").is_none());
        assert!(cache.lookup("two").is_some());
        assert!(cache.lookup("three").is_some());
        drop(cache);
        Ok(())
    }

    #[tokio::test]
    async fn verification_denial_or_cancellation_leaves_no_keys_or_audits()
    -> Result<(), Box<dyn std::error::Error>> {
        for verifier in [MemoryLocalUserVerifier::denying(), MemoryLocalUserVerifier::cancelled()] {
            let fixture = Fixture::new(verifier)?;
            let projects = vec![fixture.item("one", 30), fixture.item("two", 120)];
            assert_error(fixture.unlock(projects, true).await, "UnlockRequired");
            assert_eq!(fixture.verifier.requests.lock().unwrap().len(), 1);
            assert!(fixture.state.unlock_cache.lock().await.is_empty());
            assert_eq!(fixture.audit_count(), 0);
        }
        Ok(())
    }

    #[tokio::test]
    async fn rejects_invalid_batches_and_locked_sessions_before_verifying()
    -> Result<(), Box<dyn std::error::Error>> {
        let fixture = Fixture::new(MemoryLocalUserVerifier::allowing())?;
        let item = fixture.item("one", 30);
        let mut foreign_profile = fixture.item("two", 30);
        foreign_profile["audit"]["profile_id"] = json!("one-profile");
        let mut foreign_store = fixture.item("two", 30);
        foreign_store["audit"]["store_path"] = json!(fixture.path.with_extension("other"));
        let oversized = (0..9)
            .map(|index| json!({"project_id": index.to_string(), "ttl_seconds": 30}))
            .collect();
        for (projects, code) in [
            (vec![], "MetadataInvalid"),
            (oversized, "MetadataInvalid"),
            (vec![item.clone(), item.clone()], "MetadataInvalid"),
            (vec![item.clone(), fixture.item("two", 0)], "MetadataInvalid"),
            (vec![item.clone(), fixture.item("two", 86_401)], "MetadataInvalid"),
            (vec![item.clone(), foreign_profile], "ProfileNotFound"),
            (vec![item.clone(), foreign_store], "AccessDenied"),
            (vec![item.clone(), fixture.item("nonexistent", 30)], "ProjectNotFound"),
            (
                vec![item.clone(), json!({"project_id": "missing", "ttl_seconds": 30})],
                "UnlockRequired",
            ),
        ] {
            assert_error(fixture.unlock(projects, true).await, code);
        }
        fixture
            .state
            .lock_for_native_session_event(
                crate::SessionLockSource::ScreenLock,
                true,
                crate::server::current_unix_nanos(),
            )
            .await?;
        assert_error(fixture.unlock(vec![item], true).await, "UnlockRequired");
        assert!(fixture.verifier.requests.lock().unwrap().is_empty());
        assert!(fixture.state.unlock_cache.lock().await.is_empty());
        assert_eq!(fixture.audit_count(), 0);
        Ok(())
    }

    #[tokio::test]
    async fn audit_failure_rolls_back_the_batch() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = Fixture::new(MemoryLocalUserVerifier::allowing())?;
        fixture.store.connection().execute_batch(
            "CREATE TRIGGER reject_second_unlock BEFORE INSERT ON audit_log
             WHEN NEW.action = 'UNLOCK' AND NEW.project_id = 'two'
             BEGIN SELECT RAISE(ABORT, 'fixture unlock audit failure'); END;",
        )?;
        let projects = vec![fixture.item("one", 30), fixture.item("two", 120)];
        assert_error(fixture.unlock(projects, true).await, "CorruptDb");
        assert_eq!(fixture.verifier.requests.lock().unwrap().len(), 1);
        assert_eq!(fixture.audit_count(), 0);
        assert!(fixture.state.unlock_cache.lock().await.is_empty());
        Ok(())
    }

    #[tokio::test]
    async fn single_item_batch_uses_its_vault_policy() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = Fixture::new(MemoryLocalUserVerifier::allowing())?;
        let projects = vec![json!({"project_id": "one", "ttl_seconds": 30})];
        assert!(matches!(
            fixture.unlock(projects.clone(), false).await,
            ResponseEnvelope::Success(_)
        ));
        assert!(fixture.verifier.requests.lock().unwrap().is_empty());
        fixture.store.connection().execute(
            "UPDATE projects SET user_verification_policy_json = ?1 WHERE id = 'one'",
            [r#"{"unlock":true}"#],
        )?;
        assert!(matches!(fixture.unlock(projects, false).await, ResponseEnvelope::Success(_)));
        assert_eq!(
            *fixture.verifier.requests.lock().unwrap(),
            [LocalUserVerificationRequest::new("unlock_batch", "Unlock 1 Locket vault (Alpha)")],
        );
        Ok(())
    }

    fn wrapped_state(
        directory: &tempfile::TempDir,
        legacy: ProjectKeys,
    ) -> crate::AgentSocketState {
        let wrapped = locket_platform::WrappedMasterKeyStore::new(
            directory.path().join("master-keys.v1.json"),
            ProjectKeys::default(),
            legacy,
        );
        crate::AgentSocketState::with_stores(
            "keychain test",
            crate::current_process_uid(),
            Arc::new(wrapped),
            Arc::new(PassphraseFallbackMasterKeyStore::new(directory.path().join("fallback"))),
        )
        .with_canonical_store_path(directory.path().join("store.db"))
    }

    fn seed_vault(
        state: &crate::AgentSocketState,
        store: &Store,
        id: &str,
        byte: u8,
    ) -> Result<(), Box<dyn std::error::Error>> {
        store.insert_project_if_absent(id, id, 1)?;
        store.insert_profile_if_absent(&format!("{id}-profile"), id, "default", false, 1)?;
        state.seed_master_key(id, &[byte; 32])?;
        insert_wrapped_audit_key(store, id, &[byte; 32], &[byte.wrapping_add(10); 32])?;
        Ok(())
    }

    fn vault_item(path: &std::path::Path, id: &str) -> Value {
        json!({
            "project_id": id, "ttl_seconds": 60,
            "audit": {"store_path": path, "profile_id": format!("{id}-profile")}
        })
    }

    #[tokio::test]
    async fn unlock_all_resolves_ten_vaults_under_one_root_read_and_skips_keyless_vaults()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("store.db");
        let mut store = Store::open(&path)?;
        store.initialize_schema()?;
        let state = wrapped_state(&directory, ProjectKeys::default());
        let mut items = Vec::new();
        for index in 0..10_u8 {
            let id = format!("vault-{index}");
            seed_vault(&state, &store, &id, index + 1)?;
            items.push(vault_item(&path, &id));
        }
        store.insert_project_if_absent("keyless", "keyless", 1)?;
        store.insert_profile_if_absent("keyless-profile", "keyless", "default", false, 1)?;
        items.push(vault_item(&path, "keyless"));

        // Explicit lists keep the eight-vault cap.
        let capped = crate::dispatch(
            &RequestEnvelope::new(
                "unlock",
                AgentMethod::UnlockBatch,
                json!({ "projects": items[..9].to_vec() }),
            ),
            &state,
        )
        .await;
        assert_error(capped, "MetadataInvalid");

        let response = crate::dispatch(
            &RequestEnvelope::new(
                "unlock",
                AgentMethod::UnlockBatch,
                json!({ "projects": items, "all": true }),
            ),
            &state,
        )
        .await;
        let ResponseEnvelope::Success(success) = response else {
            return Err(format!("unlock --all failed: {response:?}").into());
        };
        assert_eq!(success.payload["batch_size"], 10);
        assert_eq!(success.payload["skipped"][0]["project_id"], "keyless");
        assert_eq!(
            success.payload["keychain"],
            json!({"root_reads": 1, "root_creates": 0, "legacy_reads": 0, "migrated": 0})
        );
        let unlocked: u32 = store.connection().query_row(
            "SELECT COUNT(*) FROM audit_log WHERE action = 'UNLOCK'",
            [],
            |row| row.get(0),
        )?;
        assert_eq!(unlocked, 10);
        Ok(())
    }

    #[tokio::test]
    async fn unlock_reports_agent_keychain_reads_including_lazy_legacy_migration()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("store.db");
        let mut store = Store::open(&path)?;
        store.initialize_schema()?;
        let legacy = ProjectKeys::default();
        legacy.store_master_key("legacy", &[5; 32])?;
        let state = wrapped_state(&directory, legacy);
        store.insert_project_if_absent("legacy", "legacy", 1)?;
        store.insert_profile_if_absent("legacy-profile", "legacy", "default", false, 1)?;
        insert_wrapped_audit_key(&store, "legacy", &[5; 32], &[15; 32])?;

        let unlock = |request: &'static str| {
            RequestEnvelope::new(request, AgentMethod::Unlock, vault_item(&path, "legacy"))
        };
        let ResponseEnvelope::Success(first) = crate::dispatch(&unlock("first"), &state).await
        else {
            return Err("legacy unlock failed".into());
        };
        // Legacy read, then the root create that wraps the migrated copy.
        assert_eq!(
            first.payload["keychain"],
            json!({"root_reads": 0, "root_creates": 1, "legacy_reads": 1, "migrated": 1})
        );
        let ResponseEnvelope::Success(second) = crate::dispatch(&unlock("second"), &state).await
        else {
            return Err("wrapped unlock failed".into());
        };
        assert_eq!(
            second.payload["keychain"],
            json!({"root_reads": 1, "root_creates": 0, "legacy_reads": 0, "migrated": 0})
        );
        Ok(())
    }

    /// An agent serving a side-by-side `LOCKET_HOME` reads no legacy item:
    /// a vault without a wrapped key fails with the `locket init` hint.
    #[tokio::test]
    async fn a_side_by_side_agent_names_locket_init_instead_of_reading_a_legacy_item()
    -> Result<(), Box<dyn std::error::Error>> {
        let directory = tempfile::tempdir()?;
        let path = directory.path().join("store.db");
        let mut store = Store::open(&path)?;
        store.initialize_schema()?;
        let legacy = Arc::new(ProjectKeys::default());
        legacy.store_master_key("legacy", &[5; 32])?;
        let wrapped = locket_platform::WrappedMasterKeyStore::new(
            directory.path().join("master-keys.v1.json"),
            ProjectKeys::default(),
            Arc::clone(&legacy),
        )
        .without_legacy_fallback(directory.path().to_path_buf());
        let state = crate::AgentSocketState::with_stores(
            "keychain test",
            crate::current_process_uid(),
            Arc::new(wrapped),
            Arc::new(PassphraseFallbackMasterKeyStore::new(directory.path().join("fallback"))),
        )
        .with_canonical_store_path(path.clone());
        store.insert_project_if_absent("legacy", "legacy", 1)?;
        store.insert_profile_if_absent("legacy-profile", "legacy", "default", false, 1)?;
        insert_wrapped_audit_key(&store, "legacy", &[5; 32], &[15; 32])?;

        let response = crate::dispatch(
            &RequestEnvelope::new("unlock", AgentMethod::Unlock, vault_item(&path, "legacy")),
            &state,
        )
        .await;
        let ResponseEnvelope::Error(error) = response else {
            return Err(format!("expected an error, received {response:?}").into());
        };
        assert_eq!(error.error, "UnlockRequired", "{error:?}");
        assert!(error.message.contains("project legacy"), "{}", error.message);
        assert!(error.message.contains("locket init"), "{}", error.message);
        assert!(
            !directory.path().join("master-keys.v1.json").exists(),
            "the legacy key was copied"
        );
        assert_eq!(*legacy.load_master_key("legacy")?, [5; 32], "the legacy item changed");
        Ok(())
    }

    #[tokio::test]
    async fn unlock_all_rejects_passphrases() -> Result<(), Box<dyn std::error::Error>> {
        let fixture = Fixture::new(MemoryLocalUserVerifier::allowing())?;
        let mut item = fixture.item("one", 30);
        item["passphrase"] = json!("secret");
        let response = crate::dispatch(
            &RequestEnvelope::new(
                "unlock",
                AgentMethod::UnlockBatch,
                json!({ "projects": [item], "all": true }),
            ),
            &fixture.state,
        )
        .await;
        assert_error(response, "MetadataInvalid");
        Ok(())
    }
}
