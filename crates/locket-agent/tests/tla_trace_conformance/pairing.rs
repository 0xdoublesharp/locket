use super::*;

use std::time::Duration;

use ed25519_dalek::SigningKey;
use locket_agent::team_sync::{self, pairing as service};
use locket_core::team_join::{
    Body, Code, Context, Decision, DeliveryHint, GrantedProfile, Message, Request, phrase,
};
use locket_core::team_package::{DeviceIdentity, SignedStatement, TeamStatement};
use locket_platform::{
    LocalDevicePrivateKeyStorage, LocalUserVerification, LocalUserVerificationRequest,
    LocalUserVerifier, MasterKeyStore, MemoryLocalUserVerifier, PlatformError,
    WrappedLocalFileDevicePrivateKeyStorage,
};

const RECEIVER_MASTER: KeyBytes = [22; 32];
const RECEIVER_SEALING: KeyBytes = [33; 32];

#[derive(Default)]
struct Recorder(std::sync::Mutex<Vec<LocalUserVerificationRequest>>);
impl LocalUserVerifier for Recorder {
    fn verify_user(
        &self,
        request: &LocalUserVerificationRequest,
    ) -> Result<LocalUserVerification, PlatformError> {
        self.0.lock().unwrap().push(request.clone());
        MemoryLocalUserVerifier::allowing().verify_user(request)
    }
}

struct Exchange {
    fixture: Fixture,
    owner: Store,
    receiver: Store,
    owner_id: DeviceIdentity,
    receiver_id: DeviceIdentity,
    signer: SigningKey,
    joiner: SigningKey,
    verifier: Arc<Recorder>,
    folder: PathBuf,
    key_root: PathBuf,
    code: Code,
    start: i64,
}

impl Exchange {
    fn new(hint: DeliveryHint) -> Self {
        Self::with_keys(hint, 31, 34)
    }

    fn with_keys(hint: DeliveryHint, owner_seed: u8, joiner_seed: u8) -> Self {
        Self::with_grant(hint, owner_seed, joiner_seed, false)
    }

    fn with_grant(hint: DeliveryHint, owner_seed: u8, joiner_seed: u8, dangerous: bool) -> Self {
        let mut fixture = Fixture::new(&[(A, dangerous)]);
        let verifier = Arc::new(Recorder::default());
        fixture.state = fixture.state.clone().with_user_verifier(verifier.clone());
        let mut owner = fixture.store();
        let mut receiver = Store::open(fixture.dir.path().join("receiver.db")).unwrap();
        receiver.initialize_schema().unwrap();
        receiver.insert_project_if_absent(A.id, A.label, 1).unwrap();
        team_sync::store_key(
            &receiver,
            A.id,
            None,
            KeyPurpose::Audit,
            &RECEIVER_MASTER,
            &AUDIT,
            100,
        )
        .unwrap();
        let signer = SigningKey::from_bytes(&[owner_seed; 32]);
        let joiner = SigningKey::from_bytes(&[joiner_seed; 32]);
        let owner_id = team_device("owner", &signer, &[32; 32]);
        let receiver_id = team_device("developerA", &joiner, &RECEIVER_SEALING);
        insert_local_device(&owner, &owner_id);
        insert_local_device(&receiver, &receiver_id);
        owner
            .insert_team(&locket_store::TeamRecord {
                id: "trace-team".into(),
                project_id: A.id.into(),
                name: "Trace Team".into(),
                created_at: 1,
                updated_at: 1,
            })
            .unwrap();
        owner
            .insert_team_member(
                "owner-member",
                "trace-team",
                Some(&owner_id.id),
                "owner",
                "owner",
                1,
            )
            .unwrap();
        let start = now() / SECOND;
        team_sync::initialize_owner(&mut owner, A.id, &owner_id, start).unwrap();
        let key_root = fixture.dir.path().join("keys");
        fs::create_dir(&key_root).unwrap();
        let folder = fixture.dir.path().join("shared");
        fs::create_dir(&folder).unwrap();
        let memory = Arc::new(MemoryMasterKeyStore::default());
        memory.store_master_key(A.id, &MASTER).unwrap();
        let storage = WrappedLocalFileDevicePrivateKeyStorage::new(key_root.clone(), A.id, memory);
        storage.for_signing().store(&owner_id.fingerprint, &signer.to_bytes()).unwrap();
        if hint == DeliveryHint::Folder {
            team_sync::configure_folder(&owner, A.id, &folder, &key_root, false).unwrap();
        }
        let profile = owner.list_profiles(A.id).unwrap().remove(0);
        let code = service::create_invite(
            &mut owner,
            A.id,
            &MASTER,
            "developerA",
            "developer",
            vec![GrantedProfile { id: profile.id, name: profile.name, dangerous }],
            hint,
            false,
            &key_root,
            start + 180,
            start,
        )
        .unwrap();
        Self {
            fixture,
            owner,
            receiver,
            owner_id,
            receiver_id,
            signer,
            joiner,
            verifier,
            folder,
            key_root,
            code,
            start,
        }
    }

    fn begin(&mut self) -> service::Attempt {
        let folder =
            (!self.code.ctx.delivery_hint.requires_manual()).then_some(self.folder.as_path());
        service::begin_join(
            &mut self.receiver,
            A.id,
            &self.code,
            &self.receiver_id,
            &RECEIVER_MASTER,
            folder,
            self.start,
        )
        .unwrap()
    }

    fn invite(&mut self, label: &str, expires: i64) -> team_sync::Result<Code> {
        service::create_invite(
            &mut self.owner,
            A.id,
            &MASTER,
            label,
            "developer",
            self.code.ctx.profiles.clone(),
            self.code.ctx.delivery_hint.clone(),
            false,
            &self.key_root,
            expires,
            self.start,
        )
    }

    fn request(&self, attempt: &service::Attempt) -> Message {
        Message::sign(Body::Request(attempt.request.clone()), &self.joiner).unwrap()
    }

    fn deliver(&mut self, msg: &Message) -> bool {
        service::receive(
            &mut self.owner,
            A.id,
            &self.code.ctx.invite_id,
            &MASTER,
            &self.signer,
            msg,
            || Ok(self.start),
            None,
        )
        .unwrap()
    }

    fn poll(&mut self) {
        service::poll_owner(&mut self.owner, A.id, &MASTER, || Ok(self.start), None).unwrap();
    }

    fn reveal(&self) -> Message {
        service::reveal_message(&self.owner, A.id, &self.code.ctx.invite_id, &MASTER, &self.signer)
            .unwrap()
    }

    fn peer(&self, attempt: &service::Attempt, reveal: &Message) -> service::Peer {
        service::read_reveal(&self.receiver, attempt, reveal, &RECEIVER_SEALING, self.start)
            .unwrap()
            .unwrap()
    }

    fn approve_response(
        &self,
        transcript: [u8; 32],
        with_peer: bool,
    ) -> impl Future<Output = ResponseEnvelope> + Send + use<> {
        let request = RequestEnvelope::new(
            "pairing",
            AgentMethod::ApproveJoin,
            json!({
                "project_id": A.id, "invite_id":self.code.ctx.invite_id, "transcript_hash":transcript,
            }),
        );
        let peer = with_peer.then(|| self.fixture.peer());
        let state = self.fixture.state.clone();
        async move { locket_agent::dispatch_with_peer(&request, &state, peer).await }
    }

    fn approve(&self, transcript: [u8; 32]) -> impl Future<Output = ()> + Send + use<'_> {
        let fixture = &self.fixture;
        let response = self.approve_response(transcript, true);
        async move {
            success(fixture.unlock(A, 120).await);
            success(response.await);
        }
    }

    fn confirm(&mut self, attempt: &service::Attempt, reveal: &Message) -> Message {
        service::decide(
            &mut self.receiver,
            attempt,
            reveal,
            &RECEIVER_MASTER,
            &RECEIVER_SEALING,
            &self.joiner,
            true,
            false,
            self.start,
        )
        .unwrap()
    }

    fn row(&self) -> locket_store::JoinInviteRecord {
        self.owner.join_invite(A.id, &self.code.ctx.invite_id).unwrap().unwrap()
    }

    fn package(&self) -> Vec<u8> {
        service::package_for_invite(&self.owner, A.id, &self.code.ctx.invite_id).unwrap()
    }

    fn apply(&mut self, bytes: &[u8], now: i64) -> team_sync::Result<team_sync::ApplyResult> {
        service::apply_join(
            &mut self.receiver,
            A.id,
            bytes,
            &RECEIVER_MASTER,
            &RECEIVER_SEALING,
            false,
            &self.key_root,
            || Ok(now),
        )
    }

    fn enrolled(&self) -> bool {
        self.owner
            .get_active_team_member_by_device("trace-team", &self.receiver_id.id)
            .unwrap()
            .is_some()
    }

    fn queued(&self) -> bool {
        self.owner
            .connection()
            .query_row(
                "SELECT EXISTS(
            SELECT 1 FROM team_sync_outbox WHERE project_id=?1 AND recipient=?2 AND delivered=0)",
                (A.id, &self.receiver_id.fingerprint),
                |row| row.get(0),
            )
            .unwrap()
    }

    fn delivered(&self) -> bool {
        self.owner
            .connection()
            .query_row(
                "SELECT EXISTS(
            SELECT 1 FROM team_sync_outbox WHERE project_id=?1 AND recipient=?2 AND delivered=1)",
                (A.id, &self.receiver_id.fingerprint),
                |row| row.get(0),
            )
            .unwrap()
    }

    fn trace_row(&self, trace: &mut Trace, action: &str, resumed: bool, shown: bool) {
        let row = self.row();
        let attempt = self.receiver.join_attempt_status(A.id, &self.code.ctx.invite_id).unwrap();
        let pending = attempt.as_deref();
        let append = |value| tla_bool(value);
        let owner_bound = row.request.is_some() || row.status == "used";
        let owner_approved = row.approval.is_some() || row.status == "used";
        let status = if row.status == "bound" { "open" } else { row.status.as_str() };
        let pinned = team_sync::status(&self.receiver, A.id).unwrap().epoch > 0;
        trace.record(
            action,
            "<<>>",
            &format!(
                "[status |-> {status:?}, requested |-> {}, resumed |-> {}, bound |-> {},
              shown |-> {}, ownerApproved |-> {}, joinerApproved |-> {}, added |-> {},
              queued |-> {}, published |-> {}, pinned |-> {}]",
                append(pending.is_some()),
                append(resumed),
                append(owner_bound),
                append(shown),
                append(owner_approved),
                append(matches!(pending, Some("approved" | "used"))),
                append(self.enrolled()),
                append(self.queued()),
                append(self.delivered()),
                append(pinned)
            ),
        );
    }
}

fn queue_regular_package(f: &mut Exchange) {
    let recipient = team_device("existing", &SigningKey::from_bytes(&[45; 32]), &[46; 32]);
    team_sync::add_recipient(
        &mut f.owner,
        A.id,
        &recipient,
        "existing",
        "developer",
        &[A.profile.to_owned()],
        f.start,
    )
    .unwrap();
    let member =
        f.owner.get_active_team_member_by_device("trace-team", &recipient.id).unwrap().unwrap();
    f.owner.set_team_member_profiles(&member.id, &[A.profile.to_owned()]).unwrap();
    assert_eq!(team_sync::publish(&mut f.owner, A.id, &MASTER, &f.signer, f.start).unwrap(), 1);
}

async fn background_sync_delivers_regular_package(fixture: &Fixture) {
    fixture.store().connection().execute(
        "UPDATE team_sync_folders SET last_error='waiting for regular sync' WHERE project_id=?1",
        [A.id],
    ).unwrap();
    success(fixture.unlock(A, 120).await);
    let poll = locket_agent::spawn_team_sync_poll(fixture.state.clone());
    let delivered = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let delivered: bool = fixture.store().connection().query_row(
                "SELECT EXISTS(SELECT 1 FROM team_sync_outbox WHERE project_id=?1 AND delivered=1)
                    AND EXISTS(SELECT 1 FROM team_sync_folders WHERE project_id=?1 AND last_error IS NULL)",
                [A.id], |row| row.get(0),
            ).unwrap();
            if delivered {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await;
    poll.abort();
    delivered.unwrap();
}

#[tokio::test]
async fn corrupt_owner_reveal_and_cancellation_are_replaced_while_sync_continues() {
    let mut f = Exchange::new(DeliveryHint::Folder);
    queue_regular_package(&mut f);
    let attempt = f.begin();
    service::put_message(&f.folder, &f.request(&attempt), None).unwrap();
    let id = service::id_text(&f.code.ctx.invite_id);
    let path = f.folder.join(format!("join-reveal-{id}.lkrev"));
    fs::write(&path, b"corrupt reveal").unwrap();
    background_sync_delivers_regular_package(&f.fixture).await;
    assert_eq!(Message::decode(&fs::read(&path).unwrap()).unwrap(), f.reveal());

    let cancellation = service::reject_invite(
        &mut f.owner,
        A.id,
        &f.code.ctx.invite_id,
        &MASTER,
        &f.signer,
        true,
        f.start,
    )
    .unwrap();
    let reject = f.folder.join(format!("join-reject-{id}-owner.lkrej"));
    fs::write(&reject, b"stale cancellation").unwrap();
    f.poll();
    assert!(!path.exists());
    assert_eq!(Message::decode(&fs::read(reject).unwrap()).unwrap(), cancellation);
}

#[tokio::test]
async fn failed_grant_check_leaves_other_invites_and_background_sync_running() {
    let mut f = Exchange::new(DeliveryHint::Folder);
    queue_regular_package(&mut f);
    let other = f.invite("second", f.start + 200).unwrap();
    let attempt = f.begin();
    assert!(f.deliver(&f.request(&attempt)));
    let reveal = f.reveal();
    let peer = f.peer(&attempt, &reveal);
    let confirmation = f.confirm(&attempt, &reveal);
    f.approve(peer.transcript).await;
    f.owner
        .connection()
        .execute("UPDATE profiles SET name='renamed' WHERE id=?1", [A.profile])
        .unwrap();
    service::put_message(&f.folder, &confirmation, Some(&f.receiver_id)).unwrap();
    let request = Request::new(&other.ctx, f.receiver_id.clone(), [55; 32]).unwrap();
    service::put_message(
        &f.folder,
        &Message::sign(Body::Request(request), &f.joiner).unwrap(),
        None,
    )
    .unwrap();

    background_sync_delivers_regular_package(&f.fixture).await;
    let row = f.row();
    assert_eq!(row.status, "bound");
    assert!(row.last_error.unwrap().contains("invite profile scope changed"));
    assert!(!f.enrolled() && !f.queued());
    assert_eq!(f.owner.join_invite(A.id, &other.ctx.invite_id).unwrap().unwrap().status, "bound");
}

#[tokio::test]
async fn background_sync_runs_even_when_pairing_cannot_read_its_invites() {
    let mut f = Exchange::new(DeliveryHint::Folder);
    queue_regular_package(&mut f);
    f.owner.connection().execute("UPDATE team_join_invites SET code=X'00'", []).unwrap();
    background_sync_delivers_regular_package(&f.fixture).await;
}

#[test]
fn a_crowded_invite_binds_and_prunes_without_blocking_other_invites() {
    let mut f = Exchange::new(DeliveryHint::Folder);
    let attempt = f.begin();
    let request = f.request(&attempt);
    let id = service::id_text(&f.code.ctx.invite_id);
    for i in 0..300 {
        let sender = format!("{i:08x}");
        assert!(sender.as_str() < &f.receiver_id.fingerprint[..8]);
        fs::write(f.folder.join(format!("join-request-{id}-{sender}.lkreq")), b"invalid").unwrap();
    }
    service::put_message(&f.folder, &request, None).unwrap();
    let other = f.invite("second", f.start + 200).unwrap();
    let other_request = Request::new(&other.ctx, f.receiver_id.clone(), [55; 32]).unwrap();
    service::put_message(
        &f.folder,
        &Message::sign(Body::Request(other_request), &f.joiner).unwrap(),
        None,
    )
    .unwrap();
    f.poll();
    assert_eq!(f.row().request, Some(request.encode().unwrap()));
    assert_eq!(f.owner.join_invite(A.id, &other.ctx.invite_id).unwrap().unwrap().status, "bound");

    service::reject_invite(
        &mut f.owner,
        A.id,
        &f.code.ctx.invite_id,
        &MASTER,
        &f.signer,
        true,
        f.start,
    )
    .unwrap();
    let prefix = format!("join-request-{id}-");
    let count = |folder: &Path| {
        fs::read_dir(folder)
            .unwrap()
            .flatten()
            .filter(|entry| entry.file_name().to_string_lossy().starts_with(&prefix))
            .count()
    };
    f.poll();
    assert!((1..301).contains(&count(&f.folder)));
    f.poll();
    assert_eq!(count(&f.folder), 0);
}

#[tokio::test]
async fn owner_can_approve_from_sqlite_when_exchange_folder_is_missing() {
    let mut f = Exchange::new(DeliveryHint::Folder);
    let attempt = f.begin();
    assert!(f.deliver(&f.request(&attempt)));
    let reveal = f.reveal();
    let peer = f.peer(&attempt, &reveal);
    let confirmation = f.confirm(&attempt, &reveal);
    assert!(f.deliver(&confirmation));
    fs::remove_dir(&f.folder).unwrap();
    success(f.fixture.unlock(A, 120).await);
    let approval = success(f.approve_response(peer.transcript, true).await);
    let message = "delivery pending: could not write first package to shared folder; retry sync";
    assert_eq!(approval, json!({"approved": true, "delivered": false, "delivery_error": message}));
    assert_eq!(f.row().status, "used");
    assert_eq!(f.row().last_error.as_deref(), Some(message));
    assert!(f.enrolled() && f.queued());
    assert_eq!(f.verifier.0.lock().unwrap().len(), 1);

    let list = RequestEnvelope::new(
        "list-invites",
        AgentMethod::ListJoinInvites,
        json!({"project_id": A.id}),
    );
    let pending = || async {
        success(
            locket_agent::dispatch_with_peer(&list, &f.fixture.state, Some(f.fixture.peer())).await,
        )
    };
    assert_eq!(pending().await["invites"][0]["last_error"], message);
    fs::create_dir(&f.folder).unwrap();
    assert_eq!(pending().await["invites"][0]["last_error"], serde_json::Value::Null);
    assert_eq!(f.row().last_error, None);
    assert!(f.delivered());
}

#[test]
fn invite_rejects_member_device_and_pending_label_collisions() {
    let mut f = Exchange::new(DeliveryHint::Manual);
    f.owner
        .insert_team_member("former", "trace-team", None, "former member", "developer", 1)
        .unwrap();
    f.owner.remove_team_member("former", 2).unwrap();
    let device = f.receiver.get_active_local_device(A.id).unwrap().unwrap();
    f.owner
        .insert_device(&locket_store::DeviceRecord {
            name: "another device".into(),
            local: false,
            ..device
        })
        .unwrap();
    for (label, reason) in [
        ("owner", "team member"),
        ("former member", "team member"),
        ("another device", "active device"),
        ("developerA", "pending invite"),
    ] {
        assert!(f.invite(label, f.start + 180).unwrap_err().to_string().contains(reason));
    }
    let attempt = f.begin();
    assert!(f.deliver(&f.request(&attempt)));
    assert!(
        f.invite("developerA", f.start + 180).unwrap_err().to_string().contains("pending invite")
    );
}

#[tokio::test]
async fn late_name_collision_reports_retryable_finalization_and_preserves_evidence() {
    let mut f = Exchange::new(DeliveryHint::Manual);
    let attempt = f.begin();
    assert!(f.deliver(&f.request(&attempt)));
    let reveal = f.reveal();
    let peer = f.peer(&attempt, &reveal);
    let confirm = f.confirm(&attempt, &reveal);
    f.approve(peer.transcript).await;
    f.owner.insert_team_member("late", "trace-team", None, "developerA", "developer", 1).unwrap();
    let err = service::receive(
        &mut f.owner,
        A.id,
        &f.code.ctx.invite_id,
        &MASTER,
        &f.signer,
        &confirm,
        || Ok(f.start),
        None,
    )
    .unwrap_err();
    assert!(err.to_string().contains("name is already used by a team member"));
    assert!(!f.enrolled() && !f.queued());
    let row = f.row();
    assert_eq!(row.status, "bound");
    assert_eq!(row.approval, Some(peer.transcript));
    assert_eq!(row.confirmation, Some(confirm.encode().unwrap()));
    assert!(row.last_error.unwrap().contains("will retry"));
    f.owner
        .connection()
        .execute("UPDATE team_members SET display_name='other' WHERE id='late'", [])
        .unwrap();
    f.poll();
    assert!(f.enrolled() && f.queued());
    assert_eq!(f.row().status, "used");
    assert!(f.row().last_error.is_none());
}

#[tokio::test]
async fn dangerous_grant_requires_consent_and_applies_only_with_saved_consent() {
    for saved_consent in [true, false] {
        let mut f = Exchange::with_grant(DeliveryHint::Manual, 31, 34, true);
        let attempt = f.begin();
        assert!(f.deliver(&f.request(&attempt)));
        let reveal = f.reveal();
        let peer = f.peer(&attempt, &reveal);
        let decide = |store: &mut Store, yes, consent| {
            service::decide(
                store,
                &attempt,
                &reveal,
                &RECEIVER_MASTER,
                &RECEIVER_SEALING,
                &f.joiner,
                yes,
                consent,
                f.start,
            )
        };
        let error = decide(&mut f.receiver, true, false).unwrap_err();
        assert!(error.to_string().contains("dangerous profiles require explicit approval"));
        assert!(service::load_attempt(&f.receiver, A.id).unwrap().unwrap().approval.is_none());
        let confirmation = decide(&mut f.receiver, true, true).unwrap();
        if !saved_consent {
            // Simulate an approval stored before explicit consent was recorded.
            let mut peer_json: serde_json::Value = serde_json::to_value(&peer).unwrap();
            peer_json.as_object_mut().unwrap().remove("allow_dangerous_grant");
            f.receiver
                .connection()
                .execute(
                    "UPDATE team_join_attempts SET peer=?1",
                    [serde_json::to_vec(&peer_json).unwrap()],
                )
                .unwrap();
        }
        f.approve(peer.transcript).await;
        assert!(f.verifier.0.lock().unwrap()[0].reason.contains("default (dangerous)"));
        assert!(f.deliver(&confirmation));
        let package = f.package();
        // The current folder setting must not substitute for saved grant consent.
        let result = service::apply_join(
            &mut f.receiver,
            A.id,
            &package,
            &RECEIVER_MASTER,
            &RECEIVER_SEALING,
            !saved_consent,
            &f.key_root,
            || Ok(f.start),
        )
        .unwrap();
        assert_eq!(result.pending_profiles, usize::from(!saved_consent));
        if saved_consent {
            assert!(f.receiver.get_profile_by_name(A.id, "default").unwrap().unwrap().dangerous);
        }
    }
}

#[tokio::test]
async fn honest_completion_persisted_request_and_first_package_queued_atomically() {
    let mut f = Exchange::new(DeliveryHint::Folder);
    let mut trace = Trace::default();
    f.trace_row(&mut trace, "init", false, false);

    let attempt = f.begin();
    let request = f.request(&attempt);
    service::put_message(&f.folder, &request, None).unwrap();
    f.trace_row(&mut trace, "request", false, false);
    let resumed = f.begin();
    assert_eq!(request, f.request(&resumed));
    f.trace_row(&mut trace, "resume", true, false);

    f.poll();
    let reveal = service::folder_messages(&f.folder, &f.code.ctx.invite_id)
        .unwrap()
        .into_iter()
        .find(|message| matches!(message.body, Body::Reveal(_)))
        .unwrap();
    f.trace_row(&mut trace, "bind", true, false);
    let peer = f.peer(&attempt, &reveal);
    f.trace_row(&mut trace, "reveal", true, true);

    success(f.fixture.unlock(A, 120).await);
    let bare = RequestEnvelope::new(
        "pairing",
        AgentMethod::ApproveJoin,
        json!({
            "project_id": A.id, "invite_id": f.code.ctx.invite_id, "approved": true,
        }),
    );
    let peer_identity = f.fixture.peer();
    assert_eq!(
        denial(
            locket_agent::dispatch_with_peer(&bare, &f.fixture.state, Some(peer_identity)).await
        ),
        "ProtocolError"
    );
    assert_eq!(denial(f.approve_response(peer.transcript, false).await), "AccessDenied");
    assert_eq!(denial(f.approve_response([0; 32], true).await), "AccessDenied");
    assert!(f.verifier.0.lock().unwrap().is_empty());
    let approval = success(f.approve_response(peer.transcript, true).await);
    assert_eq!(approval, json!({"approved": true}));
    let approvals = f.verifier.0.lock().unwrap().clone();
    assert_eq!(approvals.len(), 1);
    assert_eq!(
        approvals[0].reason,
        format!(
            "approve developerA (device {}) joining Locket project {} (team Trace Team) as developer with profiles {}; phrase {}",
            &f.receiver_id.fingerprint[..12],
            A.label,
            f.code.ctx.profiles[0].name,
            phrase(&peer.transcript).unwrap(),
        ),
    );
    assert!(!f.enrolled());
    assert!(!f.queued());
    f.trace_row(&mut trace, "ownerApprove", true, true);
    let decision = f.confirm(&attempt, &reveal);
    service::put_message(&f.folder, &decision, Some(&f.receiver_id)).unwrap();
    f.trace_row(&mut trace, "joinerApprove", true, true);

    f.poll();
    assert!(f.enrolled() && f.queued());
    assert_eq!(f.row().status, "used");
    assert!(f.row().owner_nonce.is_none());
    assert_eq!(service::folder_messages(&f.folder, &f.code.ctx.invite_id).unwrap(), []);
    let version: i64 = f
        .owner
        .connection()
        .query_row(
            "SELECT statement_version FROM team_sync_outbound WHERE project_id=?1 AND recipient=?2",
            (A.id, &f.receiver_id.fingerprint),
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(version, 2);
    f.trace_row(&mut trace, "finalize", true, true);

    assert_eq!(team_sync::flush_outbox(&f.owner, A.id).unwrap(), 1);
    f.trace_row(&mut trace, "publish", true, true);
    let accepted = service::load_attempt(&f.receiver, A.id).unwrap().unwrap();
    let config = team_sync::TransportConfig::Folder { path: f.folder.to_str().unwrap().into() };
    let candidates = team_sync::list_and_read_join_packages_for_recipient(
        &config,
        None,
        &f.receiver_id.fingerprint,
    )
    .unwrap();
    let bytes = service::select_package(
        candidates.map(|row| row.map(|(_, bytes)| bytes)),
        &accepted,
        &RECEIVER_SEALING,
        f.start,
        false,
    )
    .unwrap()
    .unwrap();
    f.apply(&bytes, f.start).unwrap();
    assert!(service::load_attempt(&f.receiver, A.id).unwrap().is_none());
    assert_eq!(team_sync::status(&f.receiver, A.id).unwrap().epoch, 1);
    f.trace_row(&mut trace, "pin", true, true);
    trace.emit("TeamPairing");
}

#[test]
fn persisted_request_refuses_resume_replacement_and_another_invite() {
    let mut f = Exchange::new(DeliveryHint::Manual);
    let request = f.begin().request;
    assert_eq!(f.begin().request, request);
    let mut replacement = f.code.clone();
    replacement.commitment[0] ^= 1;
    assert!(service::check_join_preflight(&f.receiver, A.id, &replacement, f.start).is_err());
    replacement.ctx.invite_id = [1; 16];
    assert!(service::check_join_preflight(&f.receiver, A.id, &replacement, f.start).is_err());
    assert_eq!(f.begin().request, request);
}

#[test]
fn single_device_binding_ignores_multiple_requests_same_device_rebind_and_foreign_messages() {
    let mut f = Exchange::new(DeliveryHint::Manual);
    let attempt = f.begin();
    let request = f.request(&attempt);
    for ctx in [
        Context { project_id: B.id.into(), ..f.code.ctx.clone() },
        Context { invite_id: [1; 16], ..f.code.ctx.clone() },
    ] {
        let replay = Message::sign(
            Body::Request(Request::new(&ctx, f.receiver_id.clone(), [2; 32]).unwrap()),
            &f.joiner,
        )
        .unwrap();
        assert!(!f.deliver(&replay));
        assert_eq!(f.row().status, "open");
    }
    assert!(f.deliver(&request));
    let reveal = f.reveal();
    let attacker = SigningKey::from_bytes(&[48; 32]);
    let other = team_device("other", &attacker, &[49; 32]);
    for (device, key) in [(other, attacker), (f.receiver_id.clone(), f.joiner.clone())] {
        let second =
            Message::sign(Body::Request(Request::new(&f.code.ctx, device, [2; 32]).unwrap()), &key)
                .unwrap();
        assert!(!f.deliver(&second));
        assert_eq!(f.reveal(), reveal);
    }
    let peer = f.peer(&attempt, &reveal);
    for decision in [
        Decision { project_id: B.id.into(), ..Decision::new(&f.code.ctx, peer.transcript) },
        Decision { invite_id: [3; 16], ..Decision::new(&f.code.ctx, peer.transcript) },
        Decision::new(&f.code.ctx, [4; 32]),
    ] {
        let message = Message::sign(Body::Confirm(decision), &f.joiner).unwrap();
        assert!(!f.deliver(&message));
        assert!(f.row().confirmation.is_none());
    }
}

#[tokio::test]
async fn invite_active_at_mutation_revoke_or_expire_between_evidence_and_finalize() {
    for revoke in [false, true] {
        let mut f = Exchange::new(DeliveryHint::Manual);
        let attempt = f.begin();
        assert!(f.deliver(&f.request(&attempt)));
        let reveal = f.reveal();
        let peer = f.peer(&attempt, &reveal);
        let decision = f.confirm(&attempt, &reveal);
        f.approve(peer.transcript).await;
        let reads = std::cell::Cell::new(0);
        let other_store = std::cell::RefCell::new(f.fixture.store());
        let cancel_error = std::cell::RefCell::new(None);
        let id = f.code.ctx.invite_id;
        let result = service::receive(
            &mut f.owner,
            A.id,
            &id,
            &MASTER,
            &f.signer,
            &decision,
            || {
                if reads.replace(reads.get() + 1) == 0 {
                    return Ok(f.start);
                }
                if revoke {
                    // An independent connection cancels after accepting the confirmation and
                    // before the finalization transaction reads the invite.
                    if let Ok(mut store) = other_store.try_borrow_mut() {
                        *cancel_error.borrow_mut() = service::reject_invite(
                            &mut store, A.id, &id, &MASTER, &f.signer, true, f.start,
                        )
                        .err();
                    }
                    Ok(f.start)
                } else {
                    Ok(f.code.ctx.expires + 1)
                }
            },
            None,
        );
        assert!(cancel_error.into_inner().is_none());
        assert!(result.unwrap() && !f.enrolled() && !f.queued());
        if !revoke {
            f.owner.expire_join_invites(A.id, f.code.ctx.expires + 1).unwrap();
        }
        assert!(!f.deliver(&decision));
        assert!(!f.enrolled() && f.row().owner_nonce.is_none());
    }
}

#[tokio::test]
async fn first_package_queued_atomically_rolls_back_and_manual_round_trip_late_pin() {
    let mut f = Exchange::new(DeliveryHint::S3 {
        bucket: "test".into(),
        region: "us-east-1".into(),
        prefix: "app".into(),
        endpoint: None,
        path_style: false,
    });
    let attempt = f.begin();
    assert!(attempt.folder.is_none());
    let pasted = |m: &Message| Message::from_paste(&m.paste_block().unwrap()).unwrap();
    assert!(f.deliver(&pasted(&f.request(&attempt))));
    let reveal = pasted(&f.reveal());
    let peer = f.peer(&attempt, &reveal);
    let confirm = pasted(&f.confirm(&attempt, &reveal));
    f.approve(peer.transcript).await;
    f.owner
        .connection()
        .execute_batch(
            "CREATE TEMP TRIGGER fail_publication BEFORE INSERT ON team_sync_publications
         BEGIN SELECT RAISE(ABORT, 'fixture failure'); END;",
        )
        .unwrap();
    assert!(
        service::receive(
            &mut f.owner,
            A.id,
            &f.code.ctx.invite_id,
            &MASTER,
            &f.signer,
            &confirm,
            || Ok(f.start),
            None
        )
        .is_err()
    );
    assert!(!f.enrolled() && !f.queued());
    assert_eq!(f.row().status, "bound");
    assert!(f.row().owner_nonce.is_some());
    assert!(f.row().last_error.unwrap().contains("will retry"));
    for table in ["team_sync_outbound", "team_sync_publications", "team_join_provenance"] {
        let count: i64 = f
            .owner
            .connection()
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
    f.owner.connection().execute_batch("DROP TRIGGER fail_publication").unwrap();
    f.poll();
    assert!(f.enrolled() && f.queued());
    let bytes = f.package();
    assert!(f.apply(&bytes, f.code.ctx.cutoff()).is_err());
    let delivered_late = f.code.ctx.expires + 6 * 86400;
    assert_eq!(
        team_sync::publish(&mut f.owner, A.id, &MASTER, &f.signer, delivered_late).unwrap(),
        1
    );
    let refreshed = f.package();
    let accepted = service::load_attempt(&f.receiver, A.id).unwrap().unwrap();
    let bytes = service::select_package(
        [Ok(bytes), Ok(refreshed.clone())],
        &accepted,
        &RECEIVER_SEALING,
        delivered_late,
        false,
    )
    .unwrap()
    .unwrap();
    assert_eq!(bytes, refreshed);
    f.apply(&bytes, delivered_late).unwrap();
    assert_eq!(team_sync::status(&f.receiver, A.id).unwrap().epoch, 2);
    assert!(service::load_attempt(&f.receiver, A.id).unwrap().is_none());
    // No stored transport or credentials are needed for the pairing or first package.
    for table in ["team_sync_folders", "team_sync_credentials"] {
        let count: i64 = f
            .receiver
            .connection()
            .query_row(&format!("SELECT count(*) FROM {table}"), [], |r| r.get(0))
            .unwrap();
        assert_eq!(count, 0);
    }
}

#[tokio::test]
async fn pinned_owner_confirmed_rejects_missing_approval_wrong_provenance_and_equivocation() {
    let mut f = Exchange::new(DeliveryHint::Manual);
    let attempt = f.begin();
    assert!(f.deliver(&f.request(&attempt)));
    let reveal = f.reveal();
    let peer = f.peer(&attempt, &reveal);
    // Model a joiner signing key controlled by a peer who did not record local approval.
    let decision =
        Message::sign(Body::Confirm(Decision::new(&f.code.ctx, peer.transcript)), &f.joiner)
            .unwrap();
    assert!(f.deliver(&decision));
    f.approve(peer.transcript).await;
    let bytes = f.package();
    assert!(f.apply(&bytes, f.start).is_err());
    assert_eq!(team_sync::status(&f.receiver, A.id).unwrap().epoch, 0);
    f.confirm(&attempt, &reveal);
    let accepted = service::load_attempt(&f.receiver, A.id).unwrap().unwrap();
    let signed = SignedStatement::open(&bytes, &RECEIVER_SEALING).unwrap();
    let mut statement: TeamStatement = serde_json::from_slice(&signed.statement).unwrap();
    let publishing_key = f.signer.clone();
    let recipient_key = f.receiver_id.sealing_key;
    let seal = |s: &TeamStatement| {
        SignedStatement::sign(s, &publishing_key).unwrap().seal(&recipient_key).unwrap()
    };
    let provenance = statement.join_provenance.unwrap();
    statement.join_provenance.as_mut().unwrap().transcript_hash[0] ^= 1;
    assert!(f.apply(&seal(&statement), f.start).is_err());
    statement.join_provenance = Some(provenance);
    statement.nonce[0] ^= 1;
    assert!(
        service::select_package(
            [Ok(bytes.clone()), Ok(seal(&statement))],
            &accepted,
            &RECEIVER_SEALING,
            f.start,
            false
        )
        .is_err()
    );
    statement.epoch = 2;
    statement.previous_digest = locket_core::team_package::digest(&signed.statement);
    let later = seal(&statement);
    assert_eq!(
        service::select_package(
            [Ok(bytes), Ok(later.clone())],
            &accepted,
            &RECEIVER_SEALING,
            f.start,
            false
        )
        .unwrap(),
        Some(later.clone())
    );
    f.apply(&later, f.start).unwrap();
    assert_eq!(team_sync::status(&f.receiver, A.id).unwrap().epoch, 2);
}

#[test]
fn owner_rejection_before_reveal_removes_nonce_and_approved_attempt_is_single_use() {
    let mut f = Exchange::new(DeliveryHint::Manual);
    let attempt = f.begin();
    let cancel = service::reject_invite(
        &mut f.owner,
        A.id,
        &f.code.ctx.invite_id,
        &MASTER,
        &f.signer,
        true,
        f.start,
    )
    .unwrap();
    assert!(
        service::stop_on_owner_reject(
            &mut f.receiver,
            &attempt,
            &RECEIVER_MASTER,
            &cancel,
            f.start
        )
        .unwrap()
    );
    assert!(
        !service::stop_on_owner_reject(
            &mut f.receiver,
            &attempt,
            &RECEIVER_MASTER,
            &cancel,
            f.start
        )
        .unwrap()
    );
    assert!(service::load_attempt(&f.receiver, A.id).unwrap().is_none());
    assert!(f.row().owner_nonce.is_none());
    assert!(!f.enrolled());

    let mut f = Exchange::new(DeliveryHint::Manual);
    let attempt = f.begin();
    assert!(f.deliver(&f.request(&attempt)));
    let reveal = f.reveal();
    let confirmation = f.confirm(&attempt, &reveal);
    let approved = f.begin();
    assert_eq!(approved.approval.as_ref().unwrap().1, confirmation);
    let repeated = service::decide(
        &mut f.receiver,
        &approved,
        &reveal,
        &RECEIVER_MASTER,
        &RECEIVER_SEALING,
        &f.joiner,
        false,
        false,
        f.start,
    );
    assert!(repeated.is_err());
    assert_eq!(f.begin().approval.unwrap().1, confirmation);
}

#[test]
fn populated_local_profile_collision_refuses_reveal_before_prompt() {
    let mut f = Exchange::new(DeliveryHint::Manual);
    let attempt = f.begin();
    let request = f.request(&attempt);
    assert!(f.deliver(&request));
    let reveal = f.reveal();
    f.receiver
        .insert_profile_if_absent("local-profile", A.id, &f.code.ctx.profiles[0].name, false, 1)
        .unwrap();
    f.receiver.connection().execute(
        "INSERT INTO secrets(id,project_id,profile_id,name,source,origin,required,current_version,state,created_at,updated_at)
         VALUES ('local-secret',?1,'local-profile','TOKEN','user-local','manual',0,1,'active',1,1)",
        [A.id],
    ).unwrap();
    assert!(
        service::read_reveal(&f.receiver, &attempt, &reveal, &RECEIVER_SEALING, f.start).is_err()
    );
    assert!(service::load_attempt(&f.receiver, A.id).unwrap().unwrap().approval.is_none());
    assert!(!f.enrolled());
}

#[tokio::test]
async fn v1_legacy_and_v2_paired_packages_are_published_per_recipient() {
    let mut f = Exchange::new(DeliveryHint::Manual);
    let legacy_sealing = [65; 32];
    let legacy = team_device("legacy", &SigningKey::from_bytes(&[66; 32]), &legacy_sealing);
    team_sync::add_recipient(
        &mut f.owner,
        A.id,
        &legacy,
        "legacy",
        "developer",
        &[A.profile.into()],
        f.start,
    )
    .unwrap();
    let attempt = f.begin();
    let request = f.request(&attempt);
    assert!(f.deliver(&request));
    let reveal = f.reveal();
    let peer = f.peer(&attempt, &reveal);
    let confirm = f.confirm(&attempt, &reveal);
    assert!(f.deliver(&confirm));
    f.approve(peer.transcript).await;
    let get_outbound = |recipient: &DeviceIdentity, sealing: &[u8; 32]| {
        let (version, bytes): (i64, Vec<u8>) = f.owner.connection().query_row(
            "SELECT b.statement_version,o.ciphertext FROM team_sync_outbound b
             JOIN team_sync_outbox o USING(project_id,recipient) WHERE b.project_id=?1 AND b.recipient=?2",
            (A.id, &recipient.fingerprint), |row| Ok((row.get(0)?,row.get(1)?)),
        ).unwrap();
        let signed = SignedStatement::open(&bytes, sealing).unwrap();
        let verified = signed.verify(&f.owner_id.fingerprint, A.id, recipient, f.start).unwrap();
        assert_eq!(i64::from(verified.statement.v), version);
        verified.statement
    };
    let v1 = get_outbound(&legacy, &legacy_sealing);
    let v2 = get_outbound(&f.receiver_id, &RECEIVER_SEALING);
    assert_eq!(v1.v, 1);
    assert!(v1.join_provenance.is_none());
    assert_eq!(v2.v, 2);
    assert_eq!(v2.join_provenance.unwrap().transcript_hash, peer.transcript);
    assert_eq!(v1.members, v2.members);
}

#[tokio::test]
async fn careless_completion_requires_both_local_evidence_paths_despite_mismatched_transcripts() {
    let mut real_owner = Exchange::with_keys(DeliveryHint::Manual, 31, 42);
    let mut substituted_owner = Exchange::with_keys(DeliveryHint::Manual, 43, 34);
    let attacker_as_joiner = real_owner.begin();
    let honest_joiner = substituted_owner.begin();
    let attacker_request = real_owner.request(&attacker_as_joiner);
    let honest_request = substituted_owner.request(&honest_joiner);
    assert!(real_owner.deliver(&attacker_request));
    assert!(substituted_owner.deliver(&honest_request));
    let real_reveal = real_owner.reveal();
    let substituted_reveal = substituted_owner.reveal();
    let real_peer = real_owner.peer(&attacker_as_joiner, &real_reveal);
    let substituted_peer = substituted_owner.peer(&honest_joiner, &substituted_reveal);

    assert_ne!(real_peer.transcript, substituted_peer.transcript);
    assert!(
        !real_owner.deliver(
            &Message::sign(
                Body::Confirm(Decision::new(&real_owner.code.ctx, substituted_peer.transcript)),
                &real_owner.joiner,
            )
            .unwrap()
        )
    );
    success(real_owner.fixture.unlock(A, 120).await);
    assert_eq!(
        denial(real_owner.approve_response(substituted_peer.transcript, true).await),
        "AccessDenied"
    );

    // The owner and joiner approve their own views despite comparing unequal transcripts.
    real_owner.approve(real_peer.transcript).await;
    let attacker_confirmation = real_owner.confirm(&attacker_as_joiner, &real_reveal);
    assert!(real_owner.deliver(&attacker_confirmation));
    assert!(real_owner.enrolled());
    assert_ne!(real_owner.receiver_id, honest_joiner.request.device);

    substituted_owner.approve(substituted_peer.transcript).await;
    let honest_confirmation = substituted_owner.confirm(&honest_joiner, &substituted_reveal);
    assert!(substituted_owner.deliver(&honest_confirmation));
    let package = substituted_owner.package();
    substituted_owner.apply(&package, substituted_owner.start).unwrap();
    let pinned: String = substituted_owner
        .receiver
        .connection()
        .query_row("SELECT owner_json FROM team_sync_anchors WHERE project_id=?1", [A.id], |row| {
            row.get(0)
        })
        .unwrap();
    let pinned: DeviceIdentity = serde_json::from_str(&pinned).unwrap();
    assert_eq!(pinned, substituted_owner.owner_id);
    assert_ne!(pinned, real_owner.owner_id);
}

#[tokio::test]
async fn joiner_cutoff_respected_closes_an_approved_attempt_even_with_a_valid_package() {
    let mut f = Exchange::new(DeliveryHint::Manual);
    let attempt = f.begin();
    let request = f.request(&attempt);
    assert!(f.deliver(&request));
    let reveal = f.reveal();
    let peer = f.peer(&attempt, &reveal);
    let confirmation = f.confirm(&attempt, &reveal);
    assert!(f.deliver(&confirmation));
    f.approve(peer.transcript).await;
    let package = f.package();
    let accepted = service::load_attempt(&f.receiver, A.id).unwrap().unwrap();
    let cutoff = f.code.ctx.cutoff();
    assert!(!service::expire_or_abandon(&mut f.receiver, &accepted, cutoff - 1, false).unwrap());
    let error = f.apply(&package, cutoff).unwrap_err();
    assert!(error.to_string().contains("provenance, identity, activity or timing mismatch"));
    assert!(service::load_attempt(&f.receiver, A.id).unwrap().unwrap().approval.is_some());
    assert!(service::expire_or_abandon(&mut f.receiver, &accepted, cutoff, false).unwrap());
    assert_eq!(
        f.receiver.join_attempt_status(A.id, &f.code.ctx.invite_id).unwrap().as_deref(),
        Some("expired")
    );
    assert_eq!(team_sync::status(&f.receiver, A.id).unwrap().epoch, 0);
}

#[tokio::test]
async fn dangerous_folder_join_flushes_first_package_and_offline_folder_preserves_terminal_history()
{
    let mut f = Exchange::with_grant(DeliveryHint::Folder, 41, 42, true);
    let attempt = f.begin();
    let request = f.request(&attempt);
    service::put_message(&f.folder, &request, Some(&f.receiver_id)).unwrap();
    f.poll();
    let reveal = service::folder_messages(&f.folder, &f.code.ctx.invite_id)
        .unwrap()
        .into_iter()
        .next()
        .unwrap();
    let peer = f.peer(&attempt, &reveal);
    let confirmation = service::decide(
        &mut f.receiver,
        &attempt,
        &reveal,
        &RECEIVER_MASTER,
        &RECEIVER_SEALING,
        &f.joiner,
        true,
        true,
        f.start,
    )
    .unwrap();
    service::put_message(&f.folder, &confirmation, Some(&f.receiver_id)).unwrap();
    f.poll();
    // ApproveJoin over the agent RPC finalizes AND immediately flushes the first .lkpkg
    // even though the folder was configured with allow_dangerous = false.
    success(f.fixture.unlock(A, 120).await);
    let approval = success(f.approve_response(peer.transcript, true).await);
    assert_eq!(approval, json!({"approved": true, "delivered": true}));
    assert_eq!(f.row().status, "used");
    let packages: Vec<_> = std::fs::read_dir(&f.folder)
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().ends_with(".lkpkg"))
        .collect();
    assert_eq!(
        packages.len(),
        1,
        "first package must be flushed immediately for dangerous profile"
    );

    // Re-polling after the shared folder goes offline must NOT mark historical used invites as errored.
    std::fs::remove_dir_all(&f.folder).unwrap();
    f.poll();
    assert_eq!(f.row().status, "used");
    assert_eq!(f.row().last_error, None);
}

#[tokio::test]
async fn approving_dev_join_flushes_only_the_approved_first_package()
-> Result<(), Box<dyn std::error::Error>> {
    const DEV: &str = "lk_prof_trace_dev";
    const PROD: &str = "lk_prof_trace_prod";
    let mut f = Exchange::new(DeliveryHint::Folder);
    for (id, name, dangerous) in [(DEV, "dev", false), (PROD, "prod", true)] {
        f.owner.insert_profile_if_absent(id, A.id, name, dangerous, 1)?;
        for (purpose, key) in
            [(KeyPurpose::ProfileSecret, [51; 32]), (KeyPurpose::ProfileFingerprint, [52; 32])]
        {
            team_sync::store_key(&f.owner, A.id, Some(id), purpose, &MASTER, &key, 1)?;
        }
    }
    f.code = service::create_invite(
        &mut f.owner,
        A.id,
        &MASTER,
        "Dev joiner",
        "developer",
        vec![GrantedProfile { id: DEV.into(), name: "dev".into(), dangerous: false }],
        DeliveryHint::Folder,
        false,
        &f.key_root,
        f.start + 180,
        f.start,
    )?;
    let prod = team_device("prod-member", &SigningKey::from_bytes(&[53; 32]), &[54; 32]);
    team_sync::add_recipient(
        &mut f.owner,
        A.id,
        &prod,
        "Prod member",
        "developer",
        &[PROD.into()],
        f.start,
    )?;
    assert_eq!(team_sync::publish(&mut f.owner, A.id, &MASTER, &f.signer, f.start)?, 1);

    let attempt = f.begin();
    let request = f.request(&attempt);
    assert!(f.deliver(&request));
    let reveal = f.reveal();
    let peer = f.peer(&attempt, &reveal);
    let confirmation = f.confirm(&attempt, &reveal);
    assert!(f.deliver(&confirmation));
    f.approve(peer.transcript).await;
    assert_eq!(f.row().status, "used");
    let assert_delivery = |store: &Store| -> Result<(), Box<dyn std::error::Error>> {
        let mut rows = store.connection().prepare(
            "SELECT recipient, filename, delivered FROM team_sync_outbox WHERE project_id=?1",
        )?;
        let rows = rows.query_map([A.id], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, String>(1)?, row.get::<_, bool>(2)?))
        })?;
        let mut counts = (0, 0);
        for row in rows {
            let (recipient, filename, delivered) = row?;
            let in_folder = f.folder.join(filename).is_file();
            if recipient == prod.fingerprint {
                counts.0 += 1;
                assert!(!delivered && !in_folder);
            } else {
                counts.1 += 1;
                assert_eq!(recipient, f.receiver_id.fingerprint);
                assert!(delivered && in_folder);
            }
        }
        assert_eq!(counts, (2, 1), "queued prod checkpoints and dev first package");
        Ok(())
    };
    assert_delivery(&f.owner)?;

    let list = RequestEnvelope::new(
        "list-invites",
        AgentMethod::ListJoinInvites,
        json!({"project_id": A.id}),
    );
    success(
        locket_agent::dispatch_with_peer(&list, &f.fixture.state, Some(f.fixture.peer())).await,
    );
    assert_delivery(&f.owner)?;
    assert!(matches!(
        team_sync::sync_folder(&mut f.owner, A.id, &MASTER, f.start),
        Err(team_sync::SyncError::Rejected(message)) if message.contains("explicit folder consent")
    ));
    assert_delivery(&f.owner)?;
    assert_eq!(team_sync::status(&f.owner, A.id)?.last_error, None);
    Ok(())
}
