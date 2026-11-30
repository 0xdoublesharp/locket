#![allow(clippy::unwrap_used)]
use super::*;

fn fixture() -> (Code, Reveal, SigningKey, SigningKey) {
    let owner_key = SigningKey::from_bytes(&[1; 32]);
    let joiner_key = SigningKey::from_bytes(&[2; 32]);
    let owner = DeviceIdentity::new("owner".into(), owner_key.verifying_key().to_bytes(), [3; 32]);
    let joiner =
        DeviceIdentity::new("joiner".into(), joiner_key.verifying_key().to_bytes(), [4; 32]);
    let ctx = Context {
        v: 1,
        project_id: "project".into(),
        team_id: "team".into(),
        invite_id: [5; 16],
        owner_fingerprint: owner.fingerprint.clone(),
        expires: 1000,
        delivery_hint: DeliveryHint::Folder,
        role: "developer".into(),
        profiles: vec![GrantedProfile { id: "p1".into(), name: "dev".into(), dangerous: false }],
    };
    let owner_nonce = [6; 32];
    let code = Code::new(ctx, &owner_nonce).unwrap();
    let request = Request::new(&code.ctx, joiner, [7; 32]).unwrap();
    let reveal = Reveal { request, owner, owner_nonce, sealed_names: vec![8] };
    (code, reveal, owner_key, joiner_key)
}

#[test]
fn phrase_vector_uses_first_four_big_endian_eleven_bit_slices() {
    assert_eq!(WORDS.lines().count(), 2048);
    assert_eq!(phrase(&[0; 32]).unwrap(), "fence-delay-edge-dynamic");
}

#[test]
fn copied_commitment_binds_context_including_against_nonce_only_commitment() {
    let (mut code, mut reveal, _, _) = fixture();
    code.ctx.delivery_hint = DeliveryHint::Manual;
    reveal.request.context_hash = code.ctx.hash().unwrap();
    assert!(reveal.transcript(&code, &reveal.request).is_err());
    code.commitment = hash(b"locket-join-commit-v1", &[&reveal.owner_nonce]).unwrap();
    assert!(reveal.transcript(&code, &reveal.request).is_err());
}

#[test]
fn changed_context_changes_phrase() {
    let (code, reveal, _, _) = fixture();
    let original = reveal.transcript(&code, &reveal.request).unwrap();
    for change in [
        Context { expires: 1001, ..code.ctx.clone() },
        Context { delivery_hint: DeliveryHint::Manual, ..code.ctx.clone() },
        Context { role: "maintainer".into(), ..code.ctx.clone() },
        Context { team_id: "other".into(), ..code.ctx.clone() },
        Context {
            profiles: vec![GrantedProfile { id: "p2".into(), name: "ops".into(), dangerous: true }],
            ..code.ctx.clone()
        },
    ] {
        let changed = Code::new(change, &reveal.owner_nonce).unwrap();
        assert!(reveal.transcript(&changed, &reveal.request).is_err());
        let mut new_reveal = reveal.clone();
        new_reveal.request.context_hash = changed.ctx.hash().unwrap();
        let new = new_reveal.transcript(&changed, &new_reveal.request).unwrap();
        assert_ne!(phrase(&original).unwrap(), phrase(&new).unwrap());
    }
    let mut changed = code;
    changed.ctx.owner_fingerprint = "0".repeat(64);
    assert!(reveal.transcript(&changed, &reveal.request).is_err());
}

#[test]
fn foreign_messages_rejected_and_owner_reject_verifies_before_reveal() {
    let (code, reveal, owner_key, joiner_key) = fixture();
    for ctx in [
        Context { project_id: "other".into(), ..code.ctx.clone() },
        Context { invite_id: [0; 16], ..code.ctx.clone() },
    ] {
        assert!(!reveal.request.matches(&ctx).unwrap());
        assert!(
            reveal
                .transcript(&Code::new(ctx.clone(), &reveal.owner_nonce).unwrap(), &reveal.request)
                .is_err()
        );
        let rejection = OwnerReject::new(&code.ctx, reveal.owner.clone()).unwrap();
        let message = Message::sign(Body::OwnerReject(rejection.clone()), &owner_key).unwrap();
        message.verify(&reveal.owner).unwrap();
        assert!(rejection.matches(&code.ctx).unwrap());
        assert!(!rejection.matches(&ctx).unwrap());
    }
    let t = reveal.transcript(&code, &reveal.request).unwrap();
    let decision = Decision::new(&code.ctx, t);
    let mut message = Message::sign(Body::Confirm(decision.clone()), &joiner_key).unwrap();
    message.verify(&reveal.request.device).unwrap();
    message.body = Body::Reject(decision);
    assert!(message.verify(&reveal.request.device).is_err());
}

#[test]
fn signed_sealed_names_cannot_be_swapped() {
    let (_, mut reveal, owner_key, _) = fixture();
    let mut message = Message::sign(Body::Reveal(reveal.clone()), &owner_key).unwrap();
    message.verify(&reveal.owner).unwrap();
    reveal.sealed_names = vec![9];
    message.body = Body::Reveal(reveal.clone());
    assert!(message.verify(&reveal.owner).is_err());
}

#[test]
fn manual_round_trip_and_canonical_encodings() {
    let (code, reveal, _, key) = fixture();
    assert_eq!(Code::decode(&code.encode().unwrap()).unwrap(), code);
    let message = Message::sign(Body::Request(reveal.request.clone()), &key).unwrap();
    let read = Message::from_paste(&message.paste_block().unwrap()).unwrap();
    read.verify(&reveal.request.device).unwrap();
    assert_eq!(read, message);
    let mut bytes = message.encode().unwrap();
    bytes.push(b' ');
    assert!(Message::decode(&bytes).is_err());
}

#[test]
fn colliding_phrases_do_not_reuse_signed_approval_evidence() {
    let mut first = [0; 32];
    first[..8].copy_from_slice(&[0xd4, 0x76, 0x34, 0x2f, 0x8b, 0, 0, 0]);
    let mut second = [0; 32];
    second[..8].copy_from_slice(&[0x24, 0xb6, 0x5d, 0xbb, 0x21, 0x0f, 0, 0]);
    assert_ne!(first, second);
    assert_eq!(phrase(&first).unwrap(), phrase(&second).unwrap());

    let (code, reveal, _, joiner_key) = fixture();
    let mut confirmation =
        Message::sign(Body::Confirm(Decision::new(&code.ctx, first)), &joiner_key).unwrap();
    confirmation.verify(&reveal.request.device).unwrap();
    confirmation.body = Body::Confirm(Decision::new(&code.ctx, second));
    assert!(confirmation.verify(&reveal.request.device).is_err());
}

#[test]
fn delivery_hint_rejects_bidi_overrides() {
    let (mut code, reveal, _, _) = fixture();
    code.ctx.delivery_hint = DeliveryHint::S3 {
        bucket: "bucket\u{202e}evil".into(),
        region: "us-east-1".into(),
        prefix: "team/".into(),
        endpoint: None,
        path_style: false,
    };
    assert!(Code::new(code.ctx.clone(), &reveal.owner_nonce).is_err());
    code.ctx.delivery_hint =
        DeliveryHint::WebDav { url: "https://example.com/\u{2066}share".into() };
    assert!(Code::new(code.ctx, &reveal.owner_nonce).is_err());
}
