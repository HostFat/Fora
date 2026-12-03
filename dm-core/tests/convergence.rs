use ed25519_dalek::SigningKey;
use fora_dm_core::*;
use rand::rngs::OsRng;
use std::collections::HashSet;

#[derive(Clone)]
struct Fixture {
    params: DmParamsV1,
    creator_identity: SigningKey,
    creator_device: SigningKey,
    state: DmStateV1,
}

fn fixture() -> Fixture {
    let creator_identity = SigningKey::generate(&mut OsRng);
    let creator_device = SigningKey::generate(&mut OsRng);
    let state = DmStateV1::new(
        [1u8; 32],
        &creator_identity,
        &creator_device,
        [5u8; 32],
        vec![2u8; 1184],
        1_000,
    );
    Fixture {
        params: DmParamsV1::root([7u8; 32]),
        creator_identity,
        creator_device,
        state,
    }
}

fn invite(fixture: &mut Fixture, invite_id: [u8; 32], token: [u8; 32], now: i64) -> DmInvite {
    let invite = DmInvite::new(
        invite_id,
        &fixture.creator_identity,
        &token,
        now,
        now + 10_000,
        None,
    );
    fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                invites: Some(vec![invite.clone()]),
                ..Default::default()
            },
        )
        .expect("invite applies");
    invite
}

fn join(
    fixture: &mut Fixture,
    invite: &DmInvite,
    invitee_identity: &SigningKey,
    invitee_device: &SigningKey,
    now: i64,
) {
    let identity = identity_id(invitee_identity);
    let device = DmDevice {
        device_id: device_id(invitee_device),
        signing_key: invitee_device.verifying_key().to_bytes(),
        x25519_pk: [6u8; 32],
        kem_ek: vec![3u8; 1184],
        created_at: now,
        revoked_at: None,
    };
    let member = DmMember {
        identity,
        version: 0,
        role: DmRole::Member,
        joined_at: now,
        devices: vec![AuthorizedDmDevice::new(device, invitee_identity)],
        left_at: None,
        conversation_id: fixture.state.meta.conversation_id,
        join_token: None,
    };
    let mut used = invite.clone();
    used.mark_used(identity, now, &fixture.creator_identity);
    fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                members: Some(vec![AuthorizedDmMember::new(member, invitee_identity)]),
                invites: Some(vec![used]),
                ..Default::default()
            },
        )
        .expect("join applies");
}

fn message(
    fixture: &mut Fixture,
    author: &SigningKey,
    device: &SigningKey,
    text: &str,
    now: i64,
) -> AuthorizedDmMessage {
    let message = DmMessage {
        id: [0u8; 32],
        author: identity_id(author),
        device: device_id(device),
        key_version: 0,
        created_at: now,
        content_type: CONTENT_TYPE_TEXT,
        ciphertext: text.as_bytes().to_vec(),
        nonce: [0u8; 24],
        reply_to: None,
        declared_len: text.len() as u32,
    };
    let authorized = AuthorizedDmMessage::new(message, device);
    fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                messages: Some(vec![authorized.clone()]),
                ..Default::default()
            },
        )
        .expect("message applies");
    authorized
}

#[test]
fn state_summary_and_delta_round_trip() {
    let fixture = fixture();
    let bytes = encode(&fixture.state).unwrap();
    assert!(bytes.len() <= MAX_STATE_BYTES);
    let decoded = decode_state(&bytes).unwrap();
    assert_eq!(decoded, fixture.state);

    let summary = fixture.state.summarize();
    let summary_bytes = encode(&summary).unwrap();
    let decoded_summary = decode_summary(&summary_bytes).unwrap();
    assert_eq!(
        decoded_summary.state_version,
        fixture.state.meta.state_version
    );

    let delta = fixture
        .state
        .delta(&DmStateSummaryV1::default())
        .expect("a fresh summary gets a full delta");
    let delta_bytes = encode(&delta).unwrap();
    let decoded_delta = decode_delta(&delta_bytes).unwrap();
    assert_eq!(decoded_delta.members.unwrap().len(), 1);
}

#[test]
fn the_creator_state_verifies() {
    let fixture = fixture();
    fixture.state.verify(&fixture.params).unwrap();
    assert_eq!(fixture.state.members.members.len(), 1);
    assert_eq!(fixture.state.meta.state_version, 1);
}

#[test]
fn an_invite_adds_the_second_member() {
    let mut fixture = fixture();
    let token = [9u8; 32];
    let invite = invite(&mut fixture, [4u8; 32], token, 1_100);
    let invitee_identity = SigningKey::generate(&mut OsRng);
    let invitee_device = SigningKey::generate(&mut OsRng);
    join(
        &mut fixture,
        &invite,
        &invitee_identity,
        &invitee_device,
        1_200,
    );

    assert_eq!(fixture.state.members.members.len(), 2);
    fixture.state.verify(&fixture.params).unwrap();
    let stored = fixture
        .state
        .invites
        .invites
        .iter()
        .find(|entry| entry.invite_id == invite.invite_id)
        .unwrap();
    assert!(stored.used_at.is_some());
    assert_eq!(stored.used_by, Some(identity_id(&invitee_identity)));
}

#[test]
fn messages_round_trip_and_duplicates_are_ignored() {
    let mut fixture = fixture();
    let invite = invite(&mut fixture, [4u8; 32], [9u8; 32], 1_100);
    let invitee_identity = SigningKey::generate(&mut OsRng);
    let invitee_device = SigningKey::generate(&mut OsRng);
    join(
        &mut fixture,
        &invite,
        &invitee_identity,
        &invitee_device,
        1_200,
    );

    let creator_identity = fixture.creator_identity.clone();
    let creator_device = fixture.creator_device.clone();
    let sent = message(
        &mut fixture,
        &creator_identity,
        &creator_device,
        "hello",
        1_300,
    );
    fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                messages: Some(vec![sent.clone()]),
                ..Default::default()
            },
        )
        .expect("a duplicate message is ignored");
    assert_eq!(fixture.state.messages.messages.len(), 1);

    message(
        &mut fixture,
        &invitee_identity,
        &invitee_device,
        "hi back",
        1_400,
    );
    assert_eq!(fixture.state.messages.messages.len(), 2);
    fixture.state.verify(&fixture.params).unwrap();
}

#[test]
fn a_message_from_an_unknown_device_is_rejected() {
    let mut fixture = fixture();
    let rogue = SigningKey::generate(&mut OsRng);
    let message = DmMessage {
        id: [0u8; 32],
        author: identity_id(&fixture.creator_identity),
        device: device_id(&rogue),
        key_version: 0,
        created_at: 1_300,
        content_type: CONTENT_TYPE_TEXT,
        ciphertext: b"spoof".to_vec(),
        nonce: [0u8; 24],
        reply_to: None,
        declared_len: 5,
    };
    let authorized = AuthorizedDmMessage::new(message, &rogue);
    let error = fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                messages: Some(vec![authorized]),
                ..Default::default()
            },
        )
        .expect_err("the device is not a member");
    assert!(error.contains("device"), "{error}");
}

#[test]
fn the_message_cap_is_enforced() {
    let mut fixture = fixture();
    let mut messages = Vec::new();
    for index in 0..=MAX_MESSAGES {
        let text = format!("message {index}");
        let message = DmMessage {
            id: [0u8; 32],
            author: identity_id(&fixture.creator_identity),
            device: device_id(&fixture.creator_device),
            key_version: 0,
            created_at: 1_000 + index as i64,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: text.as_bytes().to_vec(),
            nonce: [0u8; 24],
            reply_to: None,
            declared_len: text.len() as u32,
        };
        messages.push(AuthorizedDmMessage::new(message, &fixture.creator_device));
    }
    let error = fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                messages: Some(messages),
                ..Default::default()
            },
        )
        .expect_err("the state must refuse more than the cap");
    assert!(error.contains("cap"), "{error}");
}

#[test]
fn an_oversized_message_is_rejected() {
    let mut fixture = fixture();
    let text = vec![b'x'; MAX_MESSAGE_BYTES + 1];
    let message = DmMessage {
        id: [0u8; 32],
        author: identity_id(&fixture.creator_identity),
        device: device_id(&fixture.creator_device),
        key_version: 0,
        created_at: 1_300,
        content_type: CONTENT_TYPE_TEXT,
        ciphertext: text.clone(),
        nonce: [0u8; 24],
        reply_to: None,
        declared_len: text.len() as u32,
    };
    let authorized = AuthorizedDmMessage::new(message, &fixture.creator_device);
    let error = fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                messages: Some(vec![authorized]),
                ..Default::default()
            },
        )
        .expect_err("oversized messages are rejected");
    assert!(error.contains("too large"), "{error}");
}

#[test]
fn merging_two_histories_converges_on_content() {
    let mut base = fixture();
    let invite = invite(&mut base, [4u8; 32], [9u8; 32], 1_100);
    let invitee_identity = SigningKey::generate(&mut OsRng);
    let invitee_device = SigningKey::generate(&mut OsRng);
    join(
        &mut base,
        &invite,
        &invitee_identity,
        &invitee_device,
        1_200,
    );

    let mut left = base.clone();
    let mut right = base.clone();
    message(
        &mut left,
        &base.creator_identity.clone(),
        &base.creator_device.clone(),
        "from left",
        1_300,
    );
    message(
        &mut right,
        &invitee_identity,
        &invitee_device,
        "from right",
        1_400,
    );

    left.state.merge(&base.params, &right.state).unwrap();
    right.state.merge(&base.params, &left.state).unwrap();

    let ids = |state: &DmStateV1| {
        state
            .messages
            .messages
            .iter()
            .map(|message| message.message.id)
            .collect::<HashSet<_>>()
    };
    assert_eq!(ids(&left.state), ids(&right.state));
    left.state.verify(&base.params).unwrap();
    right.state.verify(&base.params).unwrap();
}

#[test]
fn a_used_invite_cannot_be_reopened() {
    let mut fixture = fixture();
    let invite = invite(&mut fixture, [4u8; 32], [9u8; 32], 1_100);
    let invitee_identity = SigningKey::generate(&mut OsRng);
    let invitee_device = SigningKey::generate(&mut OsRng);
    join(
        &mut fixture,
        &invite,
        &invitee_identity,
        &invitee_device,
        1_200,
    );

    let stale = invite.clone();
    fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                invites: Some(vec![stale]),
                ..Default::default()
            },
        )
        .expect("a stale invite does not reopen the used one");
    let stored = fixture
        .state
        .invites
        .invites
        .iter()
        .find(|entry| entry.invite_id == invite.invite_id)
        .unwrap();
    assert!(stored.used_at.is_some());
}

#[test]
fn a_revoked_device_cannot_send_new_messages() {
    let mut fixture = fixture();
    let mut member = fixture.state.members.members[0].member.clone();
    member.version = 1;
    let mut device = member.devices[0].device.clone();
    device.revoked_at = Some(2_000);
    member.devices[0] = AuthorizedDmDevice::new(device, &fixture.creator_identity);
    fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                members: Some(vec![AuthorizedDmMember::new(
                    member,
                    &fixture.creator_identity,
                )]),
                ..Default::default()
            },
        )
        .unwrap();

    let message = DmMessage {
        id: [0u8; 32],
        author: identity_id(&fixture.creator_identity),
        device: device_id(&fixture.creator_device),
        key_version: 0,
        created_at: 2_001,
        content_type: CONTENT_TYPE_TEXT,
        ciphertext: b"after revoke".to_vec(),
        nonce: [0u8; 24],
        reply_to: None,
        declared_len: 12,
    };
    let authorized = AuthorizedDmMessage::new(message, &fixture.creator_device);
    let error = fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                messages: Some(vec![authorized]),
                ..Default::default()
            },
        )
        .expect_err("a revoked device cannot send");
    assert!(error.contains("revoked"), "{error}");
}

#[test]
fn a_generation_pointer_is_signed_and_stored() {
    let mut fixture = fixture();
    let next = [5u8; 32];
    let generation = DmGenerationV1::new(1, None, Some(next), Some(1_500), &fixture.creator_device);
    fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                generation: Some(generation),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(fixture.state.generation.generation, 1);
    assert_eq!(fixture.state.generation.next_contract, Some(next));
    fixture.state.verify(&fixture.params).unwrap();
}

fn sealed_key(
    key_version: u32,
    member: DmIdentityId,
    device: DmDeviceId,
    sealed_at: i64,
    signer: &SigningKey,
) -> AuthorizedSealedDmKey {
    let record = SealedDmKey {
        key_version,
        member,
        device,
        suite: KEY_SUITE_X25519_MLKEM768_XCHACHA20,
        ephemeral_x25519_pk: [4u8; 32],
        kem_ciphertext: vec![9u8; 32],
        ciphertext: vec![8u8; 48],
        nonce: [1u8; 24],
        sealed_at,
    };
    AuthorizedSealedDmKey::new(record, signer)
}

#[test]
fn incremental_delta_sends_only_missing_items_and_respects_message_horizon() {
    let mut peer_a = fixture();
    let inv = invite(&mut peer_a, [4u8; 32], [9u8; 32], 1_100);
    let invitee_identity = SigningKey::generate(&mut OsRng);
    let invitee_device = SigningKey::generate(&mut OsRng);
    join(
        &mut peer_a,
        &inv,
        &invitee_identity,
        &invitee_device,
        1_200,
    );

    let creator_id = peer_a.creator_identity.clone();
    let creator_dev = peer_a.creator_device.clone();
    let m1 = message(&mut peer_a, &creator_id, &creator_dev, "hello 1", 1_300);

    // peer_b catches up from peer_a.
    let mut peer_b = peer_a.clone();
    let m2 = message(&mut peer_a, &creator_id, &creator_dev, "hello 2", 1_400);

    // peer_b summarizes -> peer_a computes delta -> ONLY m2 is included (not full state!).
    let summary_b = peer_b.state.summarize();
    let summary_roundtrip = decode_summary(&encode(&summary_b).unwrap()).unwrap();
    assert_eq!(summary_roundtrip, summary_b);

    let delta = peer_a
        .state
        .delta(&summary_roundtrip)
        .expect("incremental delta expected");
    assert!(delta.meta.is_none());
    assert!(delta.members.is_none());
    assert!(delta.invites.is_none());
    assert!(delta.keys.is_none());
    assert!(delta.read.is_none());
    assert!(delta.generation.is_none());
    let delta_msgs = delta.messages.as_ref().expect("messages present");
    assert_eq!(delta_msgs.len(), 1);
    assert_eq!(delta_msgs[0].message.id, m2.message.id);
    assert_ne!(delta_msgs[0].message.id, m1.message.id);

    // Applying incremental delta brings peer_b in sync -> next delta is None.
    peer_b.state.apply_delta(&peer_b.params, &delta).unwrap();
    assert_eq!(peer_b.state, peer_a.state);
    assert!(peer_a.state.delta(&peer_b.state.summarize()).is_none());

    // Now test message_horizon anti-entropy termination:
    // Fill peer_a with 500 newer messages (ts 10_000..10_500) so m1 & m2 are evicted.
    let mut batch = Vec::with_capacity(MAX_MESSAGES);
    for i in 0..MAX_MESSAGES {
        let text = format!("new {i}");
        let msg = DmMessage {
            id: [0u8; 32],
            author: identity_id(&creator_id),
            device: device_id(&creator_dev),
            key_version: 0,
            created_at: 10_000 + i as i64,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: text.as_bytes().to_vec(),
            nonce: [3u8; 24],
            reply_to: None,
            declared_len: text.len() as u32,
        };
        batch.push(AuthorizedDmMessage::new(msg, &creator_dev));
    }
    peer_a
        .state
        .apply_delta(
            &peer_a.params,
            &DmStateDeltaV1 {
                messages: Some(batch),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(peer_a.state.messages.messages.len(), MAX_MESSAGES);

    let summary_a = peer_a.state.summarize();
    assert_eq!(summary_a.message_horizon.unwrap().0, 10_000);
    // Lagging peer_b only has m1 (1_300) and m2 (1_400), both strictly below peer_a's horizon.
    // peer_b MUST return None when computing a delta for peer_a!
    assert!(peer_b.state.delta(&summary_a).is_none());
}

#[test]
fn message_cap_keeps_newest_messages_and_reply_survives_eviction() {
    let mut base = fixture();
    let creator_id = base.creator_identity.clone();
    let creator_dev = base.creator_device.clone();

    // Insert 500 initial messages (ts 2_000..2_500).
    let mut initial = Vec::with_capacity(MAX_MESSAGES);
    for i in 0..MAX_MESSAGES {
        let text = format!("msg {i}");
        let msg = DmMessage {
            id: [0u8; 32],
            author: identity_id(&creator_id),
            device: device_id(&creator_dev),
            key_version: 0,
            created_at: 2_000 + i as i64,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: text.as_bytes().to_vec(),
            nonce: [1u8; 24],
            reply_to: None,
            declared_len: text.len() as u32,
        };
        initial.push(AuthorizedDmMessage::new(msg, &creator_dev));
    }
    let oldest_id = initial[0].message.id;
    base.state
        .apply_delta(
            &base.params,
            &DmStateDeltaV1 {
                messages: Some(initial),
                ..Default::default()
            },
        )
        .unwrap();
    assert_eq!(base.state.messages.messages.len(), MAX_MESSAGES);
    assert_eq!(base.state.messages.messages[0].message.created_at, 2_000);

    // Add 10 newer messages (ts 2_500..2_510), one replying to oldest_id (which will be evicted).
    let mut newer = Vec::new();
    for i in 0..10 {
        let text = format!("newer {i}");
        let msg = DmMessage {
            id: [0u8; 32],
            author: identity_id(&creator_id),
            device: device_id(&creator_dev),
            key_version: 0,
            created_at: 2_500 + i as i64,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: text.as_bytes().to_vec(),
            nonce: [2u8; 24],
            reply_to: if i == 5 { Some(oldest_id) } else { None },
            declared_len: text.len() as u32,
        };
        newer.push(AuthorizedDmMessage::new(msg, &creator_dev));
    }
    base.state
        .apply_delta(
            &base.params,
            &DmStateDeltaV1 {
                messages: Some(newer),
                ..Default::default()
            },
        )
        .unwrap();

    // Newest 500 messages retained (2_010..=2_509) in canonical ascending order,
    // and the reply pointing to evicted oldest_id still verifies!
    assert_eq!(base.state.messages.messages.len(), MAX_MESSAGES);
    assert_eq!(
        base.state.messages.messages.first().unwrap().message.created_at,
        2_010
    );
    assert_eq!(
        base.state.messages.messages.last().unwrap().message.created_at,
        2_509
    );
    assert!(!base
        .state
        .messages
        .messages
        .iter()
        .any(|m| m.message.id == oldest_id));
    assert!(base
        .state
        .messages
        .messages
        .iter()
        .any(|m| m.message.reply_to == Some(oldest_id)));
    base.state.verify(&base.params).unwrap();
}

#[test]
fn total_keys_merge_evicts_oldest_deterministically() {
    let base = fixture();
    let creator_id = identity_id(&base.creator_identity);
    let creator_dev = device_id(&base.creator_device);

    let mut left = base.clone();
    let mut right = base.clone();

    // left has key versions 1..=256
    let left_keys: Vec<_> = (1..=(MAX_KEYS as u32))
        .map(|v| sealed_key(v, creator_id, creator_dev, 2_000 + v as i64, &base.creator_device))
        .collect();
    left.state
        .apply_delta(
            &left.params,
            &DmStateDeltaV1 {
                keys: Some(left_keys),
                ..Default::default()
            },
        )
        .unwrap();

    // right has key versions 129..=384
    let right_keys: Vec<_> = (129..=(128 + MAX_KEYS as u32))
        .map(|v| sealed_key(v, creator_id, creator_dev, 2_000 + v as i64, &base.creator_device))
        .collect();
    right
        .state
        .apply_delta(
            &right.params,
            &DmStateDeltaV1 {
                keys: Some(right_keys),
                ..Default::default()
            },
        )
        .unwrap();

    // Union has 384 > MAX_KEYS (256): merge must succeed in both orders and converge
    // to the newest 256 keys (129..=384).
    let mut ab = left.state.clone();
    ab.merge(&base.params, &right.state).expect("left merge right succeeds");
    let mut ba = right.state.clone();
    ba.merge(&base.params, &left.state).expect("right merge left succeeds");

    assert_eq!(ab, ba);
    assert_eq!(ab.keys.keys.len(), MAX_KEYS);
    assert_eq!(ab.keys.keys.first().unwrap().record.key_version, 129);
    assert_eq!(ab.keys.keys.last().unwrap().record.key_version, 384);
    ab.verify(&base.params).unwrap();

    // Lagging left state (keys 1..=256) must NOT send keys 1..=128 to ab (key_horizon = 129).
    let summary_ab = ab.summarize();
    assert_eq!(summary_ab.key_horizon.unwrap().0, 129);
    assert!(left.state.delta(&summary_ab).is_none());
}

#[test]
fn signed_meta_and_fixpoint_validation() {
    let mut f = fixture();
    assert!(f.state.meta_signature.is_some());
    f.state.verify(&f.params).unwrap();

    // Tampering with meta.conversation_id (even setting to zero) is rejected.
    let mut bad_conv = f.state.clone();
    bad_conv.meta.conversation_id = [0u8; 32];
    assert!(bad_conv.verify(&f.params).is_err());

    // Tampering with meta.created_at is rejected.
    let mut bad_ts = f.state.clone();
    bad_ts.meta.created_at += 1;
    assert!(bad_ts.verify(&f.params).is_err());

    // Tampering with meta.state_version is rejected.
    let mut bad_ver = f.state.clone();
    bad_ver.meta.state_version += 5;
    assert!(bad_ver.verify(&f.params).is_err());

    // Setting meta.name without re-signing is rejected.
    let mut unsigned_name = f.state.clone();
    unsigned_name.meta.name = Some(b"tampered".to_vec());
    assert!(unsigned_name.verify(&f.params).is_err());
    unsigned_name.meta_signature = None;
    assert!(unsigned_name.verify(&f.params).is_err());

    // Signing meta.name with a non-creator key is rejected.
    let rogue = SigningKey::generate(&mut OsRng);
    let mut rogue_name = f.state.clone();
    rogue_name
        .set_signed_name(Some(b"rogue".to_vec()), &rogue)
        .unwrap();
    assert!(rogue_name.verify(&f.params).is_err());

    // Signing meta.name with the creator's identity key verifies cleanly.
    let mut named = f.state.clone();
    named
        .set_signed_name(Some(b"sealed-title".to_vec()), &f.creator_identity)
        .unwrap();
    named.verify(&f.params).unwrap();

    // Unsigned non-default generation is rejected.
    let mut forged_gen = f.state.clone();
    forged_gen.generation.next_contract = Some([9u8; 32]);
    assert!(forged_gen.verify(&f.params).is_err());

    // Fixpoint: unsorted messages/invites/keys/members are rejected by verify().
    let creator_id = f.creator_identity.clone();
    let creator_dev = f.creator_device.clone();
    let _ = message(&mut f, &creator_id, &creator_dev, "m1", 1_500);
    let _ = message(&mut f, &creator_id, &creator_dev, "m2", 1_600);
    f.state.verify(&f.params).unwrap();

    let mut unsorted_msgs = f.state.clone();
    unsorted_msgs.messages.messages.reverse();
    let err = unsorted_msgs
        .verify(&f.params)
        .expect_err("unsorted messages must fail verify");
    assert!(err.contains("canonical order"), "{err}");

    let _ = invite(&mut f, [2u8; 32], [10u8; 32], 1_700);
    let _ = invite(&mut f, [1u8; 32], [11u8; 32], 1_700);
    f.state.verify(&f.params).unwrap();
    let mut unsorted_invites = f.state.clone();
    unsorted_invites.invites.invites.reverse();
    assert!(unsorted_invites.verify(&f.params).is_err());

    // Merging a valid state with itself is an exact fixpoint.
    let before = f.state.clone();
    f.state.merge(&f.params, &before).unwrap();
    assert_eq!(f.state, before);
}

#[test]
fn max_plaintext_message_with_aead_tag_is_accepted_and_beyond_is_rejected() {
    let mut fixture = fixture();
    let max_ciphertext = vec![0xABu8; MAX_MESSAGE_CIPHERTEXT_BYTES];
    let valid = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            author: identity_id(&fixture.creator_identity),
            device: device_id(&fixture.creator_device),
            key_version: 0,
            created_at: 1_300,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: max_ciphertext,
            nonce: [1u8; 24],
            reply_to: None,
            declared_len: MAX_MESSAGE_BYTES as u32,
        },
        &fixture.creator_device,
    );
    fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                messages: Some(vec![valid]),
                ..Default::default()
            },
        )
        .expect("8192-byte plaintext + 16-byte AEAD tag must be accepted");
    fixture.state.verify(&fixture.params).unwrap();

    // 1 byte over MAX_MESSAGE_CIPHERTEXT_BYTES must be rejected even if declared_len <= MAX_MESSAGE_BYTES.
    let oversized_ct = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            author: identity_id(&fixture.creator_identity),
            device: device_id(&fixture.creator_device),
            key_version: 0,
            created_at: 1_400,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: vec![0xCDu8; MAX_MESSAGE_CIPHERTEXT_BYTES + 1],
            nonce: [2u8; 24],
            reply_to: None,
            declared_len: MAX_MESSAGE_BYTES as u32,
        },
        &fixture.creator_device,
    );
    let err = fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                messages: Some(vec![oversized_ct.clone()]),
                ..Default::default()
            },
        )
        .expect_err("ciphertext exceeding MAX_MESSAGE_CIPHERTEXT_BYTES must be rejected");
    assert!(err.contains("too large"), "{err}");

    let mut direct = fixture.state.clone();
    direct.messages.messages.push(oversized_ct);
    let verify_err = direct
        .verify(&fixture.params)
        .expect_err("verify_messages must also reject ciphertext > MAX_MESSAGE_CIPHERTEXT_BYTES");
    assert!(verify_err.contains("too large"), "{verify_err}");
}

#[test]
fn continuation_parts_converge_and_enforce_part_invariants() {
    let mut f = fixture();
    let token = [44u8; 32];
    let _inv = invite(&mut f, [45u8; 32], token, 1_100);
    let peer_identity = SigningKey::generate(&mut OsRng);
    let peer_device = SigningKey::generate(&mut OsRng);
    let peer_dev_rec = DmDevice {
        device_id: device_id(&peer_device),
        signing_key: peer_device.verifying_key().to_bytes(),
        x25519_pk: [6u8; 32],
        kem_ek: vec![8u8; 1184],
        created_at: 1_200,
        revoked_at: None,
    };
    let peer_member = AuthorizedDmMember::new(
        DmMember {
            identity: identity_id(&peer_identity),
            version: 0,
            role: DmRole::Member,
            joined_at: 1_200,
            devices: vec![AuthorizedDmDevice::new(peer_dev_rec, &peer_identity)],
            left_at: None,
            conversation_id: f.state.meta.conversation_id,
            join_token: Some(token),
        },
        &peer_identity,
    );
    f.state
        .apply_delta(
            &f.params,
            &DmStateDeltaV1 {
                members: Some(vec![peer_member]),
                ..Default::default()
            },
        )
        .expect("peer joins");

    // Advance root generation to part 1 using `generation_sign_bytes` (same path as DM delegate).
    let mut gen = DmGenerationV1 {
        generation: 1,
        previous_contract: Some([10u8; 32]),
        next_contract: Some([11u8; 32]),
        closed_at: Some(2_000),
        signer: device_id(&f.creator_device),
        signature: ed25519_dalek::Signature::from_bytes(&[0u8; 64]),
    };
    let sig_bytes = generation_sign_bytes(&gen);
    use ed25519_dalek::Signer;
    gen.signature = f.creator_device.sign(&sig_bytes);
    f.state
        .apply_delta(
            &f.params,
            &DmStateDeltaV1 {
                generation: Some(gen),
                ..Default::default()
            },
        )
        .expect("advance active part");
    assert_eq!(f.state.active_part(), 1);

    // Create part 1 deterministically from conversation_id.
    let part1_params = DmParamsV1::for_part(f.state.meta.conversation_id, 1);
    let mut part1_a = f.state.new_continuation_part();
    let mut part1_b = f.state.new_continuation_part();
    part1_a.verify(&part1_params).expect("part1 verifies");

    let m_creator = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            author: identity_id(&f.creator_identity),
            device: device_id(&f.creator_device),
            key_version: 0,
            created_at: 2_100,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: b"hello from creator".to_vec(),
            nonce: [1u8; 24],
            reply_to: None,
            declared_len: 18,
        },
        &f.creator_device,
    );
    let m_peer = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            author: identity_id(&peer_identity),
            device: device_id(&peer_device),
            key_version: 0,
            created_at: 2_200,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: b"hello from peer".to_vec(),
            nonce: [2u8; 24],
            reply_to: None,
            declared_len: 15,
        },
        &peer_device,
    );

    // Commutative & idempotent merge on continuation part 1.
    part1_a
        .apply_delta(
            &part1_params,
            &DmStateDeltaV1 {
                messages: Some(vec![m_creator.clone()]),
                ..Default::default()
            },
        )
        .unwrap();
    part1_b
        .apply_delta(
            &part1_params,
            &DmStateDeltaV1 {
                messages: Some(vec![m_peer.clone()]),
                ..Default::default()
            },
        )
        .unwrap();
    let mut ab = part1_a.clone();
    ab.merge(&part1_params, &part1_b).unwrap();
    let mut ba = part1_b.clone();
    ba.merge(&part1_params, &part1_a).unwrap();
    assert_eq!(ab, ba);
    assert_eq!(ab.messages.messages.len(), 2);

    // Continuation part rejects read cursors.
    let read_entry = AuthorizedDmRead::new(
        DmReadEntry {
            member: identity_id(&f.creator_identity),
            device: device_id(&f.creator_device),
            last_message: m_creator.message.id,
            version: 1,
            updated_at: 2_300,
        },
        &f.creator_device,
    );
    assert!(ab
        .apply_delta(
            &part1_params,
            &DmStateDeltaV1 {
                read: Some(vec![read_entry]),
                ..Default::default()
            },
        )
        .is_err());
}
