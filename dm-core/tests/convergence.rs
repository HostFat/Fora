use fora_dm_core::*;
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::HashSet;

fn random_seed() -> [u8; 32] {
    let mut seed = [0u8; 32];
    OsRng.fill_bytes(&mut seed);
    seed
}

fn gen_signing_keys() -> SigningKeySet {
    signing_key_set_from_seed(&random_seed())
}

fn gen_kem_pk() -> KemPublicKey {
    kem_secret_from_seed(&random_seed()).public_key().clone()
}

fn gen_kem_ct() -> KemCiphertext {
    let pk = gen_kem_pk();
    let coins = [0x42u8; ENCAPS_COINS_LEN];
    let (ct, _) = encapsulate(&pk, &coins, DM_KEM_CONTEXT).expect("encapsulate");
    ct
}

struct Fixture {
    params: DmParamsV1,
    creator_identity_seed: [u8; 32],
    creator_device_seed: [u8; 32],
    state: DmStateV1,
}

impl Clone for Fixture {
    fn clone(&self) -> Self {
        Self {
            params: self.params.clone(),
            creator_identity_seed: self.creator_identity_seed,
            creator_device_seed: self.creator_device_seed,
            state: self.state.clone(),
        }
    }
}

impl Fixture {
    fn creator_identity(&self) -> SigningKeySet {
        signing_key_set_from_seed(&self.creator_identity_seed)
    }

    fn creator_device(&self) -> SigningKeySet {
        signing_key_set_from_seed(&self.creator_device_seed)
    }
}

fn fixture() -> Fixture {
    let creator_identity_seed = random_seed();
    let creator_device_seed = random_seed();
    let creator_identity = signing_key_set_from_seed(&creator_identity_seed);
    let creator_device = signing_key_set_from_seed(&creator_device_seed);
    let state = DmStateV1::new(
        [1u8; 32],
        &creator_identity,
        &creator_device,
        gen_kem_pk(),
        1_000,
    );
    Fixture {
        params: DmParamsV1::root([7u8; 32]),
        creator_identity_seed,
        creator_device_seed,
        state,
    }
}

fn invite(fixture: &mut Fixture, invite_id: [u8; 32], token: [u8; 32], now: i64) -> DmInvite {
    let creator_identity = fixture.creator_identity();
    let invite = DmInvite::new(
        invite_id,
        fixture.state.meta.conversation_id,
        &creator_identity,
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
    invitee_identity: &SigningKeySet,
    invitee_device: &SigningKeySet,
    now: i64,
) {
    let identity = identity_id(invitee_identity);
    let device = DmDevice {
        device_id: device_id(invitee_device),
        verifying_keys: invitee_device.verifying_keys(),
        kem_pk: gen_kem_pk(),
        created_at: now,
        revoked_at: None,
    };
    let member = DmMember {
        identity,
        verifying_keys: invitee_identity.verifying_keys(),
        version: 0,
        role: DmRole::Member,
        joined_at: now,
        devices: vec![AuthorizedDmDevice::new(
            fixture.state.meta.conversation_id,
            device,
            invitee_identity,
        )],
        left_at: None,
        conversation_id: fixture.state.meta.conversation_id,
        join_proof: None,
    };
    let mut used = invite.clone();
    let creator_identity = fixture.creator_identity();
    used.mark_used(identity, now, &creator_identity);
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
    author: &SigningKeySet,
    device: &SigningKeySet,
    text: &str,
    now: i64,
) -> AuthorizedDmMessage {
    let message = DmMessage {
        id: [0u8; 32],
        conversation_id: fixture.state.meta.conversation_id,
        part: fixture.params.part,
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
    let invitee_identity = gen_signing_keys();
    let invitee_device = gen_signing_keys();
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
    let invitee_identity = gen_signing_keys();
    let invitee_device = gen_signing_keys();
    join(
        &mut fixture,
        &invite,
        &invitee_identity,
        &invitee_device,
        1_200,
    );

    let creator_identity = fixture.creator_identity();
    let creator_device = fixture.creator_device();
    let sent = message(
        &mut fixture,
        &creator_identity,
        &creator_device,
        "hello",
        1_300,
    );
    // Message ID is derived deterministically from payload content hash, never signature bytes.
    assert_eq!(sent.message.id, sent.message.expected_id());
    assert_ne!(sent.message.id, sig_digest(&sent.signature));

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
    let rogue = gen_signing_keys();
    let message = DmMessage {
        id: [0u8; 32],
        conversation_id: fixture.state.meta.conversation_id,
        part: fixture.params.part,
        author: identity_id(&fixture.creator_identity()),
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
    let creator_id = fixture.creator_identity();
    let creator_dev = fixture.creator_device();
    let mut messages = Vec::new();
    for index in 0..=MAX_MESSAGES {
        let text = format!("message {index}");
        let message = DmMessage {
            id: [0u8; 32],
            conversation_id: fixture.state.meta.conversation_id,
            part: fixture.params.part,
            author: identity_id(&creator_id),
            device: device_id(&creator_dev),
            key_version: 0,
            created_at: 1_000 + index as i64,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: text.as_bytes().to_vec(),
            nonce: [0u8; 24],
            reply_to: None,
            declared_len: text.len() as u32,
        };
        messages.push(AuthorizedDmMessage::new(message, &creator_dev));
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
    let creator_id = fixture.creator_identity();
    let creator_dev = fixture.creator_device();
    let text = vec![b'x'; MAX_MESSAGE_BYTES + 1];
    let message = DmMessage {
        id: [0u8; 32],
        conversation_id: fixture.state.meta.conversation_id,
        part: fixture.params.part,
        author: identity_id(&creator_id),
        device: device_id(&creator_dev),
        key_version: 0,
        created_at: 1_300,
        content_type: CONTENT_TYPE_TEXT,
        ciphertext: text.clone(),
        nonce: [0u8; 24],
        reply_to: None,
        declared_len: text.len() as u32,
    };
    let authorized = AuthorizedDmMessage::new(message, &creator_dev);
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
    let invitee_identity = gen_signing_keys();
    let invitee_device = gen_signing_keys();
    join(
        &mut base,
        &invite,
        &invitee_identity,
        &invitee_device,
        1_200,
    );

    let mut left = base.clone();
    let mut right = base.clone();
    let creator_identity = base.creator_identity();
    let creator_device = base.creator_device();
    message(
        &mut left,
        &creator_identity,
        &creator_device,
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
    assert_eq!(left.state, right.state);
    left.state.verify(&base.params).unwrap();
    right.state.verify(&base.params).unwrap();
}

#[test]
fn a_used_invite_cannot_be_reopened() {
    let mut fixture = fixture();
    let invite = invite(&mut fixture, [4u8; 32], [9u8; 32], 1_100);
    let invitee_identity = gen_signing_keys();
    let invitee_device = gen_signing_keys();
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
    let creator_id = fixture.creator_identity();
    let creator_dev = fixture.creator_device();
    let mut member = fixture.state.members.members[0].member.clone();
    member.version = 1;
    let mut device = member.devices[0].device.clone();
    device.revoked_at = Some(2_000);
    member.devices[0] =
        AuthorizedDmDevice::new(fixture.state.meta.conversation_id, device, &creator_id);
    fixture
        .state
        .apply_delta(
            &fixture.params,
            &DmStateDeltaV1 {
                members: Some(vec![AuthorizedDmMember::new(member, &creator_id)]),
                ..Default::default()
            },
        )
        .unwrap();

    let message = DmMessage {
        id: [0u8; 32],
        conversation_id: fixture.state.meta.conversation_id,
        part: fixture.params.part,
        author: identity_id(&creator_id),
        device: device_id(&creator_dev),
        key_version: 0,
        created_at: 2_001,
        content_type: CONTENT_TYPE_TEXT,
        ciphertext: b"after revoke".to_vec(),
        nonce: [0u8; 24],
        reply_to: None,
        declared_len: 12,
    };
    let authorized = AuthorizedDmMessage::new(message, &creator_dev);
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
    let creator_dev = fixture.creator_device();
    let next = [5u8; 32];
    let generation = DmGenerationV1::new(
        fixture.state.meta.conversation_id,
        1,
        None,
        Some(next),
        Some(1_500),
        &creator_dev,
    );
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
    conversation_id: [u8; 32],
    key_version: u32,
    member: DmIdentityId,
    device: DmDeviceId,
    sealed_at: i64,
    signer: &SigningKeySet,
    kem_ct: &KemCiphertext,
) -> AuthorizedSealedDmKey {
    let record = SealedDmKey {
        conversation_id,
        key_version,
        member,
        device,
        suite: KEY_SUITE_X25519_MLKEM1024_XCHACHA20,
        kem_ciphertext: kem_ct.clone(),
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
    let invitee_identity = gen_signing_keys();
    let invitee_device = gen_signing_keys();
    join(
        &mut peer_a,
        &inv,
        &invitee_identity,
        &invitee_device,
        1_200,
    );

    let creator_id = peer_a.creator_identity();
    let creator_dev = peer_a.creator_device();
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
    // Fill peer_a with MAX_MESSAGES newer messages so m1 & m2 are evicted.
    let mut batch = Vec::with_capacity(MAX_MESSAGES);
    for i in 0..MAX_MESSAGES {
        let text = format!("new {i}");
        let msg = DmMessage {
            id: [0u8; 32],
            conversation_id: peer_a.state.meta.conversation_id,
            part: peer_a.params.part,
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
    assert!(encode(&peer_a.state).unwrap().len() <= MAX_STATE_BYTES);

    let summary_a = peer_a.state.summarize();
    assert_eq!(summary_a.message_horizon.unwrap().0, 10_000);
    // Lagging peer_b only has m1 (1_300) and m2 (1_400), both strictly below peer_a's horizon.
    // peer_b MUST return None when computing a delta for peer_a!
    assert!(peer_b.state.delta(&summary_a).is_none());
}

#[test]
fn message_cap_keeps_newest_messages_and_reply_survives_eviction() {
    let mut base = fixture();
    let creator_id = base.creator_identity();
    let creator_dev = base.creator_device();

    // Insert MAX_MESSAGES initial messages (ts 2_000..2_000+MAX_MESSAGES).
    let mut initial = Vec::with_capacity(MAX_MESSAGES);
    for i in 0..MAX_MESSAGES {
        let text = format!("msg {i}");
        let msg = DmMessage {
            id: [0u8; 32],
            conversation_id: base.state.meta.conversation_id,
            part: base.params.part,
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

    // Add 10 newer messages, one replying to oldest_id (which will be evicted).
    let base_newer_ts = 2_000 + MAX_MESSAGES as i64;
    let mut newer = Vec::new();
    for i in 0..10 {
        let text = format!("newer {i}");
        let msg = DmMessage {
            id: [0u8; 32],
            conversation_id: base.state.meta.conversation_id,
            part: base.params.part,
            author: identity_id(&creator_id),
            device: device_id(&creator_dev),
            key_version: 0,
            created_at: base_newer_ts + i as i64,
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

    // Newest MAX_MESSAGES retained in canonical ascending order,
    // and the reply pointing to evicted oldest_id still verifies!
    assert_eq!(base.state.messages.messages.len(), MAX_MESSAGES);
    assert_eq!(
        base.state.messages.messages.first().unwrap().message.created_at,
        2_010
    );
    assert_eq!(
        base.state.messages.messages.last().unwrap().message.created_at,
        base_newer_ts + 9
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
    let creator_id = identity_id(&base.creator_identity());
    let creator_dev_sk = base.creator_device();
    let creator_dev = device_id(&creator_dev_sk);
    let kem_ct = gen_kem_ct();

    let mut left = base.clone();
    let mut right = base.clone();

    let conv_id = base.state.meta.conversation_id;
    let half = (MAX_KEYS / 2) as u32;
    // left has key versions 1..=MAX_KEYS
    let left_keys: Vec<_> = (1..=(MAX_KEYS as u32))
        .map(|v| {
            sealed_key(
                conv_id,
                v,
                creator_id,
                creator_dev,
                2_000 + v as i64,
                &creator_dev_sk,
                &kem_ct,
            )
        })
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

    // right has key versions (half + 1)..=(half + MAX_KEYS)
    let right_keys: Vec<_> = ((half + 1)..=(half + MAX_KEYS as u32))
        .map(|v| {
            sealed_key(
                conv_id,
                v,
                creator_id,
                creator_dev,
                2_000 + v as i64,
                &creator_dev_sk,
                &kem_ct,
            )
        })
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

    // Union exceeds MAX_KEYS: merge must succeed in both orders and converge
    // to the newest MAX_KEYS.
    let mut ab = left.state.clone();
    ab.merge(&base.params, &right.state)
        .expect("left merge right succeeds");
    let mut ba = right.state.clone();
    ba.merge(&base.params, &left.state)
        .expect("right merge left succeeds");

    assert_eq!(ab, ba);
    assert_eq!(ab.keys.keys.len(), MAX_KEYS);
    assert_eq!(ab.keys.keys.first().unwrap().record.key_version, half + 1);
    assert_eq!(
        ab.keys.keys.last().unwrap().record.key_version,
        half + MAX_KEYS as u32
    );
    assert!(encode(&ab).unwrap().len() <= MAX_STATE_BYTES);
    ab.verify(&base.params).unwrap();

    // Lagging left state must NOT send evicted keys below key_horizon.
    let summary_ab = ab.summarize();
    assert_eq!(summary_ab.key_horizon.unwrap().0, half + 1);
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
    let rogue = gen_signing_keys();
    let mut rogue_name = f.state.clone();
    rogue_name
        .set_signed_name(Some(b"rogue".to_vec()), &rogue)
        .unwrap();
    assert!(rogue_name.verify(&f.params).is_err());

    // Signing meta.name with the creator's identity key verifies cleanly.
    let creator_id = f.creator_identity();
    let mut named = f.state.clone();
    named
        .set_signed_name(Some(b"sealed-title".to_vec()), &creator_id)
        .unwrap();
    named.verify(&f.params).unwrap();

    // Unsigned non-default generation is rejected (no zero_signature sentinel).
    let mut forged_gen = f.state.clone();
    forged_gen.generation.next_contract = Some([9u8; 32]);
    assert!(forged_gen.verify(&f.params).is_err());

    // Fixpoint: unsorted messages/invites/keys/members are rejected by verify().
    let creator_dev = f.creator_device();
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
    let creator_id = fixture.creator_identity();
    let creator_dev = fixture.creator_device();
    let max_ciphertext = vec![0xABu8; MAX_MESSAGE_CIPHERTEXT_BYTES];
    let valid = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            conversation_id: fixture.state.meta.conversation_id,
            part: fixture.params.part,
            author: identity_id(&creator_id),
            device: device_id(&creator_dev),
            key_version: 0,
            created_at: 1_300,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: max_ciphertext,
            nonce: [1u8; 24],
            reply_to: None,
            declared_len: MAX_MESSAGE_BYTES as u32,
        },
        &creator_dev,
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
            conversation_id: fixture.state.meta.conversation_id,
            part: fixture.params.part,
            author: identity_id(&creator_id),
            device: device_id(&creator_dev),
            key_version: 0,
            created_at: 1_400,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: vec![0xCDu8; MAX_MESSAGE_CIPHERTEXT_BYTES + 1],
            nonce: [2u8; 24],
            reply_to: None,
            declared_len: MAX_MESSAGE_BYTES as u32,
        },
        &creator_dev,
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
    let peer_identity = gen_signing_keys();
    let peer_device = gen_signing_keys();
    let peer_dev_rec = DmDevice {
        device_id: device_id(&peer_device),
        verifying_keys: peer_device.verifying_keys(),
        kem_pk: gen_kem_pk(),
        created_at: 1_200,
        revoked_at: None,
    };
    let peer_id = identity_id(&peer_identity);
    let peer_member = AuthorizedDmMember::new(
        DmMember {
            identity: peer_id,
            verifying_keys: peer_identity.verifying_keys(),
            version: 0,
            role: DmRole::Member,
            joined_at: 1_200,
            devices: vec![AuthorizedDmDevice::new(
                f.state.meta.conversation_id,
                peer_dev_rec,
                &peer_identity,
            )],
            left_at: None,
            conversation_id: f.state.meta.conversation_id,
            join_proof: Some(sign_dm_join_proof(
                &token,
                &f.state.meta.conversation_id,
                &peer_id,
            )),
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

    let creator_id = f.creator_identity();
    let creator_dev = f.creator_device();

    // Advance root generation to part 1 using `generation_sign_bytes` (same path as DM delegate).
    let mut gen = DmGenerationV1 {
        conversation_id: f.state.meta.conversation_id,
        generation: 1,
        previous_contract: Some([10u8; 32]),
        next_contract: Some([11u8; 32]),
        closed_at: Some(2_000),
        signer: device_id(&creator_dev),
        signature: None,
    };
    let sig_bytes = generation_sign_bytes(&gen);
    gen.signature = Some(creator_dev.sign(DM_SIGN_DOMAIN, &sig_bytes).unwrap());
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

    // Create part 1 deterministically from (conversation_id, creator_identity).
    let part1_params = DmParamsV1::for_part(f.state.meta.conversation_id, identity_id(&creator_id), 1);
    let mut part1_a = f.state.new_continuation_part();
    let mut part1_b = f.state.new_continuation_part();
    part1_a.verify(&part1_params).expect("part1 verifies");

    let m_creator = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            conversation_id: f.state.meta.conversation_id,
            part: part1_params.part,
            author: identity_id(&creator_id),
            device: device_id(&creator_dev),
            key_version: 0,
            created_at: 2_100,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: b"hello from creator".to_vec(),
            nonce: [1u8; 24],
            reply_to: None,
            declared_len: 18,
        },
        &creator_dev,
    );
    let m_peer = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            conversation_id: f.state.meta.conversation_id,
            part: part1_params.part,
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
            conversation_id: f.state.meta.conversation_id,
            member: identity_id(&creator_id),
            device: device_id(&creator_dev),
            last_message: m_creator.message.id,
            version: 1,
            updated_at: 2_300,
        },
        &creator_dev,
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

#[test]
fn verify_exact_rejects_extra_unrequested_signatures_and_invalid_kem_pk() {
    let f = fixture();
    let creator_id = f.creator_identity();
    let creator_dev = f.creator_device();

    // 1. Extra unknown-algorithm signature injected into SignatureSet must fail verify_exact.
    let mut msg = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            conversation_id: f.state.meta.conversation_id,
            part: f.params.part,
            author: identity_id(&creator_id),
            device: device_id(&creator_dev),
            key_version: 0,
            created_at: 1_500,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: b"hello".to_vec(),
            nonce: [1u8; 24],
            reply_to: None,
            declared_len: 5,
        },
        &creator_dev,
    );
    let mut sigs: Vec<TaggedSignature> = msg.signature.signatures().to_vec();
    sigs.push(TaggedSignature::new(AlgId(0x00fe), vec![0xAA; 16]).unwrap());
    msg.signature = SignatureSet::new(sigs).unwrap();
    let err = msg
        .verify(&creator_dev.verifying_keys())
        .expect_err("extra signature must be rejected by verify_exact");
    assert!(err.contains("UnexpectedSignature"), "{err}");

    // 2. Low-order all-zero X25519 half in KemPublicKey must be rejected by validate().
    let valid_pk = gen_kem_pk();
    let mut bad_body = valid_pk.body().to_vec();
    bad_body[..32].fill(0);
    let bad_kem_pk = KemPublicKey::new(fora_dm_core::DM_KEM_ALG, bad_body).unwrap();
    let bad_device = DmDevice {
        device_id: device_id(&creator_dev),
        verifying_keys: creator_dev.verifying_keys(),
        kem_pk: bad_kem_pk,
        created_at: 1_000,
        revoked_at: None,
    };
    let auth_bad = AuthorizedDmDevice::new(f.state.meta.conversation_id, bad_device, &creator_id);
    assert!(auth_bad
        .verify_with_identity(&f.state.meta.conversation_id, &creator_id.verifying_keys())
        .is_err());
}

#[test]
fn part_secret_binds_creator_identity_preventing_part_squatting() {
    let f = fixture();
    let creator_id = identity_id(&f.creator_identity());
    let part1_params = DmParamsV1::for_part(f.state.meta.conversation_id, creator_id, 1);
    let part1 = f.state.new_continuation_part();
    part1.verify(&part1_params).expect("honest part 1 verifies");

    // An attacker knowing `conversation_id` cannot pre-squat part 1 with their own creator identity.
    let attacker_id_sk = gen_signing_keys();
    let attacker_dev_sk = gen_signing_keys();
    let squatter_state = DmStateV1::new(
        f.state.meta.conversation_id,
        &attacker_id_sk,
        &attacker_dev_sk,
        gen_kem_pk(),
        1_000,
    );
    assert!(
        squatter_state.verify(&part1_params).is_err(),
        "continuation part must reject a different creator identity"
    );
}

#[test]
fn invite_join_proof_binds_member_and_conversation_without_exposing_token() {
    let mut f = fixture();
    let token = [0xA7u8; 32];
    let _inv = invite(&mut f, [55u8; 32], token, 1_100);

    let bob_id_sk = gen_signing_keys();
    let bob_dev_sk = gen_signing_keys();
    let bob_id = identity_id(&bob_id_sk);
    let bob_proof = sign_dm_join_proof(&token, &f.state.meta.conversation_id, &bob_id);

    // An eavesdropper Charlie intercepts `bob_proof` in transit and tries to hijack the unbound invite.
    let charlie_id_sk = gen_signing_keys();
    let charlie_dev_sk = gen_signing_keys();
    let charlie_id = identity_id(&charlie_id_sk);
    let charlie_dev = DmDevice {
        device_id: device_id(&charlie_dev_sk),
        verifying_keys: charlie_dev_sk.verifying_keys(),
        kem_pk: gen_kem_pk(),
        created_at: 1_200,
        revoked_at: None,
    };
    let charlie_hijack = AuthorizedDmMember::new(
        DmMember {
            identity: charlie_id,
            verifying_keys: charlie_id_sk.verifying_keys(),
            version: 0,
            role: DmRole::Member,
            joined_at: 1_200,
            devices: vec![AuthorizedDmDevice::new(
                f.state.meta.conversation_id,
                charlie_dev,
                &charlie_id_sk,
            )],
            left_at: None,
            conversation_id: f.state.meta.conversation_id,
            join_proof: Some(bob_proof),
        },
        &charlie_id_sk,
    );
    assert!(
        f.state
            .apply_delta(
                &f.params,
                &DmStateDeltaV1 {
                    members: Some(vec![charlie_hijack]),
                    ..Default::default()
                },
            )
            .is_err(),
        "hijacker must not be able to reuse Bob's join_proof for Charlie's identity"
    );

    // A join proof signed for a different conversation_id is also rejected.
    let wrong_conv_proof = sign_dm_join_proof(&token, &[0xFFu8; 32], &bob_id);
    let bob_dev = DmDevice {
        device_id: device_id(&bob_dev_sk),
        verifying_keys: bob_dev_sk.verifying_keys(),
        kem_pk: gen_kem_pk(),
        created_at: 1_200,
        revoked_at: None,
    };
    let wrong_conv_member = AuthorizedDmMember::new(
        DmMember {
            identity: bob_id,
            verifying_keys: bob_id_sk.verifying_keys(),
            version: 0,
            role: DmRole::Member,
            joined_at: 1_200,
            devices: vec![AuthorizedDmDevice::new(
                f.state.meta.conversation_id,
                bob_dev.clone(),
                &bob_id_sk,
            )],
            left_at: None,
            conversation_id: f.state.meta.conversation_id,
            join_proof: Some(wrong_conv_proof),
        },
        &bob_id_sk,
    );
    assert!(f
        .state
        .apply_delta(
            &f.params,
            &DmStateDeltaV1 {
                members: Some(vec![wrong_conv_member]),
                ..Default::default()
            },
        )
        .is_err());

    // Bob joins cleanly with his bound proof, CBOR round-trips, and raw token never appears on wire.
    let bob_member = AuthorizedDmMember::new(
        DmMember {
            identity: bob_id,
            verifying_keys: bob_id_sk.verifying_keys(),
            version: 0,
            role: DmRole::Member,
            joined_at: 1_200,
            devices: vec![AuthorizedDmDevice::new(
                f.state.meta.conversation_id,
                bob_dev,
                &bob_id_sk,
            )],
            left_at: None,
            conversation_id: f.state.meta.conversation_id,
            join_proof: Some(bob_proof),
        },
        &bob_id_sk,
    );
    f.state
        .apply_delta(
            &f.params,
            &DmStateDeltaV1 {
                members: Some(vec![bob_member]),
                ..Default::default()
            },
        )
        .expect("Bob joins with valid Ed25519 join_proof");
    f.state.verify(&f.params).unwrap();

    let wire = encode(&f.state).unwrap();
    assert!(
        !wire.windows(token.len()).any(|w| w == token),
        "raw 32-byte invite token must never appear in serialized DM state"
    );
    let roundtrip = decode_state(&wire).unwrap();
    assert_eq!(roundtrip, f.state);
}

#[test]
fn merge_invites_evicts_excess_unused_oldest_while_preserving_member_invite() {
    let mut f = fixture();
    let creator_id = f.creator_identity();
    // Create invite 0 (oldest) and join Bob using it.
    let bob_token = [0x33u8; 32];
    let bob_inv = invite(&mut f, [0u8; 32], bob_token, 1_100);
    let bob_id_sk = gen_signing_keys();
    let bob_dev_sk = gen_signing_keys();
    let bob_id = identity_id(&bob_id_sk);
    let bob_dev = DmDevice {
        device_id: device_id(&bob_dev_sk),
        verifying_keys: bob_dev_sk.verifying_keys(),
        kem_pk: gen_kem_pk(),
        created_at: 1_200,
        revoked_at: None,
    };
    let bob_member = AuthorizedDmMember::new(
        DmMember {
            identity: bob_id,
            verifying_keys: bob_id_sk.verifying_keys(),
            version: 0,
            role: DmRole::Member,
            joined_at: 1_200,
            devices: vec![AuthorizedDmDevice::new(
                f.state.meta.conversation_id,
                bob_dev,
                &bob_id_sk,
            )],
            left_at: None,
            conversation_id: f.state.meta.conversation_id,
            join_proof: Some(sign_dm_join_proof(
                &bob_token,
                &f.state.meta.conversation_id,
                &bob_id,
            )),
        },
        &bob_id_sk,
    );
    f.state
        .apply_delta(
            &f.params,
            &DmStateDeltaV1 {
                members: Some(vec![bob_member]),
                ..Default::default()
            },
        )
        .unwrap();

    // Add MAX_INVITES + 2 newer unused invites (total > MAX_INVITES).
    let mut extra = Vec::new();
    for i in 1..=(MAX_INVITES + 2) {
        let mut id = [0u8; 32];
        id[0] = i as u8;
        let mut tok = [0x50u8; 32];
        tok[0] = i as u8;
        extra.push(DmInvite::new(
            id,
            f.state.meta.conversation_id,
            &creator_id,
            &tok,
            2_000 + i as i64 * 100,
            20_000 + i as i64 * 100,
            None,
        ));
    }
    f.state
        .apply_delta(
            &f.params,
            &DmStateDeltaV1 {
                invites: Some(extra),
                ..Default::default()
            },
        )
        .expect("merge_invites must deterministically evict excess unused oldest invites");
    assert_eq!(f.state.invites.invites.len(), MAX_INVITES);
    assert!(
        f.state
            .invites
            .invites
            .iter()
            .any(|i| i.invite_id == bob_inv.invite_id),
        "invite backing existing member Bob must never be evicted"
    );
    f.state.verify(&f.params).unwrap();
}

#[test]
fn merge_members_is_symmetric_across_concurrent_different_version_device_updates() {
    let base = fixture();
    let creator_id = base.creator_identity();
    let d1_orig = base.state.members.members[0].member.devices[0].clone();

    let d2_sk = gen_signing_keys();
    let d2 = AuthorizedDmDevice::new(
        base.state.meta.conversation_id,
        DmDevice {
            device_id: device_id(&d2_sk),
            verifying_keys: d2_sk.verifying_keys(),
            kem_pk: gen_kem_pk(),
            created_at: 1_500,
            revoked_at: None,
        },
        &creator_id,
    );
    let d3_sk = gen_signing_keys();
    let d3 = AuthorizedDmDevice::new(
        base.state.meta.conversation_id,
        DmDevice {
            device_id: device_id(&d3_sk),
            verifying_keys: d3_sk.verifying_keys(),
            kem_pk: gen_kem_pk(),
            created_at: 1_600,
            revoked_at: None,
        },
        &creator_id,
    );
    let mut d1_revoked_rec = d1_orig.device.clone();
    d1_revoked_rec.revoked_at = Some(1_800);
    let d1_revoked =
        AuthorizedDmDevice::new(base.state.meta.conversation_id, d1_revoked_rec, &creator_id);

    // Peer A: version 1 with [D1 (active), D2]
    let mut peer_a = base.clone();
    let mut mem_a = peer_a.state.members.members[0].member.clone();
    mem_a.version = 1;
    mem_a.devices = vec![d1_orig.clone(), d2.clone()];
    peer_a
        .state
        .apply_delta(
            &peer_a.params,
            &DmStateDeltaV1 {
                members: Some(vec![AuthorizedDmMember::new(mem_a, &creator_id)]),
                ..Default::default()
            },
        )
        .expect("peer A updates to v1");

    // Peer B: version 2 with [D1 (revoked), D3] (concurrent: does not know about D2!)
    let mut peer_b = base.clone();
    let mut mem_b = peer_b.state.members.members[0].member.clone();
    mem_b.version = 2;
    mem_b.devices = vec![d1_revoked.clone(), d3.clone()];
    peer_b
        .state
        .apply_delta(
            &peer_b.params,
            &DmStateDeltaV1 {
                members: Some(vec![AuthorizedDmMember::new(mem_b, &creator_id)]),
                ..Default::default()
            },
        )
        .expect("peer B updates to v2");

    // Merge in BOTH directions: must succeed and converge identically!
    let mut ab = peer_a.state.clone();
    ab.merge(&base.params, &peer_b.state).expect("merge(A, B)");
    let mut ba = peer_b.state.clone();
    ba.merge(&base.params, &peer_a.state).expect("merge(B, A)");
    assert_eq!(ab, ba, "merge_members must be strictly symmetric");
    ab.verify(&base.params).unwrap();

    let merged_member = &ab.members.members[0].member;
    assert_eq!(merged_member.version, 2);
    assert_eq!(merged_member.devices.len(), 3);
    assert_eq!(
        ab.device(&merged_member.identity, &d1_orig.device.device_id)
            .unwrap()
            .revoked_at,
        Some(1_800)
    );
    assert!(ab
        .device(&merged_member.identity, &d2.device.device_id)
        .is_some());
    assert!(ab
        .device(&merged_member.identity, &d3.device.device_id)
        .is_some());

    // Summary + delta exchange between peer_a and peer_b also converges to `ab`!
    let delta_for_b = peer_a
        .state
        .delta(&peer_b.state.summarize())
        .expect("peer_a emits delta carrying D2");
    let delta_for_a = peer_b
        .state
        .delta(&peer_a.state.summarize())
        .expect("peer_b emits delta carrying v2 + D1_revoked + D3");
    peer_b.state.apply_delta(&base.params, &delta_for_b).unwrap();
    peer_a.state.apply_delta(&base.params, &delta_for_a).unwrap();
    assert_eq!(peer_a.state, ab);
    assert_eq!(peer_b.state, ab);
    assert!(peer_a.state.delta(&peer_b.state.summarize()).is_none());
}

#[test]
fn cross_conversation_invite_replay_is_rejected() {
    let creator_id_seed = random_seed();
    let creator_dev_seed = random_seed();
    let creator_id = signing_key_set_from_seed(&creator_id_seed);
    let creator_dev = signing_key_set_from_seed(&creator_dev_seed);
    let kem_pk = gen_kem_pk();

    let conv1_id = [0x11u8; 32];
    let conv2_id = [0x22u8; 32];
    let params1 = DmParamsV1::root([0xA1u8; 32]);
    let params2 = DmParamsV1::root([0xA2u8; 32]);
    let mut conv1 = DmStateV1::new(conv1_id, &creator_id, &creator_dev, kem_pk.clone(), 1_000);
    let mut conv2 = DmStateV1::new(conv2_id, &creator_id, &creator_dev, kem_pk, 1_000);

    // Creator issues an invite strictly bound to Conv 1.
    let token = [0x55u8; 32];
    let conv1_invite = DmInvite::new(
        [0x77u8; 32],
        conv1_id,
        &creator_id,
        &token,
        1_100,
        10_000,
        None,
    );
    conv1
        .apply_delta(
            &params1,
            &DmStateDeltaV1 {
                invites: Some(vec![conv1_invite.clone()]),
                ..Default::default()
            },
        )
        .expect("conv1 invite applies to conv1");

    // Replaying Conv 1's signed invite into Conv 2 (same creator!) must fail both apply_delta and verify.
    let err = conv2
        .apply_delta(
            &params2,
            &DmStateDeltaV1 {
                invites: Some(vec![conv1_invite.clone()]),
                ..Default::default()
            },
        )
        .expect_err("conv1 invite must not replay into conv2");
    assert!(err.contains("another conversation"), "{err}");

    let mut stuffed = conv2.clone();
    stuffed.invites.invites.push(conv1_invite.clone());
    assert!(stuffed.verify(&params2).is_err());

    // Mutating conversation_id on the invite without re-signing must fail signature verification.
    let mut forged = conv1_invite;
    forged.conversation_id = conv2_id;
    assert!(conv2
        .apply_delta(
            &params2,
            &DmStateDeltaV1 {
                invites: Some(vec![forged]),
                ..Default::default()
            },
        )
        .is_err());
}

#[test]
fn cross_conversation_and_cross_part_replay_is_rejected_for_keys_messages_and_generations() {
    let creator_id_seed = random_seed();
    let creator_dev_seed = random_seed();
    let creator_id = signing_key_set_from_seed(&creator_id_seed);
    let creator_dev = signing_key_set_from_seed(&creator_dev_seed);
    let creator_identity = identity_id(&creator_id);
    let creator_device = device_id(&creator_dev);
    let kem_pk = gen_kem_pk();

    let conv1_id = [0x31u8; 32];
    let conv2_id = [0x32u8; 32];
    let params1_p0 = DmParamsV1::root([0xB1u8; 32]);
    let params1_p1 = DmParamsV1::for_part(conv1_id, creator_identity, 1);
    let params2_p0 = DmParamsV1::root([0xB2u8; 32]);

    let mut conv1_p0 = DmStateV1::new(conv1_id, &creator_id, &creator_dev, kem_pk.clone(), 1_000);
    let mut conv1_p1 = conv1_p0.new_continuation_part();
    let mut conv2_p0 = DmStateV1::new(conv2_id, &creator_id, &creator_dev, kem_pk, 1_000);

    // 1. SealedDmKey bound to Conv 1 cannot replay into Conv 2.
    let kem_ct = gen_kem_ct();
    let conv1_key = sealed_key(
        conv1_id,
        1,
        creator_identity,
        creator_device,
        1_200,
        &creator_dev,
        &kem_ct,
    );
    conv1_p0
        .apply_delta(
            &params1_p0,
            &DmStateDeltaV1 {
                keys: Some(vec![conv1_key.clone()]),
                ..Default::default()
            },
        )
        .expect("conv1 key applies to conv1");
    let err = conv2_p0
        .apply_delta(
            &params2_p0,
            &DmStateDeltaV1 {
                keys: Some(vec![conv1_key]),
                ..Default::default()
            },
        )
        .expect_err("conv1 sealed key must not replay into conv2");
    assert!(err.contains("another conversation"), "{err}");

    // 2. DmGenerationV1 bound to Conv 1 cannot replay into Conv 2.
    let conv1_gen = DmGenerationV1::new(
        conv1_id,
        1,
        None,
        Some([0x99u8; 32]),
        Some(1_500),
        &creator_dev,
    );
    conv1_p0
        .apply_delta(
            &params1_p0,
            &DmStateDeltaV1 {
                generation: Some(conv1_gen.clone()),
                ..Default::default()
            },
        )
        .expect("conv1 generation applies to conv1");
    let err = conv2_p0
        .apply_delta(
            &params2_p0,
            &DmStateDeltaV1 {
                generation: Some(conv1_gen),
                ..Default::default()
            },
        )
        .expect_err("conv1 generation must not replay into conv2");
    assert!(err.contains("another conversation"), "{err}");

    // 3. DmMessage bound to (Conv 1, part 0) cannot replay into Conv 2 (part 0) OR Conv 1 (part 1).
    let conv1_p0_msg = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            conversation_id: conv1_id,
            part: 0,
            author: creator_identity,
            device: creator_device,
            key_version: 1,
            created_at: 1_600,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: b"conv1-part0".to_vec(),
            nonce: [4u8; 24],
            reply_to: None,
            declared_len: 11,
        },
        &creator_dev,
    );
    conv1_p0
        .apply_delta(
            &params1_p0,
            &DmStateDeltaV1 {
                messages: Some(vec![conv1_p0_msg.clone()]),
                ..Default::default()
            },
        )
        .expect("conv1 part 0 message applies to conv1 part 0");

    let err_conv = conv2_p0
        .apply_delta(
            &params2_p0,
            &DmStateDeltaV1 {
                messages: Some(vec![conv1_p0_msg.clone()]),
                ..Default::default()
            },
        )
        .expect_err("conv1 message must not replay into conv2");
    assert!(err_conv.contains("another conversation"), "{err_conv}");

    let err_part = conv1_p1
        .apply_delta(
            &params1_p1,
            &DmStateDeltaV1 {
                messages: Some(vec![conv1_p0_msg]),
                ..Default::default()
            },
        )
        .expect_err("part 0 message must not replay into part 1");
    assert!(err_part.contains("another conversation part"), "{err_part}");

    // A message properly bound to (Conv 1, part 1) applies to part 1 and cannot replay into part 0.
    let conv1_p1_msg = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            conversation_id: conv1_id,
            part: 1,
            author: creator_identity,
            device: creator_device,
            key_version: 1,
            created_at: 1_700,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: b"conv1-part1".to_vec(),
            nonce: [5u8; 24],
            reply_to: None,
            declared_len: 11,
        },
        &creator_dev,
    );
    conv1_p1
        .apply_delta(
            &params1_p1,
            &DmStateDeltaV1 {
                messages: Some(vec![conv1_p1_msg.clone()]),
                ..Default::default()
            },
        )
        .expect("part 1 message applies to part 1");
    assert!(conv1_p0
        .apply_delta(
            &params1_p0,
            &DmStateDeltaV1 {
                messages: Some(vec![conv1_p1_msg]),
                ..Default::default()
            },
        )
        .is_err());
}

#[test]
fn audit_5a_cross_conv_device_read_open_gen_and_concurrent_revocation_convergence() {
    let creator_id = signing_key_set_from_seed(&[0x41u8; 32]);
    let creator_dev = signing_key_set_from_seed(&[0x42u8; 32]);
    let creator_identity = identity_id(&creator_id);
    let creator_device = device_id(&creator_dev);
    let kem_pk = gen_kem_pk();

    let conv1_id = [0x51u8; 32];
    let conv2_id = [0x52u8; 32];
    let params1 = DmParamsV1::root([0xC1u8; 32]);
    let params2 = DmParamsV1::root([0xC2u8; 32]);
    let mut conv1 = DmStateV1::new(conv1_id, &creator_id, &creator_dev, kem_pk.clone(), 1_000);
    let mut conv2 = DmStateV1::new(conv2_id, &creator_id, &creator_dev, kem_pk, 1_000);

    // 1. Read entry bound to Conv 1 cannot replay into Conv 2.
    let read_conv1 = AuthorizedDmRead::new(
        DmReadEntry {
            conversation_id: conv1_id,
            member: creator_identity,
            device: creator_device,
            last_message: [0xABu8; 32],
            version: 1,
            updated_at: 1_500,
        },
        &creator_dev,
    );
    conv1
        .apply_delta(
            &params1,
            &DmStateDeltaV1 {
                read: Some(vec![read_conv1.clone()]),
                ..Default::default()
            },
        )
        .expect("conv1 read applies to conv1");
    assert!(conv2
        .apply_delta(
            &params2,
            &DmStateDeltaV1 {
                read: Some(vec![read_conv1]),
                ..Default::default()
            },
        )
        .is_err());

    // 2. AuthorizedDmDevice signed for Conv 1 cannot replay into Conv 2.
    let mut conv1_dev_revoked = conv1.members.members[0].member.devices[0].device.clone();
    conv1_dev_revoked.revoked_at = Some(2_000);
    let auth_revoked_conv1 = AuthorizedDmDevice::new(conv1_id, conv1_dev_revoked, &creator_id);
    let mut mem_conv2 = conv2.members.members[0].member.clone();
    mem_conv2.version = 1;
    mem_conv2.devices = vec![auth_revoked_conv1];
    assert!(conv2
        .apply_delta(
            &params2,
            &DmStateDeltaV1 {
                members: Some(vec![AuthorizedDmMember::new(mem_conv2, &creator_id)]),
                ..Default::default()
            },
        )
        .is_err());

    // 3. Monotonic timestamps: revoked_at < created_at and left_at < joined_at are rejected.
    let mut bad_rev = conv1.members.members[0].member.devices[0].device.clone();
    bad_rev.revoked_at = Some(999);
    let auth_bad_rev = AuthorizedDmDevice::new(conv1_id, bad_rev, &creator_id);
    assert!(auth_bad_rev
        .verify_with_identity(&conv1_id, &creator_id.verifying_keys())
        .is_err());

    let mut bad_left = conv1.members.members[0].member.clone();
    bad_left.version = 1;
    bad_left.left_at = Some(999);
    assert!(AuthorizedDmMember::new(bad_left, &creator_id)
        .verify()
        .is_err());

    // 4. Open generation (closed_at: None) cannot be signed by a revoked device,
    //    and concurrent message + revocation merge is strictly symmetric.
    let mut peer_a = conv1.clone();
    let msg_after = AuthorizedDmMessage::new(
        DmMessage {
            id: [0u8; 32],
            conversation_id: conv1_id,
            part: 0,
            author: creator_identity,
            device: creator_device,
            key_version: 0,
            created_at: 2_500,
            content_type: CONTENT_TYPE_TEXT,
            ciphertext: b"concurrent-after-revoke".to_vec(),
            nonce: [7u8; 24],
            reply_to: None,
            declared_len: 23,
        },
        &creator_dev,
    );
    peer_a
        .apply_delta(
            &params1,
            &DmStateDeltaV1 {
                messages: Some(vec![msg_after]),
                ..Default::default()
            },
        )
        .unwrap();

    let mut peer_b = conv1.clone();
    let mut mem_b = peer_b.members.members[0].member.clone();
    mem_b.version = 1;
    let mut dev_b = mem_b.devices[0].device.clone();
    dev_b.revoked_at = Some(2_000);
    mem_b.devices[0] = AuthorizedDmDevice::new(conv1_id, dev_b, &creator_id);
    peer_b
        .apply_delta(
            &params1,
            &DmStateDeltaV1 {
                members: Some(vec![AuthorizedDmMember::new(mem_b, &creator_id)]),
                ..Default::default()
            },
        )
        .unwrap();

    // Open generation with closed_at: None from revoked device must fail.
    let open_gen = DmGenerationV1::new(conv1_id, 1, None, Some([0x77u8; 32]), None, &creator_dev);
    assert!(peer_b
        .apply_delta(
            &params1,
            &DmStateDeltaV1 {
                generation: Some(open_gen),
                ..Default::default()
            },
        )
        .is_err());

    // Merge peer_a and peer_b in BOTH directions -> symmetric convergence!
    let mut ab = peer_a.clone();
    ab.merge(&params1, &peer_b).expect("merge(A, B)");
    let mut ba = peer_b.clone();
    ba.merge(&params1, &peer_a).expect("merge(B, A)");
    assert_eq!(ab, ba);
    assert!(ab.messages.messages.is_empty());
    ab.verify(&params1).unwrap();

    // 5. Trailing CBOR bytes rejected by decode_state.
    let mut wire = encode(&ab).unwrap();
    wire.push(0x00);
    assert!(decode_state(&wire).is_err());
}
