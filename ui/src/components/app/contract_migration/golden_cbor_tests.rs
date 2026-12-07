//! Golden CBOR compatibility fixtures for all 13 Fora contract families
//! (14 state/parameter pairs: the 8 forum-family contracts with both topic head
//! and topic continuation page, plus `dm`, `dm_inbox`, `directory`, `vault`,
//! and `blob`).
//!
//! Frozen binary `.cbor` snapshots live in `ui/tests/golden_cbor/v864/` and
//! must NEVER be overwritten in place: any future schema or verification change
//! that breaks decoding or `verify()` on these historical bytes will fail
//! `cargo test --locked -p fora-ui --bin fora-ui` before a WASM is ever built.

use super::{verify_carry_forward_state, ContractKind};
use crate::util::to_cbor_vec;
use fora_blob_core::{
    board_owner_key_set_id, sha256, uploader_key_set_id, BlobParametersV1, BlobStateV1,
};
use fora_core::board_state::activity::{
    ActivityDeltaV1, ActivityEntryV1, ActivityParametersV1, ActivityStateV1,
};
use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use fora_core::board_state::member::{AuthorizedMember, Member};
use fora_core::board_state::member_info::MemberInfo;
use fora_core::board_state::member_shards::{
    member_shard_bucket, MemberProofV1, MemberShardDeltaV1, MemberShardEntryV1,
    MemberShardParametersV1, MemberShardStateV1,
};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::notice::{AuthorizedBoardNoticeV1, BoardNoticeV1, OptionalBoardNoticeV1};
use fora_core::board_state::privacy::{BoardCipherSpec, BoardDisplayMetadata, SealedBytes};
use fora_core::board_state::profiles::{
    profile_shard_bucket, ProfileDeltaV1, ProfileEntryV1, ProfileShardParametersV1, ProfileStateV1,
};
use fora_core::board_state::report_feed::{
    ModerationParametersV1, ReportFeedDeltaV1, ReportFeedStateV1,
};
use fora_core::board_state::reports::ReportReason;
use fora_core::board_state::secret::{
    AuthorizedEncryptedSecretForMember, AuthorizedSecretVersionRecord, EncryptedSecretForMemberV1,
    SecretVersionRecordV1,
};
use fora_core::board_state::secret_shards::{
    secret_shard_bucket, SecretShardDeltaV1, SecretShardParametersV1, SecretShardStateV1,
};
use fora_core::board_state::section_pages::{
    AuthorizedSectionPageHeaderV1, SectionPageDeltaV1, SectionPageHeaderV1, SectionPageStateV1,
};
use fora_core::board_state::sections::{AuthorizedSectionV1, SectionId, SectionParametersV1, SectionV1};
use fora_core::board_state::topics::{
    AuthorizedTopicActivityV1, AuthorizedTopicEntryV1, AuthorizedTopicReportResolutionV1,
    AuthorizedTopicReportV1, TopicActivityV1, TopicEntryV1, TopicReportResolutionV1, TopicReportV1,
};
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1, OwnerKeysV1};
use fora_core::crypto::ForaSigningKey;
use fora_core::dm_inbox::{DmInboxDeltaV1, DmInboxEntryV1, DmInboxParametersV1, DmInboxStateV1};
use fora_core::util::sign_struct;
use fora_directory_core::{
    DirectoryDeltaV1, DirectoryListingV1, DirectoryParametersV1, DirectoryStateV1, MS_PER_DAY,
};
use fora_dm_core::{
    kem_secret_from_seed, signing_key_set_from_seed, DmInvite, DmParamsV1, DmStateDeltaV1,
    DmStateV1,
};
use fora_topic_core::{
    AuthorizedParticipantV1, AuthorizedTopicActionV1, AuthorizedTopicHeaderV1,
    AuthorizedTopicPageHeaderV1, AuthorizedTopicPolicyV1, AuthorizedTopicPostV1,
    ParticipantCertificateV1, ParticipantRecordV1, TopicActionKind, TopicActionV1,
    TopicAuthorityV1, TopicGenerationV1, TopicHeaderV1, TopicPageHeaderV1, TopicPageStateV1,
    TopicParamsV1, TopicPolicyV1, TopicPostV1, TopicStateV1, DEFAULT_TOPIC_PAGE_SIZE,
    PROTOCOL_VERSION,
};
use fora_vault_core::{
    vault_signing_key_set, VaultContractStateV1, VaultParametersV1, VaultStateV1,
};
use freenet_crypto::{AlgId, SigningKeySet, HYBRID_DEFAULT};
use std::collections::BTreeMap;
use std::time::{Duration, SystemTime};

fn owner_sk() -> ForaSigningKey {
    ForaSigningKey::from_bytes(&[0x11u8; 32])
}

fn member_sk() -> ForaSigningKey {
    ForaSigningKey::from_bytes(&[0x22u8; 32])
}

fn section_id() -> SectionId {
    MessageId::from_bytes([0x33u8; 32])
}

fn topic_id() -> [u8; 32] {
    [0x44u8; 32]
}

fn make_owner_invited_member(owner: &ForaSigningKey, member: &ForaSigningKey) -> AuthorizedMember {
    let owner_id = owner.member_id();
    AuthorizedMember::new(
        Member {
            owner_member_id: owner_id,
            invited_by: owner_id,
            member_vk: member.verifying_key(),
            join_proof: None,
            open_join: None,
        },
        owner,
    )
}

fn make_member_proof(owner: &ForaSigningKey, member: &ForaSigningKey) -> Box<MemberProofV1> {
    Box::new(MemberProofV1 {
        ownership_transfers: Vec::new(),
        membership: Some(Box::new(MemberShardEntryV1 {
            member: make_owner_invited_member(owner, member),
            invite_chain: Vec::new(),
            invite_token: None,
            ownership_transfers: Vec::new(),
            board_config: None,
        })),
    })
}

fn build_board_fixture() -> (Vec<u8>, Vec<u8>) {
    let owner = owner_sk();
    let params = ChatBoardParametersV1 {
        owner: owner.key_set_id(),
    };
    let config = Configuration {
        owner_member_id: params.owner_id(),
        display: BoardDisplayMetadata::public(
            "Golden Plaza".to_string(),
            Some("Golden compatibility fixture forum".to_string()),
        ),
        ..Default::default()
    };
    let mut state = ChatBoardStateV1 {
        owner_keys: OwnerKeysV1::new(owner.verifying_key()),
        configuration: AuthorizedConfigurationV1::new(config, &owner),
        ..Default::default()
    };
    state.sections.sections.push(AuthorizedSectionV1::new(
        SectionV1 {
            id: section_id(),
            parent: None,
            name: "General".to_string(),
            description: Some("General discussion".to_string()),
            icon: None,
            color: "#10b981".to_string(),
            allowed_roles: Vec::new(),
            sealed_name: None,
            hidden: false,
            is_group: false,
            sort_order: 0,
            images_allowed: true,
            auto_moderated_topics: None,
            generation: 1,
            deleted: false,
            contract: None,
            signed_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        },
        &owner,
        None,
    ));
    let notice = BoardNoticeV1 {
        enabled: true,
        text: SealedBytes::public(b"Welcome to Golden Plaza".to_vec()),
        version: 1,
        updated_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
        show_label: false,
    };
    state.notice = OptionalBoardNoticeV1(Some(AuthorizedBoardNoticeV1::new(notice, &owner)));

    let params_bytes = to_cbor_vec(&params);
    let state_bytes = to_cbor_vec(&state);
    verify_carry_forward_state(ContractKind::Board, &params_bytes, &state_bytes)
        .expect("board golden fixture must verify");
    (params_bytes, state_bytes)
}

fn build_section_fixture() -> (Vec<u8>, Vec<u8>) {
    let owner = owner_sk();
    let member = member_sk();
    let params = SectionParametersV1 {
        owner: owner.key_set_id(),
        section: section_id(),
        page: 1,
    };
    let header = AuthorizedSectionPageHeaderV1::new(
        SectionPageHeaderV1 {
            board: owner.key_set_id(),
            section: section_id(),
            section_chain: vec![section_id()],
            page: 1,
            page_size: 20,
            allowed_roles: Vec::new(),
            created_at: 1_700_000_000_000,
        },
        &owner,
    );
    let mut state = SectionPageStateV1 {
        owner_keys: Some(owner.verifying_key()),
        header: Some(header),
        ..Default::default()
    };
    let entry = AuthorizedTopicEntryV1::new(
        TopicEntryV1 {
            topic_id: MessageId::from_bytes(topic_id()),
            part: 0,
            protocol_version: 1,
            author: member.member_id(),
            section: Some(section_id()),
            section_chain: vec![section_id()],
            title: SealedBytes::public(b"Golden Topic".to_vec()),
            preview: SealedBytes::public(b"Preview text".to_vec()),
            header_hash: [0x55u8; 32],
            created_at: 1_700_000_001_000,
            generation: 1,
        },
        &member,
    );
    state
        .apply_delta(
            &params,
            &SectionPageDeltaV1 {
                authors: vec![make_owner_invited_member(&owner, &member)],
                entries: vec![entry],
                ..Default::default()
            },
        )
        .expect("section delta applies");

    let params_bytes = to_cbor_vec(&params);
    let state_bytes = to_cbor_vec(&state);
    verify_carry_forward_state(ContractKind::Section, &params_bytes, &state_bytes)
        .expect("section golden fixture must verify");
    (params_bytes, state_bytes)
}

fn make_topic_participant(owner: &ForaSigningKey, member: &ForaSigningKey) -> AuthorizedParticipantV1 {
    let record = ParticipantRecordV1 {
        member_id: member.member_id(),
        member_vk: member.verifying_key(),
        certificate: ParticipantCertificateV1 {
            member: make_owner_invited_member(owner, member),
            chain: Vec::new(),
            token: None,
            join_proof: None,
            board_config: None,
        },
        joined_at: 1_700_000_000_500,
    };
    AuthorizedParticipantV1::new(record, member)
}

fn make_topic_authority(owner: &ForaSigningKey) -> TopicAuthorityV1 {
    let policy = TopicPolicyV1 {
        updated_at: 1_700_000_000_100,
        ..Default::default()
    };
    TopicAuthorityV1 {
        policy: Some(AuthorizedTopicPolicyV1::new(policy, owner)),
        ..Default::default()
    }
}

fn build_topic_head_fixture() -> (Vec<u8>, Vec<u8>) {
    let owner = owner_sk();
    let member = member_sk();
    let params = TopicParamsV1::new(owner.key_set_id(), topic_id(), 0);
    let header = AuthorizedTopicHeaderV1::new(
        TopicHeaderV1 {
            topic_id: topic_id(),
            author: owner.member_id(),
            author_key: owner.verifying_key(),
            section: None,
            section_chain: Vec::new(),
            title: SealedBytes::public(b"Golden Topic".to_vec()),
            body: SealedBytes::public(b"Initial post body for golden CBOR test".to_vec()),
            images: Vec::new(),
            auto_moderated: false,
            initial_post_pow_bits: 0,
            post_pow_nonce: None,
            created_at: 1_700_000_000_500,
            nonce: [0x01u8; 16],
        },
        &owner,
    );
    let reply = AuthorizedTopicPostV1::new(
        TopicPostV1 {
            author: member.member_id(),
            parent: None,
            content: SealedBytes::public(b"Golden reply body".to_vec()),
            images: Vec::new(),
            created_at: 1_700_000_002_000,
            nonce: [0x02u8; 16],
            post_pow_nonce: None,
        },
        &member,
    );
    let reply_id = reply.id();
    let reaction = AuthorizedTopicActionV1::new(
        TopicActionV1 {
            kind: TopicActionKind::React,
            target: reply_id,
            payload: SealedBytes::public(b"\xF0\x9F\x91\x8D".to_vec()),
            generation: 1,
            created_at: 1_700_000_003_000,
            signer: owner.member_id(),
        },
        &owner,
        None,
    );
    let mut posts = BTreeMap::new();
    posts.insert(reply_id, reply);
    let state = TopicStateV1 {
        board_owner_keys: Some(owner.verifying_key()),
        header: Some(header),
        authority: make_topic_authority(&owner),
        participants: vec![make_topic_participant(&owner, &member)],
        posts,
        actions: vec![reaction],
        generation: TopicGenerationV1::new(0),
        ..Default::default()
    };

    let params_bytes = to_cbor_vec(&params);
    let state_bytes = to_cbor_vec(&state);
    verify_carry_forward_state(ContractKind::Topic, &params_bytes, &state_bytes)
        .expect("topic head golden fixture must verify");
    (params_bytes, state_bytes)
}

fn build_topic_page_fixture() -> (Vec<u8>, Vec<u8>) {
    let owner = owner_sk();
    let member = member_sk();
    let params = TopicParamsV1::new(owner.key_set_id(), topic_id(), 1);
    let page_header = AuthorizedTopicPageHeaderV1::new(
        TopicPageHeaderV1 {
            topic_id: topic_id(),
            part: 1,
            header_hash: [0x51u8; 32],
            previous_hash: [0x52u8; 32],
            topic_author: owner.member_id(),
            auto_moderated: false,
            section_chain: Vec::new(),
            allowed_roles: Vec::new(),
            images_allowed: true,
            max_posts: DEFAULT_TOPIC_PAGE_SIZE as u32,
            creator: owner.member_id(),
            created_at: 1_700_000_010_000,
            initial_post_pow_bits: 0,
        },
        &owner,
    );
    let post = AuthorizedTopicPostV1::new(
        TopicPostV1 {
            author: member.member_id(),
            parent: None,
            content: SealedBytes::public(b"Continuation page reply".to_vec()),
            images: Vec::new(),
            created_at: 1_700_000_011_000,
            nonce: [0x03u8; 16],
            post_pow_nonce: None,
        },
        &member,
    );
    let mut posts = BTreeMap::new();
    posts.insert(post.id(), post);
    let state = TopicPageStateV1 {
        version: PROTOCOL_VERSION,
        board_owner_keys: Some(owner.verifying_key()),
        header: Some(page_header),
        head_proof: None,
        authority: make_topic_authority(&owner),
        participants: vec![make_topic_participant(&owner, &member)],
        trust: Vec::new(),
        posts,
        actions: Vec::new(),
        approvals: Vec::new(),
        generation: TopicGenerationV1 {
            part: 1,
            closed_at: None,
            next_part: None,
            previous_hash: Some([0x52u8; 32]),
            close_proof: None,
        },
        seal: None,
        post_seal_actions: Vec::new(),
    };

    let params_bytes = to_cbor_vec(&params);
    let state_bytes = to_cbor_vec(&state);
    verify_carry_forward_state(ContractKind::Topic, &params_bytes, &state_bytes)
        .expect("topic page golden fixture must verify");
    (params_bytes, state_bytes)
}

fn build_member_fixture() -> (Vec<u8>, Vec<u8>) {
    let owner = owner_sk();
    let member = member_sk();
    let bucket = member_shard_bucket(&member.member_id());
    let params = MemberShardParametersV1 {
        owner: owner.key_set_id(),
        bucket,
    };
    let entry = MemberShardEntryV1 {
        member: make_owner_invited_member(&owner, &member),
        invite_chain: Vec::new(),
        invite_token: None,
        ownership_transfers: Vec::new(),
        board_config: None,
    };
    let mut state = MemberShardStateV1::default();
    state
        .apply_delta(
            &params,
            &MemberShardDeltaV1 {
                owner_keys: Some(owner.verifying_key()),
                entries: vec![entry],
            },
        )
        .expect("member shard delta applies");

    let params_bytes = to_cbor_vec(&params);
    let state_bytes = to_cbor_vec(&state);
    verify_carry_forward_state(ContractKind::Member, &params_bytes, &state_bytes)
        .expect("member shard golden fixture must verify");
    (params_bytes, state_bytes)
}

fn build_profile_fixture() -> (Vec<u8>, Vec<u8>) {
    let owner = owner_sk();
    let member = member_sk();
    let bucket = profile_shard_bucket(&member.member_id());
    let params = ProfileShardParametersV1 {
        owner: owner.key_set_id(),
        bucket,
    };
    let info = MemberInfo {
        member_id: member.member_id(),
        version: 1,
        preferred_nickname: SealedBytes::public(b"Alice".to_vec()),
    };
    let mut entry = ProfileEntryV1::new(info, &member);
    entry.proof = Some(make_member_proof(&owner, &member));
    let mut state = ProfileStateV1::default();
    state
        .apply_delta(
            &params,
            &ProfileDeltaV1 {
                owner_keys: Some(owner.verifying_key()),
                entries: vec![entry],
                mail_addresses: Vec::new(),
            },
        )
        .expect("profile shard delta applies");

    let params_bytes = to_cbor_vec(&params);
    let state_bytes = to_cbor_vec(&state);
    verify_carry_forward_state(ContractKind::Profile, &params_bytes, &state_bytes)
        .expect("profile shard golden fixture must verify");
    (params_bytes, state_bytes)
}

fn build_secret_fixture() -> (Vec<u8>, Vec<u8>) {
    let owner = owner_sk();
    let member = member_sk();
    let bucket = secret_shard_bucket(&member.member_id());
    let params = SecretShardParametersV1 {
        owner: owner.key_set_id(),
        bucket,
    };
    let ver1 = AuthorizedSecretVersionRecord::new(
        SecretVersionRecordV1 {
            version: 1,
            cipher_spec: BoardCipherSpec::Aes256Gcm,
            created_at: SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000),
            category_id: None,
        },
        &owner,
    );
    let blob1 = AuthorizedEncryptedSecretForMember::new(
        EncryptedSecretForMemberV1 {
            member_id: member.member_id(),
            secret_version: 1,
            ciphertext: vec![0xA1, 0xB2, 0xC3, 0xD4],
            nonce: [0x05u8; 12],
            sender_ephemeral_public_key: [0x06u8; 32],
            provider: owner.member_id(),
            category_id: None,
        },
        &owner,
    );
    let mut state = SecretShardStateV1::default();
    state
        .apply_delta(
            &params,
            &SecretShardDeltaV1 {
                owner_keys: Some(owner.verifying_key()),
                board_versions: vec![ver1],
                board_secrets: vec![blob1],
                ..Default::default()
            },
        )
        .expect("secret shard delta applies");

    let params_bytes = to_cbor_vec(&params);
    let state_bytes = to_cbor_vec(&state);
    verify_carry_forward_state(ContractKind::Secret, &params_bytes, &state_bytes)
        .expect("secret shard golden fixture must verify");
    (params_bytes, state_bytes)
}

fn build_moderation_fixture() -> (Vec<u8>, Vec<u8>) {
    let owner = owner_sk();
    let member = member_sk();
    let params = ModerationParametersV1 {
        owner: owner.key_set_id(),
        section: None,
    };
    let report_val = TopicReportV1 {
        topic_id: MessageId::from_bytes(topic_id()),
        post_id: None,
        reporter: member.member_id(),
        reason: ReportReason::Spam,
        body: SealedBytes::public(b"Off-topic spam".to_vec()),
        created_at: 1_700_000_005_000,
        generation: 1,
    };
    let report = AuthorizedTopicReportV1 {
        signature: sign_struct(&report_val, &member),
        report: report_val,
        signer_key: Some(member.verifying_key()),
        proof: Some(make_member_proof(&owner, &member)),
    };
    let res_val = TopicReportResolutionV1 {
        topic_id: MessageId::from_bytes(topic_id()),
        post_id: None,
        reporter: member.member_id(),
        resolved_by: owner.member_id(),
        created_at: 1_700_000_006_000,
        generation: 1,
    };
    let resolution = AuthorizedTopicReportResolutionV1 {
        signature: sign_struct(&res_val, &owner),
        resolution: res_val,
        signer_key: Some(owner.verifying_key()),
        authority: None,
        ownership_transfers: Vec::new(),
    };
    let mut state = ReportFeedStateV1::default();
    state
        .apply_delta(
            &params,
            &ReportFeedDeltaV1 {
                owner_keys: Some(owner.verifying_key()),
                reports: vec![report],
                resolutions: vec![resolution],
                ..Default::default()
            },
        )
        .expect("moderation feed delta applies");

    let params_bytes = to_cbor_vec(&params);
    let state_bytes = to_cbor_vec(&state);
    verify_carry_forward_state(ContractKind::Moderation, &params_bytes, &state_bytes)
        .expect("moderation feed golden fixture must verify");
    (params_bytes, state_bytes)
}

fn build_activity_fixture() -> (Vec<u8>, Vec<u8>) {
    let owner = owner_sk();
    let params = ActivityParametersV1 {
        owner: owner.key_set_id(),
        section: None,
    };
    let tid = MessageId::from_bytes(topic_id());
    let val = TopicActivityV1 {
        topic_id: tid,
        part: 0,
        last_activity: 1_700_000_004_000,
        last_post_id: None,
        reply_count: 1,
        pending_approvals: 0,
        generation: 1,
    };
    let entry = ActivityEntryV1 {
        topic_id: tid,
        part: 0,
        activity: AuthorizedTopicActivityV1 {
            signature: sign_struct(&val, &owner),
            activity: val,
            signer: Some(owner.member_id()),
            signer_key: Some(owner.verifying_key()),
        },
        proof: None,
    };
    let mut state = ActivityStateV1::default();
    state
        .apply_delta(
            &params,
            &ActivityDeltaV1 {
                owner_keys: Some(owner.verifying_key()),
                entries: vec![entry],
            },
        )
        .expect("activity feed delta applies");

    let params_bytes = to_cbor_vec(&params);
    let state_bytes = to_cbor_vec(&state);
    verify_carry_forward_state(ContractKind::Activity, &params_bytes, &state_bytes)
        .expect("activity feed golden fixture must verify");
    (params_bytes, state_bytes)
}

fn build_dm_fixture() -> (Vec<u8>, Vec<u8>) {
    let creator_id_sk = signing_key_set_from_seed(&[0x61u8; 32]);
    let creator_dev_sk = signing_key_set_from_seed(&[0x62u8; 32]);
    let creator_kem_pk = kem_secret_from_seed(&[0x63u8; 32]).public_key().clone();
    let params = DmParamsV1::root([0x64u8; 32]);
    let mut state = DmStateV1::new(
        [0x65u8; 32],
        &creator_id_sk,
        &creator_dev_sk,
        creator_kem_pk,
        1_700_000_000_000,
    );
    let invite = DmInvite::new(
        [0x66u8; 32],
        state.meta.conversation_id,
        &creator_id_sk,
        &[0x67u8; 32],
        1_700_000_000_000,
        1_700_000_086_400,
        None,
    );
    state
        .apply_delta(
            &params,
            &DmStateDeltaV1 {
                invites: Some(vec![invite]),
                ..Default::default()
            },
        )
        .expect("dm delta applies");
    state.verify(&params).expect("dm golden fixture verifies");
    (to_cbor_vec(&params), to_cbor_vec(&state))
}

fn build_dm_inbox_fixture() -> (Vec<u8>, Vec<u8>) {
    let recipient = owner_sk();
    let sender = member_sk();
    let params = DmInboxParametersV1::new(recipient.key_set_id());
    let entry = DmInboxEntryV1::new(
        &params.recipient_id,
        &sender,
        1_700_000_000_000,
        [0x71u8; 32],
        [0x72u8; 12],
        vec![0xDE, 0xAD, 0xBE, 0xEF],
    );
    let mut state = DmInboxStateV1::default();
    state
        .apply_delta(
            &params,
            &DmInboxDeltaV1 {
                entries: vec![entry],
                ..Default::default()
            },
        )
        .expect("dm inbox delta applies");
    state
        .verify(&params)
        .expect("dm inbox golden fixture verifies");
    (to_cbor_vec(&params), to_cbor_vec(&state))
}

fn build_directory_fixture() -> (Vec<u8>, Vec<u8>) {
    const OWNER_ALGS: &[AlgId] = &[
        AlgId::ED25519,
        AlgId::ML_DSA_65,
        AlgId::SLH_DSA_SHA2_128S,
    ];
    let params = DirectoryParametersV1::default();
    let seed = [0x81u8; 32];
    let owner_vks = SigningKeySet::from_seed(&seed, OWNER_ALGS)
        .expect("dir owner vks")
        .verifying_keys();
    let owner_hybrid_sk = SigningKeySet::from_seed(&seed, HYBRID_DEFAULT).expect("dir hybrid sk");
    let listing = DirectoryListingV1::new_signed(
        &params,
        owner_vks,
        &owner_hybrid_sk,
        "Golden Plaza".to_string(),
        "Decentralized compatibility fixture forum".to_string(),
        "rust".to_string(),
        100 * MS_PER_DAY,
        100 * MS_PER_DAY,
        1,
        false,
    )
    .expect("directory listing signs");
    let mut state = DirectoryStateV1::default();
    state
        .apply_delta(
            &params,
            &DirectoryDeltaV1 {
                listings: vec![listing],
                pings: Vec::new(),
            },
        )
        .expect("directory delta applies");
    state
        .verify(&params)
        .expect("directory golden fixture verifies");
    (to_cbor_vec(&params), to_cbor_vec(&state))
}

fn build_vault_fixture() -> (Vec<u8>, Vec<u8>) {
    let master = [0x91u8; 32];
    let sk = vault_signing_key_set(&master);
    let params = VaultParametersV1::from_master_seed(&master);
    let snap = VaultStateV1::new_signed(
        &sk,
        1,
        1_700_000_000_000,
        [0x92u8; 12],
        vec![0xABu8; 64],
    )
    .expect("vault snapshot signs");
    let state = VaultContractStateV1 {
        snapshot: Some(snap),
    };
    state
        .verify(&params)
        .expect("vault golden fixture verifies");
    (to_cbor_vec(&params), to_cbor_vec(&state))
}

fn build_blob_fixture() -> (Vec<u8>, Vec<u8>) {
    const OWNER_ALGS: &[AlgId] = &[
        AlgId::ED25519,
        AlgId::ML_DSA_65,
        AlgId::SLH_DSA_SHA2_128S,
    ];
    let uploader_sk = SigningKeySet::from_seed(&[0xA1u8; 32], HYBRID_DEFAULT).expect("uploader sk");
    let uploader_vks = uploader_sk.verifying_keys();
    let owner_vks = SigningKeySet::from_seed(&[0xA2u8; 32], OWNER_ALGS)
        .expect("blob owner vks")
        .verifying_keys();
    let payload = b"golden webp fixture bytes".to_vec();
    let params = BlobParametersV1::new(
        sha256(&payload),
        uploader_key_set_id(&uploader_vks),
        board_owner_key_set_id(&owner_vks),
        board_owner_key_set_id(&owner_vks),
    );
    let state = BlobStateV1::live(&params, "image/webp".to_string(), 640, 480, payload)
        .sign_live(&params, &uploader_sk)
        .expect("blob signs");
    state
        .validate(&params)
        .expect("blob golden fixture validates");
    (to_cbor_vec(&params), to_cbor_vec(&state))
}

type FixtureBuilder = fn() -> (Vec<u8>, Vec<u8>);

fn all_builders() -> Vec<(&'static str, FixtureBuilder)> {
    vec![
        ("board", build_board_fixture),
        ("section", build_section_fixture),
        ("topic_head", build_topic_head_fixture),
        ("topic_page", build_topic_page_fixture),
        ("member", build_member_fixture),
        ("profile", build_profile_fixture),
        ("secret", build_secret_fixture),
        ("moderation", build_moderation_fixture),
        ("activity", build_activity_fixture),
        ("dm", build_dm_fixture),
        ("dm_inbox", build_dm_inbox_fixture),
        ("directory", build_directory_fixture),
        ("vault", build_vault_fixture),
        ("blob", build_blob_fixture),
    ]
}

/// One-shot generator for adding a NEW versioned golden snapshot directory.
/// NEVER overwrite an existing committed snapshot directory (e.g. `v864`)!
///
/// Usage:
/// `FORA_GENERATE_GOLDEN_DIR=v864 cargo test --locked -p fora-ui --bin fora-ui generate_golden_cbor_snapshots -- --ignored --nocapture`
#[test]
#[ignore = "explicit snapshot generator; requires FORA_GENERATE_GOLDEN_DIR"]
fn generate_golden_cbor_snapshots() {
    let gen_name = std::env::var("FORA_GENERATE_GOLDEN_DIR")
        .expect("Set FORA_GENERATE_GOLDEN_DIR (e.g. v864) to generate a new golden snapshot dir");
    assert!(
        !gen_name.is_empty()
            && gen_name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid FORA_GENERATE_GOLDEN_DIR: {gen_name}"
    );
    let out_dir = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .join("tests")
        .join("golden_cbor")
        .join(&gen_name);
    std::fs::create_dir_all(&out_dir).expect("create golden_cbor dir");
    for (name, builder) in all_builders() {
        let (params_bytes, state_bytes) = builder();
        let params_path = out_dir.join(format!("{name}.params.cbor"));
        let state_path = out_dir.join(format!("{name}.state.cbor"));
        std::fs::write(&params_path, &params_bytes).expect("write params fixture");
        std::fs::write(&state_path, &state_bytes).expect("write state fixture");
        println!(
            "wrote {name}: params={}B state={}B",
            params_bytes.len(),
            state_bytes.len()
        );
    }
}

macro_rules! golden_v864_pair {
    ($name:literal) => {
        (
            include_bytes!(concat!(
                "../../../../tests/golden_cbor/v864/",
                $name,
                ".params.cbor"
            )) as &'static [u8],
            include_bytes!(concat!(
                "../../../../tests/golden_cbor/v864/",
                $name,
                ".state.cbor"
            )) as &'static [u8],
        )
    };
}

fn verify_standalone_fixture(
    name: &str,
    params_bytes: &[u8],
    state_bytes: &[u8],
) -> Result<(), String> {
    match name {
        "dm" => {
            let params: DmParamsV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode dm params: {e}"))?;
            let state: DmStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode dm state: {e}"))?;
            state.verify(&params)
        }
        "dm_inbox" => {
            let params: DmInboxParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode dm_inbox params: {e}"))?;
            let state: DmInboxStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode dm_inbox state: {e}"))?;
            state.verify(&params)
        }
        "directory" => {
            let params: DirectoryParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode directory params: {e}"))?;
            let state: DirectoryStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode directory state: {e}"))?;
            state.verify(&params)
        }
        "vault" => {
            let params: VaultParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode vault params: {e}"))?;
            let state: VaultContractStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode vault state: {e}"))?;
            state.verify(&params)
        }
        "blob" => {
            let params: BlobParametersV1 = fora_core::cbor_de::decode_slice(params_bytes)
                .map_err(|e| format!("decode blob params: {e}"))?;
            let state: BlobStateV1 = fora_core::cbor_de::decode_slice(state_bytes)
                .map_err(|e| format!("decode blob state: {e}"))?;
            state.validate(&params)
        }
        other => Err(format!("unknown standalone contract fixture: {other}")),
    }
}

fn forum_v864_fixtures() -> [(&'static str, ContractKind, &'static [u8], &'static [u8]); 9] {
    let (board_p, board_s) = golden_v864_pair!("board");
    let (sec_p, sec_s) = golden_v864_pair!("section");
    let (th_p, th_s) = golden_v864_pair!("topic_head");
    let (tp_p, tp_s) = golden_v864_pair!("topic_page");
    let (mem_p, mem_s) = golden_v864_pair!("member");
    let (prof_p, prof_s) = golden_v864_pair!("profile");
    let (secr_p, secr_s) = golden_v864_pair!("secret");
    let (mod_p, mod_s) = golden_v864_pair!("moderation");
    let (act_p, act_s) = golden_v864_pair!("activity");
    [
        ("board", ContractKind::Board, board_p, board_s),
        ("section", ContractKind::Section, sec_p, sec_s),
        ("topic_head", ContractKind::Topic, th_p, th_s),
        ("topic_page", ContractKind::Topic, tp_p, tp_s),
        ("member", ContractKind::Member, mem_p, mem_s),
        ("profile", ContractKind::Profile, prof_p, prof_s),
        ("secret", ContractKind::Secret, secr_p, secr_s),
        ("moderation", ContractKind::Moderation, mod_p, mod_s),
        ("activity", ContractKind::Activity, act_p, act_s),
    ]
}

fn standalone_v864_fixtures() -> [(&'static str, &'static [u8], &'static [u8]); 5] {
    let (dm_p, dm_s) = golden_v864_pair!("dm");
    let (inb_p, inb_s) = golden_v864_pair!("dm_inbox");
    let (dir_p, dir_s) = golden_v864_pair!("directory");
    let (vlt_p, vlt_s) = golden_v864_pair!("vault");
    let (blb_p, blb_s) = golden_v864_pair!("blob");
    [
        ("dm", dm_p, dm_s),
        ("dm_inbox", inb_p, inb_s),
        ("directory", dir_p, dir_s),
        ("vault", vlt_p, vlt_s),
        ("blob", blb_p, blb_s),
    ]
}

#[test]
fn golden_v864_forum_contracts_pass_carry_forward_gate() {
    for (name, kind, params, state) in forum_v864_fixtures() {
        verify_carry_forward_state(kind, params, state)
            .unwrap_or_else(|err| panic!("golden v864 {name} failed carry-forward verify: {err}"));
    }
}

#[test]
fn golden_v864_standalone_contracts_decode_and_verify() {
    for (name, params, state) in standalone_v864_fixtures() {
        verify_standalone_fixture(name, params, state)
            .unwrap_or_else(|err| panic!("golden v864 {name} failed verify: {err}"));
    }
}

#[test]
fn golden_v864_tampered_bytes_fail_closed() {
    for (name, kind, params, state) in forum_v864_fixtures() {
        let mut truncated = state.to_vec();
        truncated.truncate(truncated.len() / 2);
        assert!(
            verify_carry_forward_state(kind, params, &truncated).is_err(),
            "truncated golden {name} must fail closed"
        );
        let mut bad_tail = state.to_vec();
        *bad_tail.last_mut().unwrap() ^= 0xFF;
        assert!(
            verify_carry_forward_state(kind, params, &bad_tail).is_err(),
            "tail-flipped golden {name} must fail closed"
        );
        let mut bad_params = params.to_vec();
        let p_mid = bad_params.len() / 2;
        bad_params[p_mid] ^= 0xFF;
        assert!(
            verify_carry_forward_state(kind, &bad_params, state).is_err(),
            "param-mismatched golden {name} must fail closed"
        );
    }
    for (name, params, state) in standalone_v864_fixtures() {
        let mut truncated = state.to_vec();
        truncated.truncate(truncated.len() / 2);
        assert!(
            verify_standalone_fixture(name, params, &truncated).is_err(),
            "truncated golden {name} must fail closed"
        );
        let mut bad_tail = state.to_vec();
        *bad_tail.last_mut().unwrap() ^= 0xFF;
        assert!(
            verify_standalone_fixture(name, params, &bad_tail).is_err(),
            "tail-flipped golden {name} must fail closed"
        );
        let mut bad_params = params.to_vec();
        let p_mid = bad_params.len() / 2;
        bad_params[p_mid] ^= 0xFF;
        assert!(
            verify_standalone_fixture(name, &bad_params, state).is_err(),
            "param-mismatched golden {name} must fail closed"
        );
    }
}

#[test]
fn golden_v864_roundtrip_reencode_verifies() {
    let (board_p, board_s) = golden_v864_pair!("board");
    let board: ChatBoardStateV1 = fora_core::cbor_de::decode_slice(board_s).unwrap();
    verify_carry_forward_state(ContractKind::Board, board_p, &to_cbor_vec(&board)).unwrap();

    let (sec_p, sec_s) = golden_v864_pair!("section");
    let sec: SectionPageStateV1 = fora_core::cbor_de::decode_slice(sec_s).unwrap();
    verify_carry_forward_state(ContractKind::Section, sec_p, &to_cbor_vec(&sec)).unwrap();

    let (th_p, th_s) = golden_v864_pair!("topic_head");
    let th: TopicStateV1 = fora_core::cbor_de::decode_slice(th_s).unwrap();
    verify_carry_forward_state(ContractKind::Topic, th_p, &to_cbor_vec(&th)).unwrap();

    let (tp_p, tp_s) = golden_v864_pair!("topic_page");
    let tp: TopicPageStateV1 = fora_core::cbor_de::decode_slice(tp_s).unwrap();
    verify_carry_forward_state(ContractKind::Topic, tp_p, &to_cbor_vec(&tp)).unwrap();

    let (mem_p, mem_s) = golden_v864_pair!("member");
    let mem: MemberShardStateV1 = fora_core::cbor_de::decode_slice(mem_s).unwrap();
    verify_carry_forward_state(ContractKind::Member, mem_p, &to_cbor_vec(&mem)).unwrap();

    let (prof_p, prof_s) = golden_v864_pair!("profile");
    let prof: ProfileStateV1 = fora_core::cbor_de::decode_slice(prof_s).unwrap();
    verify_carry_forward_state(ContractKind::Profile, prof_p, &to_cbor_vec(&prof)).unwrap();

    let (secr_p, secr_s) = golden_v864_pair!("secret");
    let secr: SecretShardStateV1 = fora_core::cbor_de::decode_slice(secr_s).unwrap();
    verify_carry_forward_state(ContractKind::Secret, secr_p, &to_cbor_vec(&secr)).unwrap();

    let (mod_p, mod_s) = golden_v864_pair!("moderation");
    let moderation: ReportFeedStateV1 = fora_core::cbor_de::decode_slice(mod_s).unwrap();
    verify_carry_forward_state(ContractKind::Moderation, mod_p, &to_cbor_vec(&moderation)).unwrap();

    let (act_p, act_s) = golden_v864_pair!("activity");
    let activity: ActivityStateV1 = fora_core::cbor_de::decode_slice(act_s).unwrap();
    verify_carry_forward_state(ContractKind::Activity, act_p, &to_cbor_vec(&activity)).unwrap();

    let (dm_p, dm_s) = golden_v864_pair!("dm");
    let dm: DmStateV1 = fora_core::cbor_de::decode_slice(dm_s).unwrap();
    verify_standalone_fixture("dm", dm_p, &to_cbor_vec(&dm)).unwrap();

    let (inb_p, inb_s) = golden_v864_pair!("dm_inbox");
    let inb: DmInboxStateV1 = fora_core::cbor_de::decode_slice(inb_s).unwrap();
    verify_standalone_fixture("dm_inbox", inb_p, &to_cbor_vec(&inb)).unwrap();

    let (dir_p, dir_s) = golden_v864_pair!("directory");
    let dir: DirectoryStateV1 = fora_core::cbor_de::decode_slice(dir_s).unwrap();
    verify_standalone_fixture("directory", dir_p, &to_cbor_vec(&dir)).unwrap();

    let (vlt_p, vlt_s) = golden_v864_pair!("vault");
    let vlt: VaultContractStateV1 = fora_core::cbor_de::decode_slice(vlt_s).unwrap();
    verify_standalone_fixture("vault", vlt_p, &to_cbor_vec(&vlt)).unwrap();

    let (blb_p, blb_s) = golden_v864_pair!("blob");
    let blb: BlobStateV1 = fora_core::cbor_de::decode_slice(blb_s).unwrap();
    verify_standalone_fixture("blob", blb_p, &to_cbor_vec(&blb)).unwrap();
}
