use crate::*;
use fora_core::board_state::ban::{BanRevocationsV1, BansV1};
use fora_core::board_state::images::ImageRef;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::member_moderation::SuspensionsV1;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::SealedBytes;
use fora_core::board_state::roles::{AuthorizedRole, AuthorizedRoleAssignment, RolesV1};
use fora_core::crypto::ForaSigningKey;
use fora_core::ChatBoardStateV1;
use std::collections::BTreeMap;
use std::sync::OnceLock;
use std::time::SystemTime;

#[cfg(test)]
mod scale_bench {
    use super::tests::*;
    use super::*;
    use std::hint::black_box;
    use std::time::Instant;

    fn state_with_posts(count: usize) -> TopicStateV1 {
        let mut state = base_state();
        for index in 0..count {
            let entry = post(
                &member(),
                "reply",
                1_000 + index as i64 * 61_000,
                (index % 256) as u8,
            );
            state.posts.insert(entry.post.id(), entry);
        }
        state
    }

    /// `cargo test -p fora-topic-core --release --lib -- --ignored --nocapture`
    #[test]
    #[ignore = "scale benchmark; run in release"]
    fn scale_topic_benchmark() {
        for count in [30usize, MAX_POSTS] {
            let state = state_with_posts(count);
            let params = params();
            state.verify(&params).unwrap();

            let mut bytes = Vec::new();
            let start = Instant::now();
            ciborium::ser::into_writer(&state, &mut bytes).unwrap();
            println!(
                "\ntopic: {count} post\nserializzazione: {:.1} ms, {} KiB",
                start.elapsed().as_secs_f64() * 1000.0,
                bytes.len() / 1024
            );

            let start = Instant::now();
            for _ in 0..5 {
                state.verify(&params).unwrap();
                black_box(());
            }
            println!(
                "verify: {:.1} ms/op",
                start.elapsed().as_secs_f64() * 1000.0 / 5.0
            );

            let mut base = state_with_posts(count - 1);
            let delta = TopicDeltaV1 {
                posts: vec![post(
                    &member(),
                    "reply",
                    1_000 + (count - 1) as i64 * 61_000,
                    ((count - 1) % 256) as u8,
                )],
                ..Default::default()
            };
            let start = Instant::now();
            base.apply_delta(&params, &delta).unwrap();
            println!(
                "apply_delta (un post): {:.1} ms",
                start.elapsed().as_secs_f64() * 1000.0
            );

            let mut incremental = state_with_posts(count - 1);
            let start = Instant::now();
            incremental
                .apply_delta_incremental(&params, &delta)
                .unwrap();
            println!(
                "apply_delta_incremental (un post): {:.1} ms",
                start.elapsed().as_secs_f64() * 1000.0
            );
        }
    }
}

#[cfg(test)]
mod authority_root_tests {
    use super::tests::*;
    use super::*;

    fn topic_with_root() -> TopicStateV1 {
        let mut state = base_state();
        let member_record = state.participants[0].record.certificate.member.clone();
        let mut board = ChatBoardStateV1::default();
        board.members.members.push(member_record);
        let tree = AuthorityTreeV1::from_board(&board);
        let member_id = MemberId::from(&member().verifying_key());
        state.authority.roles = RolesV1::default();
        state.authority.bans = BansV1(Vec::new());
        state.authority.ban_revocations = BanRevocationsV1::default();
        state.authority.suspensions = SuspensionsV1::default();
        state.authority.root = Some(AuthorizedAuthorityRootV1::new(tree.root(1), &owner()));
        state.authority.member_proofs = tree.proofs_for([&member_id]);
        state
    }

    #[test]
    fn a_topic_with_a_root_and_proofs_verifies() {
        topic_with_root().verify(&params()).unwrap();
    }

    #[test]
    fn a_tampered_proof_is_rejected() {
        let mut state = topic_with_root();
        state.authority.member_proofs[0]
            .status
            .member
            .member
            .member_vk = ForaSigningKey::from_bytes(&[9u8; 32]).verifying_key();
        assert!(state.verify(&params()).is_err());
    }
}

#[cfg(test)]
mod incremental_tests {
    use super::tests::*;
    use super::*;

    fn delta_with_post(entry: AuthorizedTopicPostV1) -> TopicDeltaV1 {
        TopicDeltaV1 {
            posts: vec![entry],
            ..Default::default()
        }
    }

    #[test]
    fn an_incremental_reply_is_accepted() {
        let mut state = base_state();
        let entry = post(&member(), "incremental", 1_000, 1);
        let id = entry.post.id();
        state
            .apply_delta_incremental(&params(), &delta_with_post(entry))
            .unwrap();
        assert!(state.posts.contains_key(&id));
        state.verify(&params()).unwrap();
    }

    #[test]
    fn an_incremental_post_with_a_bad_signature_is_rejected() {
        let mut state = base_state();
        let mut entry = post(&member(), "original", 1_000, 1);
        entry.post.content = SealedBytes::public(b"tampered".to_vec());
        let error = state
            .apply_delta_incremental(&params(), &delta_with_post(entry))
            .unwrap_err();
        assert!(error.contains("signature"), "{error}");
    }

    #[test]
    fn an_incremental_post_with_a_missing_parent_is_rejected() {
        let mut state = base_state();
        let mut value = post(&member(), "child", 1_000, 1).post;
        value.parent = Some(MessageId::from_bytes([9u8; 32]));
        let entry = AuthorizedTopicPostV1::new(value, &member());
        let error = state
            .apply_delta_incremental(&params(), &delta_with_post(entry))
            .unwrap_err();
        assert!(error.contains("parent"), "{error}");
    }

    #[test]
    fn an_incremental_action_without_authority_is_rejected() {
        let mut state = base_state();
        let owner_post = post(&owner(), "owner post", 1_000, 1);
        let target = owner_post.post.id();
        state.posts.insert(target, owner_post.clone());
        let delta = TopicDeltaV1 {
            actions: vec![action(
                &member(),
                TopicActionKind::Delete,
                target,
                1,
            )],
            ..Default::default()
        };
        let error = state
            .apply_delta_incremental(&params(), &delta)
            .unwrap_err();
        assert!(!error.is_empty(), "the action must be rejected");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use fora_core::board_state::ban::{AuthorizedUserBan, UserBan};
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::member_moderation::{
        AuthorizedSuspension, SuspensionV1,
    };
    use fora_core::board_state::reports::ReportReason;
    use fora_core::board_state::roles::{Role, RoleAssignment};
    use std::time::Duration;

    pub(crate) fn owner() -> ForaSigningKey {
        static K: OnceLock<ForaSigningKey> = OnceLock::new();
        K.get_or_init(|| {
            let k = ForaSigningKey::from_bytes(&[1u8; 32]);
            let _ = k.verifying_key();
            k
        })
        .clone()
    }

    pub(crate) fn member() -> ForaSigningKey {
        static K: OnceLock<ForaSigningKey> = OnceLock::new();
        K.get_or_init(|| {
            let k = ForaSigningKey::from_bytes(&[2u8; 32]);
            let _ = k.verifying_key();
            k
        })
        .clone()
    }

    pub(crate) fn other() -> ForaSigningKey {
        static K: OnceLock<ForaSigningKey> = OnceLock::new();
        K.get_or_init(|| {
            let k = ForaSigningKey::from_bytes(&[3u8; 32]);
            let _ = k.verifying_key();
            k
        })
        .clone()
    }

    pub(crate) fn owner_id() -> MemberId {
        owner().member_id()
    }

    pub(crate) fn member_id() -> MemberId {
        member().member_id()
    }

    pub(crate) fn params() -> TopicParamsV1 {
        TopicParamsV1::new(owner().key_set_id(), [7u8; 32], 0)
    }

    pub(crate) fn at(ms: i64) -> SystemTime {
        SystemTime::UNIX_EPOCH + Duration::from_millis(ms as u64)
    }

    pub(crate) fn policy(generation: u64) -> AuthorizedTopicPolicyV1 {
        AuthorizedTopicPolicyV1::new(
            TopicPolicyV1 {
                generation,
                updated_at: 1,
                ..Default::default()
            },
            &owner(),
        )
    }

    pub(crate) fn authority() -> TopicAuthorityV1 {
        TopicAuthorityV1 {
            policy: Some(policy(1)),
            ..Default::default()
        }
    }

    pub(crate) fn header(
        author: &ForaSigningKey,
        section: Option<SectionId>,
    ) -> AuthorizedTopicHeaderV1 {
        AuthorizedTopicHeaderV1::new(
            TopicHeaderV1 {
                topic_id: [7u8; 32],
                author: author.member_id(),
                author_key: author.verifying_key(),
                section,
                section_chain: section.map(|id| vec![id]).unwrap_or_default(),
                title: SealedBytes::public(b"Title".to_vec()),
                body: SealedBytes::public(b"Body".to_vec()),
                images: Vec::new(),
                auto_moderated: false,
                created_at: 1,
                nonce: [3u8; 16],
                initial_post_pow_bits: 0,
                post_pow_nonce: None,
            },
            author,
        )
    }

    pub(crate) fn participant(sk: &ForaSigningKey, joined_at: i64) -> AuthorizedParticipantV1 {
        let member_record = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id(),
                invited_by: owner_id(),
                member_vk: sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner(),
        );
        let record = ParticipantRecordV1 {
            member_id: sk.member_id(),
            member_vk: sk.verifying_key(),
            certificate: ParticipantCertificateV1 {
                member: member_record,
                chain: Vec::new(),
                token: None,
                join_proof: None,
                board_config: None,
                grandfathered_proof: None,
            },
            joined_at,
        };
        AuthorizedParticipantV1::new(record, sk)
    }

    pub(crate) fn post(
        sk: &ForaSigningKey,
        content: &str,
        created_at: i64,
        nonce: u8,
    ) -> AuthorizedTopicPostV1 {
        AuthorizedTopicPostV1::new(
            TopicPostV1 {
                author: sk.member_id(),
                parent: None,
                content: SealedBytes::public(content.as_bytes().to_vec()),
                images: Vec::new(),
                created_at,
                nonce: [nonce; 16],
                post_pow_nonce: None,
            },
            sk,
        )
    }

    pub(crate) fn base_state() -> TopicStateV1 {
        TopicStateV1 {
            board_owner_keys: Some(owner().verifying_key()),
            header: Some(header(&owner(), None)),
            authority: authority(),
            participants: vec![participant(&member(), 1)],
            posts: BTreeMap::new(),
            generation: TopicGenerationV1::new(0),
            ..Default::default()
        }
    }

    pub(crate) fn action(
        signer: &ForaSigningKey,
        kind: TopicActionKind,
        target: MessageId,
        generation: u64,
    ) -> AuthorizedTopicActionV1 {
        let value = TopicActionV1 {
            kind,
            target,
            payload: SealedBytes::public(Vec::new()),
            generation,
            created_at: 10,
            signer: signer.member_id(),
            replaces_images: false,
        };
        AuthorizedTopicActionV1::new(value, signer, None)
    }

    #[test]
    fn a_minimal_topic_verifies() {
        let mut state = base_state();
        state.posts.insert(
            post(&member(), "hello", 10, 1).id(),
            post(&member(), "hello", 10, 1),
        );
        state.verify(&params()).unwrap();
    }

    #[test]
    fn a_tampered_post_is_rejected() {
        let mut state = base_state();
        let mut entry = post(&member(), "hello", 10, 1);
        entry.post.content = SealedBytes::public(b"other".to_vec());
        state.posts.insert(entry.id(), entry);
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn a_post_from_an_outsider_is_rejected() {
        let mut state = base_state();
        let entry = post(&other(), "hello", 10, 1);
        state.posts.insert(entry.id(), entry);
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn merge_collects_posts_from_both_sides() {
        let mut left = base_state();
        let a = post(&member(), "left", 10, 1);
        left.posts.insert(a.id(), a);
        let mut right = base_state();
        let b = post(&member(), "right", 20, 2);
        right.posts.insert(b.id(), b);
        left.merge(&params(), &right).unwrap();
        assert_eq!(left.posts.len(), 2);
        left.verify(&params()).unwrap();
    }

    #[test]
    fn delta_serves_the_missing_posts() {
        let left = base_state();
        let mut right = base_state();
        let b = post(&member(), "right", 20, 2);
        right.posts.insert(b.id(), b);
        let delta = right.delta(&left.summarize()).unwrap();
        let mut merged = left.clone();
        merged.apply_delta(&params(), &delta).unwrap();
        assert_eq!(merged.posts.len(), 1);
        merged.verify(&params()).unwrap();
    }

    #[test]
    fn an_author_can_delete_their_post() {
        let mut state = base_state();
        let entry = post(&member(), "hello", 10, 1);
        let id = entry.id();
        state.posts.insert(id, entry);
        state
            .actions
            .push(action(&member(), TopicActionKind::Delete, id, 1));
        state.verify(&params()).unwrap();
        assert!(state.is_deleted(id));
    }

    #[test]
    fn the_owner_can_delete_another_post() {
        let mut state = base_state();
        let entry = post(&member(), "hello", 10, 1);
        let id = entry.id();
        state.posts.insert(id, entry);
        state
            .actions
            .push(action(&owner(), TopicActionKind::Delete, id, 1));
        state.verify(&params()).unwrap();
        assert!(state.is_deleted(id));
    }

    #[test]
    fn an_outsider_cannot_delete_a_post() {
        let mut state = base_state();
        let entry = post(&member(), "hello", 10, 1);
        let id = entry.id();
        state.posts.insert(id, entry);
        state
            .actions
            .push(action(&other(), TopicActionKind::Delete, id, 1));
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn a_ban_blocks_new_posts_but_not_old_ones() {
        let mut state = base_state();
        let entry = post(&member(), "before", 10, 1);
        state.posts.insert(entry.id(), entry);
        let ban = UserBan {
            owner_member_id: owner_id(),
            banned_at: at(20),
            banned_user: member_id(),
            expires_at: None,
            target_member: None,
            invite_chain: Vec::new(),
            banned_ghostkey_fingerprint: None,
            banned_viso_pk: None,
        };
        state
            .authority
            .bans
            .0
            .push(AuthorizedUserBan::new(ban, owner_id(), &owner()));
        state.verify(&params()).unwrap();

        let after = post(&member(), "after", 30, 2);
        state.posts.insert(after.id(), after);
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn a_suspension_blocks_new_posts() {
        let mut state = base_state();
        state.authority.suspensions.suspensions.push(
            AuthorizedSuspension::new(
                SuspensionV1 {
                    target: member_id(),
                    reason: ReportReason::Spam,
                    until: 100,
                    created_at: 10,
                    generation: 1,
                },
                &owner(),
            ),
        );
        state.verify(&params()).unwrap();
        let entry = post(&member(), "suspended", 50, 1);
        state.posts.insert(entry.id(), entry);
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn the_header_is_immutable() {
        let params = params();
        let mut state = base_state();
        let mut other_header = header(&owner(), None).header;
        other_header.nonce = [4u8; 16];
        let delta = TopicDeltaV1 {
            header: Some(AuthorizedTopicHeaderV1::new(other_header, &owner())),
            ..Default::default()
        };
        assert!(state.apply_delta(&params, &delta).is_err());
    }

    #[test]
    fn the_part_is_bound_to_the_parameters() {
        let mut state = base_state();
        state.generation.part = 1;
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn state_and_delta_round_trip() {
        let state = base_state();
        let bytes = encode(&state).unwrap();
        assert_eq!(decode_state(&bytes).unwrap(), state);
        let delta = TopicDeltaV1 {
            header: state.header.clone(),
            ..Default::default()
        };
        let bytes = encode(&delta).unwrap();
        assert_eq!(decode_delta(&bytes).unwrap(), delta);
        let summary = state.summarize();
        let bytes = encode(&summary).unwrap();
        assert_eq!(decode_summary(&bytes).unwrap(), summary);
    }

    #[test]
    fn approvals_gate_untrusted_posts() {
        let mut state = base_state();
        let mut policy = state.authority.policy().clone();
        policy.approval_required = true;
        state.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));

        let entry = post(&member(), "pending", 10, 1);
        let id = entry.id();
        state.posts.insert(id, entry.clone());
        state.verify(&params()).unwrap();
        assert!(!state.post_is_visible(&entry));

        let approval = TopicApprovalV1 {
            target: id,
            approved: true,
            generation: 1,
            scope: None,
            signed_by: owner_id(),
            created_at: 11,
        };
        state.approvals.push(AuthorizedTopicApprovalV1 {
            signature: sign_topic_struct(&approval, &owner()),
            approval,
            signer_key: None,
            authority: None,
        });
        state.verify(&params()).unwrap();
        assert!(state.post_is_visible(&entry));
    }

    #[test]
    fn section_acl_blocks_a_member_without_the_role() {
        let section = MessageId::from_bytes([9u8; 32]);
        let role_id = [5u8; 16];
        let snapshot = SectionSnapshotV1 {
            section,
            parent: None,
            chain: vec![section],
            allowed_roles: vec![role_id],
            sealed_name: None,
            hidden: false,
            images_allowed: true,
            auto_moderated_topics: None,
            generation: 1,
            signed_at: 1,
        };
        let mut state = base_state();
        state.header = Some(header(&owner(), Some(section)));
        state.section = Some(AuthorizedSectionSnapshotV1::new(
            snapshot,
            &owner(),
            None,
        ));
        state.verify(&params()).unwrap();

        let entry = post(&member(), "blocked", 10, 1);
        state.posts.insert(entry.id(), entry);
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn the_section_acl_admits_the_role_member() {
        let section = MessageId::from_bytes([9u8; 32]);
        let role_id = [5u8; 16];
        let snapshot = SectionSnapshotV1 {
            section,
            parent: None,
            chain: vec![section],
            allowed_roles: vec![role_id],
            sealed_name: None,
            hidden: false,
            images_allowed: true,
            auto_moderated_topics: None,
            generation: 1,
            signed_at: 1,
        };
        let mut state = base_state();
        state.header = Some(header(&owner(), Some(section)));
        state.section = Some(AuthorizedSectionSnapshotV1::new(
            snapshot,
            &owner(),
            None,
        ));
        state.authority.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "members".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: SystemTime::UNIX_EPOCH,
            },
            &owner(),
        ));
        state.authority.roles.assignments.push(
            AuthorizedRoleAssignment::new(
                RoleAssignment {
                    role_id,
                    member_id: member_id(),
                    generation: 1,
                    revoked: false,
                    signed_at: SystemTime::UNIX_EPOCH,
                },
                &owner(),
            ),
        );
        let entry = post(&member(), "allowed", 10, 1);
        state.posts.insert(entry.id(), entry);
        state.verify(&params()).unwrap();
    }

    #[test]
    fn the_rate_limit_rejects_a_burst() {
        let mut state = base_state();
        let mut policy = state.authority.policy().clone();
        policy.max_posts_per_window = 2;
        state.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));
        let p1 = post(&member(), "one", 10, 1);
        let p2 = post(&member(), "two", 20, 2);
        let p3 = post(&member(), "three", 30, 3);
        let delta = TopicDeltaV1 {
            posts: vec![p1.clone(), p2.clone(), p3.clone()],
            ..Default::default()
        };
        // Union-then-choose: apply_delta deterministically retains the lawful 2-post subset
        state.apply_delta(&params(), &delta).unwrap();
        assert_eq!(state.posts.len(), 2);
        state.verify(&params()).unwrap();

        // Direct state injection of the 3rd post exceeding rate limit is still rejected by verify()
        state.posts.insert(p3.id(), p3);
        assert!(state.verify(&params()).is_err());
    }
}

#[cfg(test)]
mod phase1_extra_tests {
    use super::tests::*;
    use super::*;
    use fora_core::board_state::admin::{Admin, AuthorizedAdmin};
    use fora_core::board_state::invites::{
        join_message, AuthorizedInviteToken, InviteToken, JoinProof,
    };
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::roles::{
        AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment,
    };
    use std::time::SystemTime;

    #[test]
    fn a_tampered_header_is_rejected() {
        let mut state = base_state();
        state.header.as_mut().unwrap().header.title =
            SealedBytes::public(b"Other".to_vec());
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn a_token_join_is_accepted() {
        let token_sk = ForaSigningKey::from_bytes(&[4u8; 32]);
        let role_id = [5u8; 16];
        let mut state = base_state();
        state.authority.roles.roles.push(AuthorizedRole::new(
            role(role_id),
            &owner(),
        ));

        let token = InviteToken {
            id: [6u8; 16],
            verifying_key: token_sk.token_verifying_key(),
            role_id,
            max_uses: None,
            not_after: None,
            generation: 1,
            deleted: false,
            label: String::new(),
            created_at: Some(SystemTime::UNIX_EPOCH),
            includes_category_keys: false,
        };
        let authorized = AuthorizedInviteToken::new(token, &owner());
        let member_sk = other();
        let member_id = member_sk.member_id();
        let proof = JoinProof::new(
            [6u8; 16],
            &token_sk,
            &join_message(&owner().key_set_id(), &member_id),
        );
        let member_record = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id(),
                invited_by: member_id,
                member_vk: member_sk.verifying_key(),
                join_proof: Some(proof.clone()),
                open_join: None,
            },
            &member_sk,
        );
        let record = ParticipantRecordV1 {
            member_id,
            member_vk: member_sk.verifying_key(),
            certificate: ParticipantCertificateV1 {
                member: member_record,
                chain: Vec::new(),
                token: Some(authorized),
                join_proof: Some(proof),
                board_config: None,
                grandfathered_proof: None,
            },
            joined_at: 2,
        };
        state
            .participants
            .push(AuthorizedParticipantV1::new(record, &member_sk));
        state.normalize();
        state.verify(&params()).unwrap();
    }

    #[test]
    fn a_role_holder_can_moderate() {
        let role_id = [5u8; 16];
        let mut state = base_state();
        state.authority.roles.roles.push(AuthorizedRole::new(
            Role {
                can_delete_posts: true,
                ..role(role_id)
            },
            &owner(),
        ));
        state.authority.roles.assignments.push(
            AuthorizedRoleAssignment::new(
                RoleAssignment {
                    role_id,
                    member_id: member_id(),
                    generation: 1,
                    revoked: false,
                    signed_at: SystemTime::UNIX_EPOCH,
                },
                &owner(),
            ),
        );
        let target = state.header.as_ref().unwrap().header.id();
        state.actions.push(action(
            &member(),
            TopicActionKind::Delete,
            target,
            1,
        ));
        state.verify(&params()).unwrap();
        assert!(state.is_deleted(target));
    }

    #[test]
    fn an_admin_can_moderate() {
        let mut state = base_state();
        state.authority.admins.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: member_id(),
                generation: 1,
                signed_at: SystemTime::UNIX_EPOCH,
                appointed_at: None,
                can_edit_news: false,
            },
            &owner(),
        ));
        let target = state.header.as_ref().unwrap().header.id();
        state.actions.push(action(
            &member(),
            TopicActionKind::Delete,
            target,
            1,
        ));
        state.verify(&params()).unwrap();
        assert!(state.is_deleted(target));
    }

    fn role(id: [u8; 16]) -> Role {
        Role {
            id,
            name: "moderator".to_string(),
            generation: 1,
            can_manage_access: false,
            can_distribute_keys: false,
            can_edit_posts: false,
            can_delete_posts: false,
            can_close_posts: false,
            can_pin_posts: false,
            can_move_posts: false,
            can_manage_trash: false,
            can_attach_images: false,
            can_retire_images: false,
            scope: Vec::new(),
            deleted: false,
            signed_at: SystemTime::UNIX_EPOCH,
        }
    }
}

#[cfg(test)]
mod phase1_policy_tests {
    use super::tests::*;
    use super::*;

    #[test]
    fn a_purged_topic_is_deleted() {
        let mut state = base_state();
        let target = state.header.as_ref().unwrap().header.id();
        let delta = TopicDeltaV1 {
            actions: vec![action(&owner(), TopicActionKind::Purge, target, 1)],
            ..Default::default()
        };
        state.apply_delta(&params(), &delta).unwrap();
        state.verify(&params()).unwrap();
        assert!(state.is_deleted(target));
        assert!(state.header.as_ref().unwrap().is_erased());
    }

    fn sample_image() -> ImageRef {
        ImageRef {
            instance: [1u8; 32],
            sha256: [2u8; 32],
            mime: "image/webp".to_string(),
            width: 800,
            height: 600,
            bytes: 12_345,
            alt: "sample".to_string(),
            display: 0,
            sealed: false,
            animated: false,
            nsfw: false,
            thumb: None,
            placement: fora_core::board_state::images::ImagePlacement::After,
            align: fora_core::board_state::images::ImageAlign::Center,
        }
    }

    #[test]
    fn header_images_verify_within_limit_and_policy() {
        let mut state = base_state();
        let header = state.header.as_mut().unwrap();
        header.header.images = vec![sample_image(), sample_image()];
        header.signature = sign_topic_struct(&header.header, &owner());
        state.verify(&params()).unwrap();
    }

    #[test]
    fn header_rejects_too_many_images() {
        let mut state = base_state();
        let header = state.header.as_mut().unwrap();
        header.header.images = (0..=MAX_IMAGES_PER_POST).map(|_| sample_image()).collect();
        header.signature = sign_topic_struct(&header.header, &owner());
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn header_images_blocked_by_policy() {
        let mut state = base_state();
        let mut policy = state.authority.policy().clone();
        policy.images_allowed = false;
        state.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));
        let header = state.header.as_mut().unwrap();
        header.header.images = vec![sample_image()];
        header.signature = sign_topic_struct(&header.header, &owner());
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn header_images_blocked_by_section() {
        let mut state = base_state();
        let sec_id = MessageId::from_bytes([42u8; 32]);
        let snapshot = SectionSnapshotV1 {
            section: sec_id,
            parent: None,
            chain: vec![sec_id],
            allowed_roles: Vec::new(),
            sealed_name: None,
            hidden: false,
            images_allowed: false,
            auto_moderated_topics: None,
            generation: 1,
            signed_at: 1,
        };
        state.section = Some(AuthorizedSectionSnapshotV1::new(snapshot, &owner(), None));
        let header = state.header.as_mut().unwrap();
        header.header.section = Some(sec_id);
        header.header.section_chain = vec![sec_id];
        header.header.images = vec![sample_image()];
        header.signature = sign_topic_struct(&header.header, &owner());
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn auto_moderated_topics_need_the_policy() {
        let mut state = base_state();
        let mut policy = state.authority.policy().clone();
        policy.auto_moderated_topics = false;
        state.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));
        let header = state.header.as_mut().unwrap();
        header.header.auto_moderated = true;
        header.signature = sign_topic_struct(&header.header, &owner());
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn the_summary_tracks_approvals() {
        let mut state = base_state();
        let entry = post(&member(), "hello", 10, 1);
        let id = entry.id();
        state.posts.insert(id, entry);
        let approval = TopicApprovalV1 {
            target: id,
            approved: true,
            generation: 1,
            scope: None,
            signed_by: owner_id(),
            created_at: 11,
        };
        state.approvals.push(AuthorizedTopicApprovalV1 {
            signature: sign_topic_struct(&approval, &owner()),
            approval,
            signer_key: None,
            authority: None,
        });
        let summary = state.summarize();
        assert_eq!(summary.approvals.get(&id).map(|(g, a, _)| (*g, *a)), Some((1, true)));
    }
}

#[cfg(test)]
mod member_topic_tests {
    use super::tests::*;
    use fora_core::board_state::configuration::{
        AuthorizedConfigurationV1, Configuration,
    };
    use std::time::SystemTime;

    #[test]
    fn a_member_topic_can_use_the_owner_signed_board_config() {
        let mut state = base_state();
        let configuration = Configuration {
            owner_member_id: owner_id(),
            updated_at: SystemTime::UNIX_EPOCH,
            ..Default::default()
        };
        state.authority.policy = None;
        state.authority.source_configuration = Some(AuthorizedConfigurationV1::new(
            configuration,
            &owner(),
        ));
        state.header = Some(header(&member(), None));
        state.participants = vec![participant(&member(), 1)];
        state.verify(&params()).unwrap();
        assert_eq!(state.authority.policy().max_post_size, 10_000);
    }
}

#[cfg(test)]
mod edit_tests {
    use super::tests::*;
    use super::*;

    #[test]
    fn an_author_can_edit_a_post() {
        let mut state = base_state();
        let entry = post(&member(), "before", 10, 1);
        let id = entry.id();
        state.posts.insert(id, entry);
        state
            .actions
            .push(action(&member(), TopicActionKind::Edit, id, 1));
        state.verify(&params()).unwrap();
        assert!(state.latest_action(id, TopicActionKind::Edit).is_some());
    }

    #[test]
    fn an_outsider_cannot_edit_a_post() {
        let mut state = base_state();
        let entry = post(&member(), "before", 10, 1);
        let id = entry.id();
        state.posts.insert(id, entry);
        state
            .actions
            .push(action(&other(), TopicActionKind::Edit, id, 1));
        assert!(state.verify(&params()).is_err());
    }
}

#[cfg(test)]
mod approval_tests {
    use super::tests::*;
    use super::*;

    fn approval_state() -> (TopicStateV1, MessageId) {
        let mut state = base_state();
        let mut policy = state.authority.policy().clone();
        policy.approval_required = true;
        state.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));
        let entry = post(&member(), "pending", 10, 1);
        let id = entry.id();
        state.posts.insert(id, entry);
        (state, id)
    }

    #[test]
    fn an_outsider_cannot_approve_a_post() {
        let (mut state, id) = approval_state();
        let approval = TopicApprovalV1 {
            target: id,
            approved: true,
            generation: 1,
            scope: None,
            signed_by: MemberId::from(&other().verifying_key()),
            created_at: 11,
        };
        state.approvals.push(AuthorizedTopicApprovalV1 {
            signature: sign_topic_struct(&approval, &other()),
            approval,
            signer_key: Some(other().verifying_key()),
            authority: None,
        });
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn a_rejected_post_stays_hidden() {
        let (mut state, id) = approval_state();
        let approval = TopicApprovalV1 {
            target: id,
            approved: false,
            generation: 1,
            scope: None,
            signed_by: owner_id(),
            created_at: 11,
        };
        state.approvals.push(AuthorizedTopicApprovalV1 {
            signature: sign_topic_struct(&approval, &owner()),
            approval,
            signer_key: None,
            authority: None,
        });
        state.verify(&params()).unwrap();
        assert!(!state.post_is_visible(state.posts.get(&id).unwrap()));
    }

    #[test]
    fn trust_makes_a_post_visible_without_an_approval() {
        let (mut state, id) = approval_state();
        let trust = TrustV1 {
            member_id: member_id(),
            trusted: true,
            generation: 1,
            signed_by: owner_id(),
            created_at: 11,
        };
        state.trust.push(AuthorizedTrustV1 {
            signature: sign_topic_struct(&trust, &owner()),
            trust,
            signer_key: None,
            authority: None,
        });
        state.verify(&params()).unwrap();
        assert!(state.post_is_visible(state.posts.get(&id).unwrap()));
    }
}

#[cfg(test)]
mod propagation_tests {
    use super::tests::*;
    use fora_core::board_state::ban::{AuthorizedUserBan, UserBan};

    #[test]
    fn a_propagated_ban_blocks_later_posts() {
        let mut state = base_state();
        let before = post(&member(), "before", 10, 1);
        state.posts.insert(before.id(), before);
        state.verify(&params()).unwrap();

        let mut updated = state.authority.clone();
        updated.bans.0.push(AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id(),
                banned_at: at(20),
                banned_user: member_id(),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id(),
            &owner(),
        ));
        state.authority = state.authority.merged_with(&updated);
        state.verify(&params()).unwrap();
        assert!(state.is_banned_member(member_id(), 30));

        let after = post(&member(), "after", 30, 2);
        state.posts.insert(after.id(), after);
        assert!(state.verify(&params()).is_err());
    }
}

#[cfg(test)]
mod role_propagation_tests {
    use super::tests::*;
    use super::*;
    use fora_core::board_state::roles::{
        AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment,
    };
    use std::time::SystemTime;

    #[test]
    fn a_propagated_role_can_moderate() {
        let mut state = base_state();
        let role_id = [5u8; 16];
        let mut updated = state.authority.clone();
        updated.roles.roles.push(AuthorizedRole::new(
            Role {
                id: role_id,
                name: "Moderators".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: true,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: SystemTime::UNIX_EPOCH,
            },
            &owner(),
        ));
        updated.roles.assignments.push(AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id,
                member_id: member_id(),
                generation: 1,
                revoked: false,
                signed_at: SystemTime::UNIX_EPOCH,
            },
            &owner(),
        ));
        state.authority = state.authority.merged_with(&updated);
        let target = state.header.as_ref().unwrap().header.id();
        state
            .actions
            .push(action(&member(), TopicActionKind::Delete, target, 1));
        state.verify(&params()).unwrap();
        assert!(state.is_deleted(target));
    }
}

#[cfg(test)]
mod reaction_tests {
    use super::tests::*;
    use super::*;
    use fora_core::board_state::ban::{AuthorizedUserBan, UserBan};

    fn state_with_post() -> (TopicStateV1, MessageId) {
        let mut state = base_state();
        let entry = post(&member(), "hello", 1, 1);
        let id = entry.id();
        state.posts.insert(id, entry);
        (state, id)
    }

    #[test]
    fn a_participant_can_react_and_vote() {
        let (mut state, id) = state_with_post();
        state.actions.push(action(&member(), TopicActionKind::React, id, 1));
        state.actions.push(action(&member(), TopicActionKind::Vote, id, 1));
        state.verify(&params()).unwrap();
    }

    #[test]
    fn an_outsider_cannot_react() {
        let (mut state, id) = state_with_post();
        state.actions.push(action(&other(), TopicActionKind::React, id, 1));
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn a_banned_member_cannot_react() {
        let (mut state, id) = state_with_post();
        state.authority.bans.0.push(AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id(),
                banned_at: at(1),
                banned_user: member_id(),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id(),
            &owner(),
        ));
        state.actions.push(action(&member(), TopicActionKind::React, id, 1));
        assert!(state.verify(&params()).is_err());
    }
}

#[cfg(test)]
mod move_merge_split_tests {
    use super::tests::*;
    use super::*;

    fn signed_action(
        signer: &ForaSigningKey,
        kind: TopicActionKind,
        target: MessageId,
        payload: SealedBytes,
    ) -> AuthorizedTopicActionV1 {
        let value = TopicActionV1 {
            kind,
            target,
            payload,
            generation: 1,
            created_at: 1,
            signer: signer.member_id(),
            replaces_images: false,
        };
        AuthorizedTopicActionV1::new(value, signer, None)
    }

    #[test]
    fn a_move_action_changes_the_effective_section() {
        let mut state = base_state();
        let section = MessageId::from_bytes([9u8; 32]);
        let snapshot = SectionSnapshotV1 {
            section,
            parent: None,
            chain: vec![section],
            allowed_roles: Vec::new(),
            sealed_name: None,
            hidden: false,
            images_allowed: true,
            auto_moderated_topics: None,
            generation: 1,
            signed_at: 1,
        };
        let payload = SealedBytes::public(encode(&snapshot).unwrap());
        let target = state.header.as_ref().unwrap().header.id();
        state.actions.push(signed_action(
            &owner(),
            TopicActionKind::Move,
            target,
            payload,
        ));
        state.verify(&params()).unwrap();
        assert_eq!(state.effective_section().unwrap().section, section);
    }

    #[test]
    fn a_merge_action_records_the_destination() {
        let mut state = base_state();
        let destination = MessageId::from_bytes([4u8; 32]);
        let target = state.header.as_ref().unwrap().header.id();
        state.actions.push(signed_action(
            &owner(),
            TopicActionKind::Merge,
            target,
            SealedBytes::public(destination.as_bytes().to_vec()),
        ));
        state.verify(&params()).unwrap();
        assert_eq!(state.merged_into(), Some(destination));
    }

    #[test]
    fn a_split_action_marks_the_reply() {
        let mut state = base_state();
        let entry = post(&member(), "reply", 1, 1);
        let id = entry.id();
        state.posts.insert(id, entry);
        let destination = MessageId::from_bytes([5u8; 32]);
        state.actions.push(signed_action(
            &owner(),
            TopicActionKind::Split,
            id,
            SealedBytes::public(destination.as_bytes().to_vec()),
        ));
        state.verify(&params()).unwrap();
        assert!(state.is_split(id));
        assert_eq!(state.split_target(id), Some(destination));
    }
}

#[cfg(test)]
mod continuation_tests {
    use super::tests::*;
    use super::*;

    #[test]
    fn a_continuation_part_needs_the_previous_hash() {
        let mut state = base_state();
        state.generation = TopicGenerationV1 {
            part: 1,
            closed_at: None,
            next_part: None,
            previous_hash: Some([1u8; 32]),
            close_proof: None,
        };
        let params = TopicParamsV1::new(owner().key_set_id(), [7u8; 32], 1);
        state.verify(&params).unwrap();

        state.generation.previous_hash = None;
        assert!(state.verify(&params).is_err());
    }

    #[test]
    fn the_first_part_cannot_carry_a_previous_hash() {
        let mut state = base_state();
        state.generation.previous_hash = Some([1u8; 32]);
        assert!(state.verify(&params()).is_err());
    }

    #[test]
    fn signed_close_proof_enforces_deterministic_closed_at_and_rejects_unsigned_close() {
        let mut state = base_state();
        for i in 0..DEFAULT_TOPIC_PAGE_SIZE {
            let p = post(&member(), &format!("post {i}"), 1_000 + i as i64, (i & 0xff) as u8);
            state.posts.insert(p.id(), p);
        }
        state.normalize();
        state.verify(&params()).unwrap();

        // 1) Unsigned close without posts_seal is rejected
        let unsigned_close = TopicGenerationV1 {
            part: 0,
            closed_at: Some(state.deterministic_closed_at()),
            next_part: Some(1),
            previous_hash: None,
            close_proof: None,
        };
        let mut attempt = state.clone();
        assert!(attempt
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    generation: Some(unsigned_close),
                    ..Default::default()
                },
            )
            .is_err());

        // 2) Signed close_proof with tampered arbitrary closed_at is rejected by verify()
        let proof = AuthorizedTopicCloseV1::new(
            TopicCloseV1 {
                topic_id: params().topic_id,
                part: 0,
                next_part: 1,
                signer: member_id(),
            },
            &member(),
        );
        let mut bad_ts = state.clone();
        bad_ts.generation = TopicGenerationV1 {
            part: 0,
            closed_at: Some(999_999_999),
            next_part: Some(1),
            previous_hash: None,
            close_proof: Some(proof.clone()),
        };
        assert!(bad_ts.verify(&params()).is_err());

        // 3) Valid signed close_proof at capacity with deterministic closed_at verifies
        let valid_close = TopicGenerationV1 {
            part: 0,
            closed_at: Some(state.deterministic_closed_at()),
            next_part: Some(1),
            previous_hash: None,
            close_proof: Some(proof),
        };
        let mut closed = state.clone();
        closed
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    generation: Some(valid_close),
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(closed.generation.closed_at, Some(state.deterministic_closed_at()));
        closed.verify(&params()).unwrap();
    }
}

#[cfg(test)]
mod purge_tombstone_and_total_merge_tests {
    use super::tests::*;
    use super::*;

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[test]
    fn purge_physically_erases_post_edit_and_header_bytes_and_converges() {
        let secret_header = b"ILLEGAL_HEADER_BODY_XYZ";
        let secret_post = b"ILLEGAL_POST_PAYLOAD_XYZ";
        let secret_edit = b"ILLEGAL_EDIT_PAYLOAD_XYZ";

        let mut base = base_state();
        {
            let h = base.header.as_mut().unwrap();
            h.header.body = SealedBytes::public(secret_header.to_vec());
            h.signature = sign_topic_struct(&h.header, &owner());
        }
        let target_header = base.header.as_ref().unwrap().header.id();
        let entry = post(&member(), std::str::from_utf8(secret_post).unwrap(), 100, 1);
        let target_post = entry.id();
        base.posts.insert(target_post, entry);

        let edit_action_val = TopicActionV1 {
            kind: TopicActionKind::Edit,
            target: target_post,
            payload: SealedBytes::public(secret_edit.to_vec()),
            generation: 1,
            created_at: 110,
            signer: member_id(),
            replaces_images: false,
        };
        let edit_action = AuthorizedTopicActionV1::new(edit_action_val, &member(), None);
        base.actions.push(edit_action);
        base.normalize();
        base.verify(&params()).unwrap();

        // Confirm secrets are present in the serialized CBOR before Purge.
        let enc_header = encode(&secret_header.to_vec()).unwrap();
        let enc_post = encode(&secret_post.to_vec()).unwrap();
        let enc_edit = encode(&secret_edit.to_vec()).unwrap();
        let before_bytes = encode(&base).unwrap();
        assert!(contains_subslice(&before_bytes, &enc_header));
        assert!(contains_subslice(&before_bytes, &enc_post));
        assert!(contains_subslice(&before_bytes, &enc_edit));

        // Peer B receives Purge for BOTH the post and the topic header.
        let mut purged_peer = base.clone();
        let purge_delta = TopicDeltaV1 {
            actions: vec![
                action(&owner(), TopicActionKind::Purge, target_post, 1),
                action(&owner(), TopicActionKind::Purge, target_header, 2),
            ],
            ..Default::default()
        };
        purged_peer.apply_delta(&params(), &purge_delta).unwrap();
        purged_peer.verify(&params()).unwrap();

        // Physical erasure: NONE of the illegal bytes exist in the serialized CBOR!
        let after_bytes = encode(&purged_peer).unwrap();
        assert!(!contains_subslice(&after_bytes, &enc_header));
        assert!(!contains_subslice(&after_bytes, &enc_post));
        assert!(!contains_subslice(&after_bytes, &enc_edit));
        assert!(purged_peer.header.as_ref().unwrap().is_erased());
        assert!(purged_peer.posts.get(&target_post).unwrap().is_erased());
        assert!(purged_peer.is_deleted(target_post));
        assert!(purged_peer.is_deleted(target_header));

        // Unpurged peer A does NOT re-send unpurged header/post/edit to purged_peer.
        let stale_delta = base.delta(&purged_peer.summarize());
        if let Some(d) = &stale_delta {
            assert!(d.header.is_none(), "must not re-send unpurged header");
            assert!(d.posts.is_empty(), "must not re-send unpurged post");
            assert!(
                !d.actions
                    .iter()
                    .any(|a| matches!(a.action.kind, TopicActionKind::Edit | TopicActionKind::EditPoll)),
                "must not re-send unpurged edit"
            );
        }

        // Bidirectional merge (A.merge(B) and B.merge(A)) converges to identical wiped state!
        let mut ab = base.clone();
        ab.merge(&params(), &purged_peer).unwrap();
        let mut ba = purged_peer.clone();
        ba.merge(&params(), &base).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab, purged_peer);
        ab.verify(&params()).unwrap();

        // Fresh peer bootstrapping from purged_peer via delta converges cleanly!
        let bootstrap_delta = purged_peer
            .delta(&TopicStateSummaryV1::default())
            .expect("bootstrap delta");
        let mut fresh = TopicStateV1::default();
        fresh.apply_delta(&params(), &bootstrap_delta).unwrap();
        assert_eq!(fresh, purged_peer);
        fresh.verify(&params()).unwrap();

        // Forged erasure (erasing post or header WITHOUT a valid Purge action) is REJECTED!
        let mut forged_post = base.clone();
        forged_post
            .posts
            .get_mut(&target_post)
            .unwrap()
            .erase_content(target_post);
        assert!(forged_post.verify(&params()).is_err());

        let mut forged_header = base.clone();
        forged_header.header.as_mut().unwrap().erase_content();
        assert!(forged_header.verify(&params()).is_err());

        // Non-normalized purged state (has Purge action but unpurged content left intact) is REJECTED!
        let mut unnormalized = base.clone();
        unnormalized
            .actions
            .push(action(&owner(), TopicActionKind::Purge, target_post, 1));
        assert!(unnormalized.verify(&params()).is_err());
    }

    #[test]
    fn topic_total_merge_converges_across_rate_limit() {
        let mut base = base_state();
        let mut policy = base.authority.policy().clone();
        policy.max_posts_per_window = 2;
        base.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));

        let mut peer_a = base.clone();
        peer_a
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![
                        post(&member(), "a1", 100, 1),
                        post(&member(), "a2", 120, 2),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();

        let mut peer_b = base.clone();
        peer_b
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![
                        post(&member(), "b1", 110, 3),
                        post(&member(), "b2", 130, 4),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();

        let mut ab = peer_a.clone();
        ab.merge(&params(), &peer_b).unwrap();
        let mut ba = peer_b.clone();
        ba.merge(&params(), &peer_a).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.posts.len(), 2);
        ab.verify(&params()).unwrap();
    }
}

#[cfg(test)]
mod pow_tests {
    use super::tests::*;
    use super::*;
    use fora_core::board_state::identity_proof::grind_post_pow_sync;
    use fora_core::board_state::member::{AuthorizedMember, Member};

    fn post_with_pow(
        sk: &ForaSigningKey,
        text: &str,
        created_at: i64,
        nonce_byte: u8,
        parent: Option<MessageId>,
        min_bits: u8,
    ) -> AuthorizedTopicPostV1 {
        let author = sk.member_id();
        let nonce = [nonce_byte; 16];
        let pow_nonce = if min_bits > 0 {
            Some(grind_post_pow_sync(
                &params().board_owner,
                &params().topic_id,
                &author,
                created_at,
                &nonce,
                min_bits,
            ))
        } else {
            None
        };
        AuthorizedTopicPostV1::new(
            TopicPostV1 {
                author,
                parent,
                content: SealedBytes::public(text.as_bytes().to_vec()),
                images: Vec::new(),
                post_pow_nonce: pow_nonce,
                created_at,
                nonce,
            },
            sk,
        )
    }

    fn set_pow_action(
        sk: &ForaSigningKey,
        target: MessageId,
        pow_bits: u8,
        generation: u64,
        created_at: i64,
    ) -> AuthorizedTopicActionV1 {
        let mut payload_bytes = Vec::new();
        ciborium::ser::into_writer(&TopicPowUpdateV1 { pow_bits }, &mut payload_bytes).unwrap();
        let action = TopicActionV1 {
            kind: TopicActionKind::SetPostPow,
            target,
            payload: SealedBytes::public(payload_bytes),
            generation,
            created_at,
            signer: sk.member_id(),
            replaces_images: false,
        };
        AuthorizedTopicActionV1::new(action, sk, None)
    }

    #[test]
    fn board_and_dynamic_auto_mod_topic_pow_raise_lower_and_crdt_merge() {
        let op_sk = member();
        let replier_sk = ForaSigningKey::from_bytes(&[77u8; 32]);
        let replier_member = AuthorizedMember::new(
            Member {
                owner_member_id: params().owner_id(),
                invited_by: params().owner_id(),
                member_vk: replier_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner(),
        );
        let replier_participant = AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id: replier_member.member.id(),
                member_vk: replier_sk.verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: replier_member,
                    chain: Vec::new(),
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 50,
            },
            &replier_sk,
        );

        let mut state = base_state();
        state.participants.push(replier_participant);
        // Set board min_post_pow_bits = 6
        let policy = TopicPolicyV1 {
            min_post_pow_bits: 6,
            updated_at: 50,
            ..Default::default()
        };
        state.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));

        // Auto-moderated topic created by OP (`member`) at t=100 with initial_post_pow_bits = 8
        let hdr_nonce = [1u8; 16];
        let hdr_pow = grind_post_pow_sync(
            &params().board_owner,
            &params().topic_id,
            &MemberId::from(&op_sk.verifying_key()),
            100,
            &hdr_nonce,
            6,
        );
        state.header = Some(AuthorizedTopicHeaderV1::new(
            TopicHeaderV1 {
                topic_id: params().topic_id,
                author: MemberId::from(&op_sk.verifying_key()),
                author_key: op_sk.verifying_key(),
                section: None,
                section_chain: Vec::new(),
                title: SealedBytes::public(b"Auto-mod PoW topic".to_vec()),
                body: SealedBytes::public(b"Body".to_vec()),
                images: Vec::new(),
                auto_moderated: true,
                initial_post_pow_bits: 8,
                post_pow_nonce: Some(hdr_pow),
                created_at: 100,
                nonce: hdr_nonce,
            },
            &op_sk,
        ));
        state.normalize();
        state.verify(&params()).unwrap();

        // Reply without PoW is rejected
        let bad_reply = post_with_pow(&replier_sk, "no pow", 150, 2, None, 0);
        let mut bad_state = state.clone();
        assert!(bad_state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![bad_reply],
                    ..Default::default()
                },
            )
            .is_err());

        // Reply with 8-bit PoW at t=150 succeeds
        let p1 = post_with_pow(&replier_sk, "p1", 150, 3, None, 8);
        let p1_id = p1.id();
        state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![p1],
                    ..Default::default()
                },
            )
            .unwrap();

        // OP raises topic PoW to 12 bits at t=200
        let target = state.header.as_ref().unwrap().header.id();
        let raise = set_pow_action(&op_sk, target, 12, 1, 200);
        let mut peer_a = state.clone();
        peer_a
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![raise.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        // Earlier p1 (at t=150 with 8-bit PoW) stays valid!
        peer_a.verify(&params()).unwrap();

        // New reply at t=250 with only 6-bit PoW (not 12-bit) fails
        let mut peer_low = peer_a.clone();
        let weak_p2 = AuthorizedTopicPostV1::new(
            TopicPostV1 {
                author: MemberId::from(&replier_sk.verifying_key()),
                parent: Some(p1_id),
                content: SealedBytes::public(b"weak".to_vec()),
                images: Vec::new(),
                post_pow_nonce: None,
                created_at: 250,
                nonce: [4u8; 16],
            },
            &replier_sk,
        );
        assert!(peer_low
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![weak_p2],
                    ..Default::default()
                },
            )
            .is_err());

        // Backdated reply before parent p1 (t=140 < 150) fails
        let mut peer_backdate = peer_a.clone();
        let backdated = post_with_pow(&replier_sk, "backdated", 140, 5, Some(p1_id), 8);
        assert!(peer_backdate
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![backdated],
                    ..Default::default()
                },
            )
            .is_err());

        // Valid 12-bit reply at t=250 succeeds
        let p2 = post_with_pow(&replier_sk, "p2", 250, 6, Some(p1_id), 12);
        peer_a
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![p2.clone()],
                    ..Default::default()
                },
            )
            .unwrap();

        // OP lowers topic PoW to 0 at t=300 -> effective floor stays at board_pow = 6
        let lower = set_pow_action(&op_sk, target, 0, 2, 300);
        let mut peer_b = state.clone();
        peer_b
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![lower],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(peer_b.effective_post_pow_at(350), (6, 6));
        let p3 = post_with_pow(&replier_sk, "p3", 350, 7, None, 6);
        peer_b
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![p3],
                    ..Default::default()
                },
            )
            .unwrap();

        // Commutative CRDT merge between peer_a and peer_b
        let mut ab = peer_a.clone();
        ab.merge(&params(), &peer_b).unwrap();
        let mut ba = peer_b.clone();
        ba.merge(&params(), &peer_a).unwrap();
        assert_eq!(ab, ba);
        ab.verify(&params()).unwrap();
    }
}

#[cfg(test)]
mod join_policy_and_ban_tests {
    use super::tests::*;
    use super::*;
    use ed25519_dalek::{Signer, SigningKey as Ed25519SigningKey};
    use fora_core::board_state::ban::{
        AuthorizedBanRevocation, AuthorizedUserBan, BanRevocationV1, UserBan,
    };
    use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use fora_core::board_state::identity_proof::{
        grind_identity_pow_sync, viso_connect_message, OpenJoinCredentialV1,
        VisoDelegationCertV1, VisoIdentityProofV1,
    };
    use fora_core::board_state::invites::{
        join_message, AuthorizedInviteToken, InviteToken, JoinProof,
    };
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::roles::{AuthorizedRole, Role};

    fn open_join_participant(
        sk: &ForaSigningKey,
        open_join: OpenJoinCredentialV1,
        board_config: Option<AuthorizedConfigurationV1>,
        joined_at: i64,
    ) -> AuthorizedParticipantV1 {
        let member_id = sk.member_id();
        let auth_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id(),
                invited_by: member_id,
                member_vk: sk.verifying_key(),
                join_proof: None,
                open_join: Some(open_join),
            },
            sk,
        );
        AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id,
                member_vk: sk.verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: auth_member,
                    chain: Vec::new(),
                    token: None,
                    join_proof: None,
                    board_config,
                    grandfathered_proof: None,
                },
                joined_at,
            },
            sk,
        )
    }

    #[test]
    fn stale_participant_board_config_cannot_override_newer_source_configuration() {
        let joiner = ForaSigningKey::from_bytes(&[41u8; 32]);

        // v1: open join enabled with 4-bit PoW.
        let mut cfg_v1 = Configuration {
            owner_member_id: owner_id(),
            configuration_version: 1,
            updated_at: at(10),
            open_join_enabled: true,
            min_identity_pow_bits: 4,
            ..Default::default()
        };
        let auth_v1 = AuthorizedConfigurationV1::new(cfg_v1.clone(), &owner());

        // v2: owner disables open join.
        cfg_v1.configuration_version = 2;
        cfg_v1.updated_at = at(20);
        cfg_v1.open_join_enabled = false;
        let auth_v2 = AuthorizedConfigurationV1::new(cfg_v1, &owner());

        let pow = grind_identity_pow_sync(&joiner.member_id(), 4);
        let cred = OpenJoinCredentialV1 {
            pow: Some(pow),
            viso: None,
            ghostkey: None,
            joined_at: 30,
            ..Default::default()
        };
        // Attacker attaches stale v1 config in certificate.board_config.
        let p = open_join_participant(&joiner, cred, Some(auth_v1), 30);

        let mut state = base_state();
        state.authority.source_configuration = Some(auth_v2);
        state.participants.push(p);
        state.normalize();

        let err = state
            .verify(&params())
            .expect_err("stale certificate.board_config must not override newer source_configuration");
        assert!(
            err.contains("open join is not enabled"),
            "unexpected error: {err}"
        );
    }

    #[test]
    fn grandfathered_open_join_participant_accepted_after_close_while_ungrandfathered_rejected() {
        use fora_core::board_state::identity_proof::{
            build_open_join_merkle_proof, compute_open_join_merkle_root,
        };
        use fora_core::board_state::member_shards::member_shard_bucket;

        let alice = ForaSigningKey::from_bytes(&[45u8; 32]);
        let mallory = ForaSigningKey::from_bytes(&[46u8; 32]);

        let mut roots = std::collections::BTreeMap::new();
        roots.insert(
            member_shard_bucket(&alice.member_id()),
            compute_open_join_merkle_root(&[alice.member_id()]).unwrap(),
        );
        let auth_closed = AuthorizedConfigurationV1::new(
            Configuration {
                owner_member_id: owner_id(),
                configuration_version: 2,
                updated_at: at(20),
                open_join_enabled: false,
                open_join_grandfathered_roots: roots,
                ..Default::default()
            },
            &owner(),
        );
        let alice_proof =
            build_open_join_merkle_proof(&[alice.member_id()], &alice.member_id()).unwrap();

        let alice_cred = OpenJoinCredentialV1 {
            pow: Some(grind_identity_pow_sync(&alice.member_id(), 4)),
            joined_at: 10,
            ..Default::default()
        };
        let mut p_alice = open_join_participant(&alice, alice_cred, Some(auth_closed.clone()), 30);
        p_alice.record.certificate.grandfathered_proof = Some(alice_proof);
        p_alice = AuthorizedParticipantV1::new(p_alice.record, &alice);

        let mut state_ok = base_state();
        state_ok.authority.source_configuration = Some(auth_closed.clone());
        state_ok.participants.push(p_alice);
        state_ok.normalize();
        state_ok
            .verify(&params())
            .expect("grandfathered Alice must be allowed to participate after open join is closed");

        // Mallory (not in Merkle root) must be rejected.
        let mallory_cred = OpenJoinCredentialV1 {
            pow: Some(grind_identity_pow_sync(&mallory.member_id(), 4)),
            joined_at: 10,
            ..Default::default()
        };
        let p_mallory = open_join_participant(&mallory, mallory_cred, Some(auth_closed.clone()), 30);
        let mut state_bad = base_state();
        state_bad.authority.source_configuration = Some(auth_closed);
        state_bad.participants.push(p_mallory);
        state_bad.normalize();
        assert!(
            state_bad.verify(&params()).is_err(),
            "ungrandfathered Mallory must be rejected after open join is closed"
        );
    }

    #[test]
    fn token_join_and_direct_invite_enforce_require_pow_and_ghostkey_only_join() {
        let invitee = ForaSigningKey::from_bytes(&[42u8; 32]);
        let token_joiner = ForaSigningKey::from_bytes(&[43u8; 32]);
        let token_sk = ForaSigningKey::from_bytes(&[44u8; 32]);

        let mut cfg = Configuration {
            owner_member_id: owner_id(),
            configuration_version: 2,
            updated_at: at(10),
            open_join_enabled: true,
            min_identity_pow_bits: 6,
            require_pow_for_invites: true,
            ..Default::default()
        };
        let auth_cfg = AuthorizedConfigurationV1::new(cfg.clone(), &owner());

        // 1. Direct invite without PoW must be rejected when require_pow_for_invites = true.
        let mut state_direct_no_pow = base_state();
        state_direct_no_pow.authority.source_configuration = Some(auth_cfg.clone());
        state_direct_no_pow.participants = vec![participant(&invitee, 15)];
        state_direct_no_pow.normalize();
        assert!(state_direct_no_pow.verify(&params()).is_err());

        // Direct invite WITH valid 6-bit PoW in member.open_join must succeed.
        let direct_pow = grind_identity_pow_sync(&invitee.member_id(), 6);
        let direct_member_with_pow = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id(),
                invited_by: owner_id(),
                member_vk: invitee.verifying_key(),
                join_proof: None,
                open_join: Some(OpenJoinCredentialV1 {
                    pow: Some(direct_pow),
                    ..Default::default()
                }),
            },
            &owner(),
        );
        let direct_p_with_pow = AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id: invitee.member_id(),
                member_vk: invitee.verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: direct_member_with_pow,
                    chain: Vec::new(),
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 15,
            },
            &invitee,
        );
        let mut state_direct_ok = base_state();
        state_direct_ok.authority.source_configuration = Some(auth_cfg.clone());
        state_direct_ok.participants = vec![direct_p_with_pow];
        state_direct_ok.normalize();
        state_direct_ok.verify(&params()).unwrap();

        // 2. Token join without PoW must be rejected when require_pow_for_invites = true.
        let role_id = [8u8; 16];
        let role = AuthorizedRole::new(
            Role {
                id: role_id,
                name: "Member".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: at(1),
            },
            &owner(),
        );
        let token = AuthorizedInviteToken::new(
            InviteToken {
                id: [9u8; 16],
                verifying_key: token_sk.token_verifying_key(),
                role_id,
                label: "link".to_string(),
                not_after: None,
                created_at: Some(at(5)),
                max_uses: None,
                includes_category_keys: false,
                generation: 1,
                deleted: false,
            },
            &owner(),
        );
        let join_msg = join_message(&owner().key_set_id(), &token_joiner.member_id());
        let proof = JoinProof::new(token.token.id, &token_sk, &join_msg);
        let make_token_participant = |open_join: Option<OpenJoinCredentialV1>| {
            let tid = token_joiner.member_id();
            let m = AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id(),
                    invited_by: tid,
                    member_vk: token_joiner.verifying_key(),
                    join_proof: Some(proof.clone()),
                    open_join,
                },
                &token_joiner,
            );
            AuthorizedParticipantV1::new(
                ParticipantRecordV1 {
                    member_id: tid,
                    member_vk: token_joiner.verifying_key(),
                    certificate: ParticipantCertificateV1 {
                        member: m,
                        chain: Vec::new(),
                        token: Some(token.clone()),
                        join_proof: Some(proof.clone()),
                        board_config: None,
                        grandfathered_proof: None,
                    },
                    joined_at: 20,
                },
                &token_joiner,
            )
        };

        let mut state_tok_no_pow = base_state();
        state_tok_no_pow.authority.roles.roles.push(role.clone());
        state_tok_no_pow.authority.source_configuration = Some(auth_cfg.clone());
        state_tok_no_pow.participants = vec![make_token_participant(None)];
        state_tok_no_pow.normalize();
        assert!(state_tok_no_pow.verify(&params()).is_err());

        // Token join WITH 6-bit PoW succeeds.
        let tok_pow = grind_identity_pow_sync(&token_joiner.member_id(), 6);
        let mut state_tok_ok = base_state();
        state_tok_ok.authority.roles.roles.push(role.clone());
        state_tok_ok.authority.source_configuration = Some(auth_cfg);
        state_tok_ok.participants = vec![make_token_participant(Some(OpenJoinCredentialV1 {
            pow: Some(tok_pow.clone()),
            ..Default::default()
        }))];
        state_tok_ok.normalize();
        state_tok_ok.verify(&params()).unwrap();

        // 3. When ghostkey_only_join = true and allow_invites_without_ghostkey = false,
        //    PoW-only token joins and direct invites must BOTH be rejected.
        cfg.configuration_version = 3;
        cfg.updated_at = at(25);
        cfg.ghostkey_only_join = true;
        cfg.ghostkey_bypass_min_usd = Some(5);
        cfg.allow_invites_without_ghostkey = false;
        let gk_only_cfg = AuthorizedConfigurationV1::new(cfg, &owner());

        let mut state_gk_tok = base_state();
        state_gk_tok.authority.roles.roles.push(role);
        state_gk_tok.authority.source_configuration = Some(gk_only_cfg.clone());
        state_gk_tok.participants = vec![make_token_participant(Some(OpenJoinCredentialV1 {
            pow: Some(tok_pow),
            ..Default::default()
        }))];
        state_gk_tok.normalize();
        assert!(state_gk_tok.verify(&params()).is_err());

        let mut state_gk_direct = base_state();
        state_gk_direct.authority.source_configuration = Some(gk_only_cfg);
        state_gk_direct.participants = vec![participant(&invitee, 30)];
        state_gk_direct.normalize();
        assert!(state_gk_direct.verify(&params()).is_err());
    }

    #[test]
    fn viso_ban_in_member_proofs_blocks_open_join_and_ban_revocation_unblocks() {
        let banned_user_sk = ForaSigningKey::from_bytes(&[51u8; 32]);
        let evader_sk = ForaSigningKey::from_bytes(&[52u8; 32]);
        let viso_sk = Ed25519SigningKey::from_bytes(&[53u8; 32]);

        let cfg = Configuration {
            owner_member_id: owner_id(),
            configuration_version: 1,
            updated_at: at(10),
            open_join_enabled: true,
            min_identity_pow_bits: 0,
            ..Default::default()
        };
        let auth_cfg = AuthorizedConfigurationV1::new(cfg, &owner());

        // Build a valid Viso identity proof bound to evader_sk.member_id().
        let pk_hex: String = evader_sk
            .member_id()
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        let challenge = format!("wd1.{pk_hex}.nonce1");
        let base = "http://127.0.0.1:7509/v1/contract/web/testboard/".to_string();
        let ts = 100u64;
        let msg = viso_connect_message(&viso_sk.verifying_key(), &base, &challenge, ts);
        let viso_proof = VisoIdentityProofV1 {
            viso_pk: viso_sk.verifying_key(),
            delegation: VisoDelegationCertV1 {
                base,
                challenge,
                ts,
                sig: viso_sk.sign(&msg),
            },
            ante: None,
        };
        let evader_p = open_join_participant(
            &evader_sk,
            OpenJoinCredentialV1 {
                viso: Some(viso_proof),
                joined_at: 30,
                ..Default::default()
            },
            None,
            30,
        );

        // Place the Viso ban ONLY inside authority.member_proofs (via AuthorityTreeV1).
        let banned_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id(),
                invited_by: owner_id(),
                member_vk: banned_user_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner(),
        );
        let ban = AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id(),
                banned_at: at(15),
                banned_user: banned_member.member.id(),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: Some(viso_sk.verifying_key()),
            },
            owner_id(),
            &owner(),
        );
        let status = MemberStatusV1 {
            member: banned_member.clone(),
            member_info: None,
            roles: Vec::new(),
            assignments: Vec::new(),
            bans: vec![ban.clone()],
            revocations: Vec::new(),
            suspensions: Vec::new(),
        };
        let tree = AuthorityTreeV1::new(vec![status]);
        let root = AuthorizedAuthorityRootV1::new(tree.root(20), &owner());
        let proofs = tree.proofs_for([&banned_member.member.id()]);

        let mut state = base_state();
        state.authority.source_configuration = Some(auth_cfg);
        state.authority.root = Some(root);
        state.authority.member_proofs = proofs;
        state.participants = vec![evader_p];
        state.normalize();

        let err = state
            .verify(&params())
            .expect_err("Viso ban in authority.member_proofs must block open join");
        assert!(err.contains("Viso identity is banned"), "unexpected error: {err}");

        // Revoking the ban in authority.ban_revocations must allow the join!
        let revocation = AuthorizedBanRevocation::new(
            BanRevocationV1 {
                ban_id: ban.id(),
                banned_user: banned_member.member.id(),
                revoked_at: at(25),
            },
            &owner(),
        );
        state.authority.ban_revocations.revocations.push(revocation);
        state.verify(&params()).unwrap();
    }
}

#[cfg(test)]
mod pq_crypto_tests {
    use super::tests::*;
    use super::*;
    use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use fora_core::crypto::{AlgId, REQUIRED_GOVERNANCE};

    #[test]
    fn missing_or_mismatched_board_owner_keys_is_rejected() {
        let mut missing = base_state();
        missing.board_owner_keys = None;
        assert!(missing.verify(&params()).is_err());

        let mut wrong = base_state();
        wrong.board_owner_keys = Some(other().verifying_key());
        assert!(wrong.verify(&params()).is_err());
    }

    #[test]
    fn action_id_is_payload_only_and_deduplicates_across_randomized_pq_signatures() {
        let mut base = base_state();
        let entry = post(&member(), "hello", 10, 1);
        let target = entry.id();
        base.posts.insert(target, entry);

        // Construct two independently signed copies of the exact same TopicActionV1.
        let a1 = action(&member(), TopicActionKind::React, target, 1);
        let a2 = action(&member(), TopicActionKind::React, target, 1);
        assert_eq!(a1.id(), a2.id(), "action id must depend only on canonical payload");
        assert!(a1.signer_key.is_none(), "participant action should omit redundant signer_key");

        let mut left = base.clone();
        left.apply_delta(
            &params(),
            &TopicDeltaV1 {
                actions: vec![a1.clone()],
                ..Default::default()
            },
        )
        .unwrap();
        let mut right = base;
        right
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![a2.clone()],
                    ..Default::default()
                },
            )
            .unwrap();

        let mut lr = left.clone();
        lr.merge(&params(), &right).unwrap();
        let mut rl = right.clone();
        rl.merge(&params(), &left).unwrap();
        assert_eq!(lr.actions.len(), 1);
        assert_eq!(lr, rl, "CRDT merge of duplicate actions with distinct PQ sigs must converge");
    }

    #[test]
    fn upgraded_required_sig_algs_enforces_slh_dsa_on_topic_records() {
        let upgraded_algs = REQUIRED_GOVERNANCE;
        let cfg = Configuration {
            owner_member_id: owner_id(),
            configuration_version: 2,
            updated_at: at(10),
            required_sig_algs: upgraded_algs.iter().map(|a| a.0).collect(),
            ..Default::default()
        };
        let auth_cfg = AuthorizedConfigurationV1::new_with_algs(cfg, &owner(), upgraded_algs);

        let hdr = AuthorizedTopicHeaderV1::new_with_algs(
            TopicHeaderV1 {
                topic_id: [7u8; 32],
                author: owner_id(),
                author_key: owner().verifying_key(),
                section: None,
                section_chain: Vec::new(),
                title: SealedBytes::public(b"SLH-DSA Topic".to_vec()),
                body: SealedBytes::public(b"Body".to_vec()),
                images: Vec::new(),
                auto_moderated: false,
                created_at: 10,
                nonce: [9u8; 16],
                initial_post_pow_bits: 0,
                post_pow_nonce: None,
            },
            &owner(),
            upgraded_algs,
        );
        let m = fora_core::board_state::member::Member {
            owner_member_id: owner_id(),
            invited_by: owner_id(),
            member_vk: member().verifying_key(),
            join_proof: None,
            open_join: None,
        };
        let member_sig = owner().sign_cbor_with_algs(
            fora_core::crypto::SIGNING_DOMAIN_BOARD,
            &m,
            upgraded_algs,
        );
        let member_record =
            fora_core::board_state::member::AuthorizedMember::with_signature(m, member_sig);
        let p = AuthorizedParticipantV1::new_with_algs(
            ParticipantRecordV1 {
                member_id: member_id(),
                member_vk: member().verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: member_record,
                    chain: Vec::new(),
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 10,
            },
            &member(),
            upgraded_algs,
        );
        let mut state = TopicStateV1 {
            board_owner_keys: Some(owner().verifying_key()),
            header: Some(hdr),
            authority: TopicAuthorityV1 {
                source_configuration: Some(auth_cfg),
                ..Default::default()
            },
            participants: vec![p],
            ..Default::default()
        };
        state.verify(&params()).unwrap();

        // Ordinary 2-alg post MUST be rejected when board requires SLH-DSA!
        let weak_post = post(&member(), "missing slh-dsa", 20, 1);
        assert!(state
            .clone()
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![weak_post],
                    ..Default::default()
                },
            )
            .is_err());

        // 3-alg post (Ed25519 + ML-DSA-65 + SLH-DSA) succeeds!
        let strong_post = AuthorizedTopicPostV1::new_with_algs(
            TopicPostV1 {
                author: member_id(),
                parent: None,
                content: SealedBytes::public(b"with slh-dsa".to_vec()),
                images: Vec::new(),
                post_pow_nonce: None,
                created_at: 20,
                nonce: [2u8; 16],
            },
            &member(),
            upgraded_algs,
        );
        assert!(strong_post.signature.get(AlgId::SLH_DSA_SHA2_128S).is_some());
        state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![strong_post],
                    ..Default::default()
                },
            )
            .unwrap();
        state.verify(&params()).unwrap();
    }
}

#[cfg(test)]
mod phase4c_security_tests {
    use super::tests::*;
    use super::*;
    use fora_core::board_state::admin::{Admin, AuthorizedAdmin, AuthorizedAdminRevocation};
    use fora_core::board_state::ban::{AuthorizedUserBan, UserBan};
    use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use fora_core::board_state::identity_proof::grind_post_pow_sync;
    use fora_core::board_state::invites::{
        join_message, AuthorizedInviteToken, InviteToken, JoinProof,
    };
    use fora_core::board_state::member::{AuthorizedMember, Member};
    use fora_core::board_state::ownership::{
        AuthorizedOwnerTransfer, OutgoingOwnerAction, OwnerTransferV1,
    };
    use fora_core::board_state::roles::{
        AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment,
    };

    fn make_role(id: [u8; 16], generation: u64, deleted: bool, signed_at_ms: i64) -> Role {
        Role {
            id,
            name: "test-role".to_string(),
            generation,
            can_manage_access: false,
            can_distribute_keys: false,
            can_edit_posts: false,
            can_delete_posts: false,
            can_close_posts: false,
            can_pin_posts: false,
            can_move_posts: false,
            can_manage_trash: false,
            can_attach_images: false,
            can_retire_images: false,
            scope: Vec::new(),
            deleted,
            signed_at: at(signed_at_ms),
        }
    }

    #[test]
    fn incremental_rejects_backdated_close_pow_and_ban_authority() {
        // #14 High: apply_delta_incremental must never accept a delta that fails full verify().
        let mut state = base_state();
        let mut hdr = state.header.as_ref().unwrap().header.clone();
        hdr.auto_moderated = true;
        state.header = Some(AuthorizedTopicHeaderV1::new(hdr, &owner()));
        let p = post(&member(), "posted at 500", 500, 1);
        state.posts.insert(p.id(), p);
        state.normalize();
        state.verify(&params()).unwrap();

        let target = state.header.as_ref().unwrap().header.id();

        // 1) Backdated Close at t=400 invalidates existing post at t=500 -> rejected!
        let backdated_close = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Close,
                target,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 400,
                signer: owner_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        );
        assert!(state
            .clone()
            .apply_delta_incremental(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![backdated_close],
                    ..Default::default()
                },
            )
            .is_err());

        // 2) Backdated SetPostPow(8) at t=400 invalidates existing 0-PoW post at t=500 -> rejected!
        let backdated_pow = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::SetPostPow,
                target,
                payload: SealedBytes::public(encode(&TopicPowUpdateV1 { pow_bits: 8 }).unwrap()),
                generation: 1,
                created_at: 400,
                signer: owner_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        );
        assert!(state
            .clone()
            .apply_delta_incremental(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![backdated_pow],
                    ..Default::default()
                },
            )
            .is_err());

        // 3) Backdated authority ban at t=400 invalidates existing post at t=500 -> rejected!
        let mut auth = state.authority.clone();
        auth.bans.0.push(AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id(),
                banned_at: at(400),
                banned_user: member_id(),
                expires_at: None,
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id(),
            &owner(),
        ));
        assert!(state
            .clone()
            .apply_delta_incremental(
                &params(),
                &TopicDeltaV1 {
                    authority: Some(auth),
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn cross_board_and_invalid_source_configuration_are_rejected() {
        // #15 High: source_configuration must match board owner_member_id and pass validate().
        let mut cross_board = base_state();
        let other_board_owner = other().member_id();
        let foreign_cfg = Configuration {
            owner_member_id: other_board_owner,
            updated_at: at(10),
            ..Default::default()
        };
        cross_board.authority.policy = None;
        cross_board.authority.source_configuration =
            Some(AuthorizedConfigurationV1::new(foreign_cfg, &owner()));
        assert!(cross_board.verify(&params()).is_err());

        let mut invalid_cfg_state = base_state();
        let invalid_cfg = Configuration {
            owner_member_id: owner_id(),
            updated_at: at(10),
            max_message_size: 0,
            ..Default::default()
        };
        invalid_cfg_state.authority.policy = None;
        invalid_cfg_state.authority.source_configuration =
            Some(AuthorizedConfigurationV1::new(invalid_cfg, &owner()));
        assert!(invalid_cfg_state.verify(&params()).is_err());
    }

    #[test]
    fn purged_header_and_post_enforce_canonical_erased_shape_and_commute() {
        // #16 High: forged erased metadata is rejected by verify(), and merge(A, B) == merge(B, A).
        let mut base = base_state();
        let mut hdr = base.header.as_ref().unwrap().header.clone();
        hdr.auto_moderated = true;
        base.header = Some(AuthorizedTopicHeaderV1::new(hdr, &owner()));
        let hdr_id = base.header.as_ref().unwrap().header.id();
        let p = post(&member(), "secret post", 100, 1);
        let p_id = p.id();
        base.posts.insert(p_id, p);
        // Include author Delete on post and SetPostPow on header before purging.
        base.actions.push(AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Delete,
                target: p_id,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 110,
                signer: member_id(),
                replaces_images: false,
            },
            &member(),
            None,
        ));
        base.actions.push(AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::SetPostPow,
                target: hdr_id,
                payload: SealedBytes::public(encode(&TopicPowUpdateV1 { pow_bits: 0 }).unwrap()),
                generation: 1,
                created_at: 120,
                signer: owner_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        ));
        base.normalize();
        base.verify(&params()).unwrap();

        let mut canonical = base.clone();
        canonical
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![
                        action(&owner(), TopicActionKind::Purge, p_id, 2),
                        action(&owner(), TopicActionKind::Purge, hdr_id, 3),
                    ],
                    ..Default::default()
                },
            )
            .unwrap();
        canonical.verify(&params()).unwrap();
        assert!(canonical.posts.get(&p_id).unwrap().is_canonical_erased(p_id));

        // Forged erased post with altered author/created_at is rejected by verify().
        let mut forged_post_state = canonical.clone();
        let fp = forged_post_state.posts.get_mut(&p_id).unwrap();
        fp.post.author = member_id();
        fp.post.created_at = 999_999;
        assert!(forged_post_state.verify(&params()).is_err());

        // Forged erased header with altered title is rejected by verify().
        let mut forged_hdr_state = canonical.clone();
        forged_hdr_state.header.as_mut().unwrap().header.title =
            SealedBytes::public(b"FORGED TITLE".to_vec());
        assert!(forged_hdr_state.verify(&params()).is_err());

        // Merging canonical and forged states is commutative and converges to canonical!
        let mut ab = canonical.clone();
        ab.merge(&params(), &forged_post_state).unwrap();
        let mut ba = forged_post_state.clone();
        ba.merge(&params(), &canonical).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab, canonical);

        let mut hab = canonical.clone();
        hab.merge(&params(), &forged_hdr_state).unwrap();
        let mut hba = forged_hdr_state.clone();
        hba.merge(&params(), &canonical).unwrap();
        assert_eq!(hab, hba);
        assert_eq!(hab, canonical);
    }

    #[test]
    fn enforce_caps_protects_react_signers_from_participant_truncation() {
        // #17 High: React/Unreact/Vote signers survive MAX_PARTICIPANTS truncation.
        let mut state = base_state();
        let p = post(&owner(), "topic post", 100, 1);
        let p_id = p.id();
        state.posts.insert(p_id, p);

        // Give `member()` the newest joined_at so it would be evicted first if unprotected.
        state.participants = vec![participant(&member(), 999_999)];
        state.actions.push(action(&member(), TopicActionKind::React, p_id, 1));

        // Add MAX_PARTICIPANTS older filler participants.
        let template = participant(&other(), 1);
        for i in 0..MAX_PARTICIPANTS {
            let mut filler = template.clone();
            let mut id_bytes = [0u8; 32];
            id_bytes[..8].copy_from_slice(&(i as u64 + 100).to_le_bytes());
            filler.record.member_id = MemberId::from_bytes(id_bytes);
            filler.record.joined_at = i as i64 + 1;
            state.participants.push(filler);
        }
        assert!(state.participants.len() > MAX_PARTICIPANTS);
        state.enforce_caps();
        assert_eq!(state.participants.len(), MAX_PARTICIPANTS);
        assert!(
            state
                .participants
                .iter()
                .any(|entry| entry.record.member_id == member_id()),
            "React signer must stay protected during participant cap truncation"
        );
    }

    #[test]
    fn temporal_role_admin_and_token_revocations_do_not_brick_historical_records() {
        // #18 High: revoking admin/role or deleting a role after historical actions keeps state valid,
        // while rejecting new posts/joins at or after the revocation/deletion timestamp.
        let section = MessageId::from_bytes([9u8; 32]);
        let role_id = [5u8; 16];
        let mod_role_id = [6u8; 16];
        let snapshot = SectionSnapshotV1 {
            section,
            parent: None,
            chain: vec![section],
            allowed_roles: vec![role_id],
            sealed_name: None,
            hidden: false,
            images_allowed: true,
            auto_moderated_topics: None,
            generation: 1,
            signed_at: 1,
        };
        let mut state = base_state();
        let policy = TopicPolicyV1 {
            min_post_pow_bits: 8,
            updated_at: 50,
            ..Default::default()
        };
        state.authority.policy = Some(AuthorizedTopicPolicyV1::new(policy, &owner()));
        state.header = Some(header(&owner(), Some(section)));
        state.section = Some(AuthorizedSectionSnapshotV1::new(snapshot, &owner(), None));

        // Member held `role_id` (section ACL) and `mod_role_id` (Delete mod -> PoW exempt),
        // then BOTH were revoked/deleted at t = 500!
        state.authority.roles.roles.push(AuthorizedRole::new(
            make_role(role_id, 2, true, 500),
            &owner(),
        ));
        let mut mod_role = make_role(mod_role_id, 2, true, 500);
        mod_role.can_delete_posts = true;
        state
            .authority
            .roles
            .roles
            .push(AuthorizedRole::new(mod_role, &owner()));
        state
            .authority
            .roles
            .assignments
            .push(AuthorizedRoleAssignment::new(
                RoleAssignment {
                    role_id,
                    member_id: member_id(),
                    generation: 2,
                    revoked: true,
                    signed_at: at(500),
                },
                &owner(),
            ));
        state
            .authority
            .roles
            .assignments
            .push(AuthorizedRoleAssignment::new(
                RoleAssignment {
                    role_id: mod_role_id,
                    member_id: member_id(),
                    generation: 2,
                    revoked: true,
                    signed_at: at(500),
                },
                &owner(),
            ));

        // Also add a token-joined participant (`other`) who joined at t=200 BEFORE `role_id` deletion at t=500.
        let token_sk = ForaSigningKey::from_bytes(&[44u8; 32]);
        let token = AuthorizedInviteToken::new(
            InviteToken {
                id: [7u8; 16],
                verifying_key: token_sk.token_verifying_key(),
                role_id,
                max_uses: None,
                not_after: None,
                generation: 1,
                deleted: false,
                label: String::new(),
                created_at: Some(at(100)),
                includes_category_keys: false,
            },
            &owner(),
        );
        let other_sk = other();
        let other_id = other_sk.member_id();
        let proof = JoinProof::new(
            [7u8; 16],
            &token_sk,
            &join_message(&owner().key_set_id(), &other_id),
        );
        let other_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id(),
                invited_by: other_id,
                member_vk: other_sk.verifying_key(),
                join_proof: Some(proof.clone()),
                open_join: None,
            },
            &other_sk,
        );
        state.participants.push(AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id: other_id,
                member_vk: other_sk.verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: other_member,
                    chain: Vec::new(),
                    token: Some(token),
                    join_proof: Some(proof),
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 200,
            },
            &other_sk,
        ));
        // Revoked admin (`other`) appointed at t=100, revoked at t=500 -> allowed in restricted section at t=250.
        state
            .authority
            .admins
            .revoked
            .push(AuthorizedAdminRevocation::new_at_with_appointment(
                other_id,
                2,
                at(500),
                Some(at(100)),
                &owner(),
            ));

        // Historical posts at t=200 (mod role PoW exempt + section ACL) and t=250 (revoked admin) MUST verify!
        let hist_member = post(&member(), "historical mod post", 200, 1);
        let hist_admin = post(&other_sk, "historical admin post", 250, 2);
        state.posts.insert(hist_member.id(), hist_member);
        state.posts.insert(hist_admin.id(), hist_admin);
        state.normalize();
        state.verify(&params()).unwrap();

        // Post AFTER revocation at t=600 (even with PoW) MUST be rejected!
        let nonce = [3u8; 16];
        let pow = grind_post_pow_sync(
            &params().board_owner,
            &params().topic_id,
            &member_id(),
            600,
            &nonce,
            8,
        );
        let post_after = AuthorizedTopicPostV1::new(
            TopicPostV1 {
                author: member_id(),
                parent: None,
                content: SealedBytes::public(b"after revocation".to_vec()),
                images: Vec::new(),
                post_pow_nonce: Some(pow),
                created_at: 600,
                nonce,
            },
            &member(),
        );
        assert!(state
            .clone()
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![post_after],
                    ..Default::default()
                },
            )
            .is_err());
    }

    #[test]
    fn unsealed_size_based_close_remains_valid_after_purge() {
        // #48 Medium: purging content after an unsealed close shrinks bytes below 3/4 capacity,
        // and verify_shape must still accept the closed state.
        let mut state = base_state();
        let p = post(&member(), "large body before purge", 100, 1);
        let p_id = p.id();
        state.posts.insert(p_id, p);
        let proof = AuthorizedTopicCloseV1::new(
            TopicCloseV1 {
                topic_id: params().topic_id,
                part: 0,
                next_part: 1,
                signer: member_id(),
            },
            &member(),
        );
        state.generation = TopicGenerationV1 {
            part: 0,
            closed_at: Some(state.deterministic_closed_at()),
            next_part: Some(1),
            previous_hash: None,
            close_proof: Some(proof),
        };
        // Without a Purge and below capacity, verify() rejects the premature close.
        assert!(state.verify(&params()).is_err());

        // With a valid Purge action present, verify() accepts the closed state!
        state
            .actions
            .push(action(&owner(), TopicActionKind::Purge, p_id, 1));
        state.normalize();
        state.verify(&params()).unwrap();
    }

    #[test]
    fn policy_binding_and_ownership_epoch_precedence() {
        // #51 Medium: effective_policy compares ownership epoch first, and board_owner/topic_id bindings are enforced.
        let mut state = base_state();
        let bound_ok = TopicPolicyV1 {
            updated_at: 10,
            board_owner: Some(params().board_owner),
            topic_id: Some(MessageId::from_bytes(params().topic_id)),
            ..Default::default()
        };
        state.authority.policy = Some(AuthorizedTopicPolicyV1::new(bound_ok, &owner()));
        state.verify(&params()).unwrap();

        let wrong_board = TopicPolicyV1 {
            updated_at: 10,
            board_owner: Some(other().key_set_id()),
            topic_id: None,
            ..Default::default()
        };
        let mut bad_board = state.clone();
        bad_board.authority.policy = Some(AuthorizedTopicPolicyV1::new(wrong_board, &owner()));
        assert!(bad_board.verify(&params()).is_err());

        let wrong_topic = TopicPolicyV1 {
            updated_at: 10,
            board_owner: Some(params().board_owner),
            topic_id: Some(MessageId::from_bytes([0xee; 32])),
            ..Default::default()
        };
        let mut bad_topic = state.clone();
        bad_topic.authority.policy = Some(AuthorizedTopicPolicyV1::new(wrong_topic, &owner()));
        assert!(bad_topic.verify(&params()).is_err());

        // Ownership transfer at t=500: new owner's source_configuration (epoch 1, updated_at=600)
        // must beat old owner's policy (epoch 0, updated_at=400, generation=999).
        let new_owner = other();
        let mut auth = TopicAuthorityV1::default();
        auth.admins.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: new_owner.member_id(),
                generation: 1,
                signed_at: at(10),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner(),
        ));
        auth.ownership.transfers.push(AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: owner_id(),
                to: new_owner.member_id(),
                to_key: new_owner.verifying_key(),
                generation: 1,
                transferred_at: at(500),
                outgoing: OutgoingOwnerAction::Member,
            },
            &owner(),
        ));
        let old_policy = TopicPolicyV1 {
            read_only: false,
            generation: 999,
            updated_at: 400,
            ..Default::default()
        };
        let new_cfg = Configuration {
            owner_member_id: owner_id(),
            read_only: true,
            configuration_version: 1,
            updated_at: at(600),
            ..Default::default()
        };
        auth.policy = Some(AuthorizedTopicPolicyV1::new(old_policy, &owner()));
        auth.source_configuration = Some(AuthorizedConfigurationV1::new(new_cfg, &new_owner));
        assert!(auth.effective_policy().read_only);
    }

    #[test]
    fn cross_board_ancestor_in_invite_chain_is_rejected() {
        // #2 Critical: Board P and Board B share the same current owner (`owner_p`),
        // where Board B was founded by `owner_b` and transferred to `owner_p`.
        // Alice is invited ONLY on Board P and must NOT be able to use her Board P
        // AuthorizedMember as an ancestor to forge Bob's membership on Board B.
        use fora_core::board_state::admin::{Admin, AuthorizedAdmin};
        use fora_core::board_state::member::{AuthorizedMember, Member};
        use fora_core::board_state::ownership::{
            AuthorizedOwnerTransfer, OutgoingOwnerAction, OwnerTransferV1,
        };

        let owner_b = ForaSigningKey::from_bytes(&[50u8; 32]);
        let owner_p = ForaSigningKey::from_bytes(&[51u8; 32]);
        let alice = ForaSigningKey::from_bytes(&[52u8; 32]);
        let bob = ForaSigningKey::from_bytes(&[53u8; 32]);

        let params_b = TopicParamsV1::new(owner_b.key_set_id(), [55u8; 32], 0);
        let header_b = AuthorizedTopicHeaderV1::new(
            TopicHeaderV1 {
                topic_id: [55u8; 32],
                author: owner_b.member_id(),
                author_key: owner_b.verifying_key(),
                section: None,
                section_chain: Vec::new(),
                title: SealedBytes::public(b"Board B Topic".to_vec()),
                body: SealedBytes::public(b"Body".to_vec()),
                images: Vec::new(),
                auto_moderated: false,
                initial_post_pow_bits: 0,
                post_pow_nonce: None,
                created_at: 100,
                nonce: [5u8; 16],
            },
            &owner_b,
        );
        let mut auth_b = TopicAuthorityV1 {
            policy: Some(AuthorizedTopicPolicyV1::new(
                TopicPolicyV1::default(),
                &owner_b,
            )),
            ..Default::default()
        };
        auth_b.admins.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: owner_p.member_id(),
                generation: 1,
                signed_at: at(150),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner_b,
        ));
        auth_b.ownership.transfers.push(AuthorizedOwnerTransfer::new(
            OwnerTransferV1 {
                from: owner_b.member_id(),
                to: owner_p.member_id(),
                to_key: owner_p.verifying_key(),
                generation: 1,
                transferred_at: at(200),
                outgoing: OutgoingOwnerAction::Member,
            },
            &owner_b,
        ));

        // Make owner_p a legitimate member of Board B so OwnershipV1::verify passes.
        let owner_p_member_b = AuthorizedMember::new(
            Member {
                owner_member_id: owner_b.member_id(),
                invited_by: owner_b.member_id(),
                member_vk: owner_p.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_b,
        );
        let owner_p_participant_b = AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id: owner_p.member_id(),
                member_vk: owner_p.verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: owner_p_member_b,
                    chain: Vec::new(),
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 150,
            },
            &owner_p,
        );

        // Alice invited ONLY on Board P (owner_member_id == owner_p).
        let alice_on_board_p = AuthorizedMember::new(
            Member {
                owner_member_id: owner_p.member_id(),
                invited_by: owner_p.member_id(),
                member_vk: alice.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_p,
        );
        // Alice tries to invite Bob onto Board B using her Board P record as ancestor.
        let bob_forged_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_b.member_id(),
                invited_by: alice.member_id(),
                member_vk: bob.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &alice,
        );
        let bob_forged_participant = AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id: bob.member_id(),
                member_vk: bob.verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: bob_forged_member.clone(),
                    chain: vec![alice_on_board_p],
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 300,
            },
            &bob,
        );
        let mut forged_state = TopicStateV1 {
            board_owner_keys: Some(owner_b.verifying_key()),
            header: Some(header_b.clone()),
            authority: auth_b.clone(),
            participants: vec![owner_p_participant_b.clone(), bob_forged_participant],
            ..Default::default()
        };
        forged_state.normalize();
        let err = forged_state
            .verify(&params_b)
            .expect_err("cross-board ancestor in invite chain must be rejected");
        assert!(
            err.contains("another board"),
            "expected cross-board error, got: {err}"
        );

        // Positive control: when owner_p legitimately invites Alice on Board B
        // (owner_member_id == owner_b), Bob's chain via Alice verifies cleanly.
        let alice_on_board_b = AuthorizedMember::new(
            Member {
                owner_member_id: owner_b.member_id(),
                invited_by: owner_p.member_id(),
                member_vk: alice.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_p,
        );
        let bob_valid_participant = AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id: bob.member_id(),
                member_vk: bob.verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: bob_forged_member,
                    chain: vec![alice_on_board_b],
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 300,
            },
            &bob,
        );
        let mut valid_state = TopicStateV1 {
            board_owner_keys: Some(owner_b.verifying_key()),
            header: Some(header_b),
            authority: auth_b,
            participants: vec![owner_p_participant_b, bob_valid_participant],
            ..Default::default()
        };
        valid_state.normalize();
        valid_state.verify(&params_b).unwrap();
    }

    #[test]
    fn revoked_access_manager_cannot_mint_valid_invite_token_via_stale_proof() {
        // #10 High: verify_token_manager_for must reject revoked role/admin managers
        // and deactivated keys even when carrying a stale AuthorityProof.
        use fora_core::board_state::admin::{
            Admin, AuthorizedAdmin, AuthorizedAdminRevocation,
        };
        use fora_core::board_state::invites::{
            join_message, AuthorizedInviteToken, InviteToken, JoinProof,
        };
        use fora_core::board_state::member::{AuthorizedMember, Member};
        use fora_core::board_state::ownership::{AuthorizedKeyDeactivation, KeyDeactivationV1};
        use fora_core::board_state::roles::{
            AuthorityProof, Role, RoleAssignment, RoleGrantProof,
        };

        let mgr = ForaSigningKey::from_bytes(&[60u8; 32]);
        let token_key = ForaSigningKey::from_bytes(&[61u8; 32]);
        let joiner = ForaSigningKey::from_bytes(&[62u8; 32]);
        let role_id = [0x60u8; 16];

        let role_v1 = AuthorizedRole::new(
            Role {
                id: role_id,
                name: "Inviter".to_string(),
                generation: 1,
                can_manage_access: true,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: at(100),
            },
            &owner(),
        );
        let assign_v1 = AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id,
                member_id: mgr.member_id(),
                generation: 1,
                revoked: false,
                signed_at: at(100),
            },
            &owner(),
        );
        let stale_role_proof = AuthorityProof {
            admin: None,
            grant: Some(Box::new(RoleGrantProof {
                role: role_v1.clone(),
                assignment: assign_v1.clone(),
            })),
        };
        let make_token_participant = |minted_at_ms: i64, joined_at_ms: i64, proof: AuthorityProof| {
            let mut token = AuthorizedInviteToken::signed_by(
                InviteToken {
                    id: [0x61u8; 16],
                    role_id,
                    verifying_key: token_key.verifying_key(),
                    label: "invite".to_string(),
                    not_after: None,
                    max_uses: None,
                    generation: 1,
                    deleted: false,
                    created_at: Some(at(minted_at_ms)),
                    includes_category_keys: false,
                },
                mgr.member_id(),
                &mgr,
            );
            token.authority = Some(Box::new(proof));
            let join_proof = JoinProof::new(
                [0x61u8; 16],
                &token_key,
                &join_message(&params().board_owner, &joiner.member_id()),
            );
            let member_rec = AuthorizedMember::new(
                Member {
                    owner_member_id: owner_id(),
                    invited_by: joiner.member_id(),
                    member_vk: joiner.verifying_key(),
                    join_proof: Some(join_proof.clone()),
                    open_join: None,
                },
                &joiner,
            );
            AuthorizedParticipantV1::new(
                ParticipantRecordV1 {
                    member_id: joiner.member_id(),
                    member_vk: joiner.verifying_key(),
                    certificate: ParticipantCertificateV1 {
                        member: member_rec,
                        chain: Vec::new(),
                        token: Some(token),
                        join_proof: Some(join_proof),
                        board_config: None,
                        grandfathered_proof: None,
                    },
                    joined_at: joined_at_ms,
                },
                &joiner,
            )
        };

        // 1) Role assignment revoked at t=500 -> token minted at t=600 MUST fail.
        let assign_revoked = AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id,
                member_id: mgr.member_id(),
                generation: 2,
                revoked: true,
                signed_at: at(500),
            },
            &owner(),
        );
        let mut revoked_assign_state = base_state();
        revoked_assign_state.authority.roles.roles.push(role_v1.clone());
        revoked_assign_state
            .authority
            .roles
            .assignments
            .push(assign_revoked.clone());
        revoked_assign_state
            .participants
            .push(make_token_participant(600, 700, stale_role_proof.clone()));
        revoked_assign_state.normalize();
        assert!(
            revoked_assign_state.verify(&params()).is_err(),
            "revoked role assignment manager must not mint tokens at t=600"
        );

        // Positive control: token minted at t=200 (BEFORE t=500 revocation) still verifies!
        let mut historical_state = base_state();
        historical_state.authority.roles.roles.push(role_v1.clone());
        historical_state
            .authority
            .roles
            .assignments
            .push(assign_revoked);
        historical_state
            .participants
            .push(make_token_participant(200, 300, stale_role_proof.clone()));
        historical_state.normalize();
        historical_state.verify(&params()).unwrap();

        // 2) Role deleted at t=500 -> token minted at t=600 with stale proof MUST fail.
        let role_deleted = AuthorizedRole::new(
            Role {
                deleted: true,
                generation: 2,
                signed_at: at(500),
                ..role_v1.role.clone()
            },
            &owner(),
        );
        let mut deleted_role_state = base_state();
        deleted_role_state.authority.roles.roles.push(role_deleted);
        deleted_role_state
            .participants
            .push(make_token_participant(600, 700, stale_role_proof.clone()));
        deleted_role_state.normalize();
        assert!(
            deleted_role_state.verify(&params()).is_err(),
            "deleted role manager must not mint tokens at t=600"
        );

        // 3) Admin revoked at t=500 -> token minted at t=600 with stale admin proof MUST fail.
        let admin_grant = AuthorizedAdmin::new(
            Admin {
                member_id: mgr.member_id(),
                generation: 1,
                signed_at: at(100),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner(),
        );
        let admin_rev = AuthorizedAdminRevocation::new_at_with_appointment(
            mgr.member_id(),
            2,
            at(500),
            Some(at(100)),
            &owner(),
        );
        let stale_admin_proof = AuthorityProof {
            admin: Some(admin_grant),
            grant: None,
        };
        let mut revoked_admin_state = base_state();
        revoked_admin_state.authority.roles.roles.push(role_v1.clone());
        revoked_admin_state.authority.admins.revoked.push(admin_rev);
        revoked_admin_state
            .participants
            .push(make_token_participant(600, 700, stale_admin_proof));
        revoked_admin_state.normalize();
        assert!(
            revoked_admin_state.verify(&params()).is_err(),
            "revoked admin must not mint tokens at t=600"
        );

        // 4) Manager key deactivated at t=500 -> token minted at t=600 MUST fail.
        let mut deact_state = base_state();
        deact_state.authority.roles.roles.push(role_v1);
        deact_state.authority.roles.assignments.push(assign_v1);
        deact_state
            .authority
            .ownership
            .deactivations
            .push(AuthorizedKeyDeactivation::new(
                KeyDeactivationV1 {
                    member: mgr.member_id(),
                    key: mgr.verifying_key(),
                    generation: 1,
                    deactivated_at: at(500),
                },
                &owner(),
            ));
        deact_state
            .participants
            .push(make_token_participant(600, 700, stale_role_proof));
        deact_state.normalize();
        assert!(
            deact_state.verify(&params()).is_err(),
            "deactivated manager key must not mint tokens at t=600"
        );
    }

    #[test]
    fn merge_bans_and_revocations_are_strictly_commutative_and_associative() {
        // #13 High: equal BanId bans/revocations with differing fields or randomized
        // ML-DSA-65 signatures must merge commutatively and associatively.
        use fora_core::board_state::ban::{
            AuthorizedBanRevocation, AuthorizedUserBan, BanRevocationV1, UserBan,
        };

        let admin_a = ForaSigningKey::from_bytes(&[70u8; 32]);
        let admin_b = ForaSigningKey::from_bytes(&[71u8; 32]);
        let target = member_id();
        let ban_payload = UserBan {
            owner_member_id: owner_id(),
            banned_at: at(300),
            banned_user: target,
            expires_at: None,
            target_member: None,
            invite_chain: Vec::new(),
            banned_ghostkey_fingerprint: None,
            banned_viso_pk: None,
        };
        let ban_1 = AuthorizedUserBan::new(ban_payload.clone(), admin_a.member_id(), &admin_a);
        let ban_2 = AuthorizedUserBan::new(ban_payload.clone(), admin_b.member_id(), &admin_b);
        let ban_3 = AuthorizedUserBan::new(ban_payload, owner_id(), &owner());
        assert_eq!(ban_1.id(), ban_2.id());
        assert_ne!(ban_1, ban_2);

        let rev_1 = AuthorizedBanRevocation::new(
            BanRevocationV1 {
                ban_id: ban_1.id(),
                banned_user: target,
                revoked_at: at(400),
            },
            &admin_a,
        );
        let rev_2 = AuthorizedBanRevocation::new(
            BanRevocationV1 {
                ban_id: ban_1.id(),
                banned_user: target,
                revoked_at: at(450),
            },
            &admin_b,
        );
        let rev_3 = AuthorizedBanRevocation::new(
            BanRevocationV1 {
                ban_id: ban_1.id(),
                banned_user: target,
                revoked_at: at(400),
            },
            &owner(),
        );

        let auth_1 = TopicAuthorityV1 {
            bans: BansV1(vec![ban_1]),
            ban_revocations: BanRevocationsV1 {
                revocations: vec![rev_1],
            },
            ..Default::default()
        };
        let auth_2 = TopicAuthorityV1 {
            bans: BansV1(vec![ban_2]),
            ban_revocations: BanRevocationsV1 {
                revocations: vec![rev_2],
            },
            ..Default::default()
        };
        let auth_3 = TopicAuthorityV1 {
            bans: BansV1(vec![ban_3]),
            ban_revocations: BanRevocationsV1 {
                revocations: vec![rev_3],
            },
            ..Default::default()
        };

        let ab = auth_1.merged_with(&auth_2);
        let ba = auth_2.merged_with(&auth_1);
        assert_eq!(ab, ba, "merge_bans/merge_revocations must be commutative");
        assert_eq!(value_hash(&ab), value_hash(&ba));

        let ab_c = ab.merged_with(&auth_3);
        let a_bc = auth_1.merged_with(&auth_2.merged_with(&auth_3));
        assert_eq!(
            ab_c, a_bc,
            "merge_bans/merge_revocations must be associative"
        );
        assert_eq!(value_hash(&ab_c), value_hash(&a_bc));
    }

    #[test]
    fn concurrent_part0_seal_and_purge_converge_via_delta() {
        // #14 High: Peer A seals part 0 while unsealed Peer B concurrently purges a post.
        // Peer A's delta must send all sealed posts so Peer B does not fail with
        // "posts_seal digest mismatch", and both peers must converge identically.
        let mut peer_a = base_state();
        let p1 = post(&member(), "secret post", 500, 1);
        let p1_id = p1.id();
        peer_a
            .apply_delta_incremental(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![p1],
                    ..Default::default()
                },
            )
            .unwrap();
        let mut peer_b = peer_a.clone();

        // Peer A seals part 0 posts.
        let seal = AuthorizedTopicPageSealV1::new(
            peer_a.build_posts_seal(&params(), 1_000).unwrap(),
            &owner(),
            None,
        );
        peer_a
            .apply_delta_incremental(
                &params(),
                &TopicDeltaV1 {
                    posts_seal: Some(seal),
                    ..Default::default()
                },
            )
            .unwrap();

        // Concurrently, unsealed Peer B purges p1 (turning it into canonical_erased).
        let purge = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Purge,
                target: p1_id,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 900,
                signer: owner_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        );
        peer_b
            .apply_delta_incremental(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![purge],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(peer_b.posts[&p1_id].is_canonical_erased(p1_id));

        // Bidirectional delta sync must succeed without digest mismatch and converge!
        let delta_a_to_b = peer_a.delta(&peer_b.summarize()).expect("seal delta");
        peer_b
            .apply_delta_incremental(&params(), &delta_a_to_b)
            .expect("peer_b must apply sealed posts delta cleanly");
        let delta_b_to_a = peer_b.delta(&peer_a.summarize()).expect("purge delta");
        peer_a
            .apply_delta_incremental(&params(), &delta_b_to_a)
            .expect("peer_a must apply purge delta cleanly");

        peer_a.verify(&params()).unwrap();
        peer_b.verify(&params()).unwrap();
        assert_eq!(peer_a, peer_b);
        assert!(peer_a.posts[&p1_id].is_erased());
        assert!(peer_a.delta(&peer_b.summarize()).is_none());
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
    }

    #[test]
    fn read_only_policy_blocks_non_admin_topic_creation() {
        // #40 Medium: enforce policy.read_only in TopicStateV1::verify_header_author.
        use fora_core::board_state::admin::{Admin, AuthorizedAdmin};

        let ro_policy = TopicPolicyV1 {
            read_only: true,
            updated_at: 500,
            ..Default::default()
        };

        // 1) Regular member creating a topic at t=600 (>= updated_at 500) -> rejected.
        let mut member_topic = base_state();
        member_topic.authority.policy = Some(AuthorizedTopicPolicyV1::new(ro_policy.clone(), &owner()));
        member_topic.header = Some(AuthorizedTopicHeaderV1::new(
            TopicHeaderV1 {
                topic_id: [7u8; 32],
                author: member_id(),
                author_key: member().verifying_key(),
                section: None,
                section_chain: Vec::new(),
                title: SealedBytes::public(b"Member Topic".to_vec()),
                body: SealedBytes::public(b"Body".to_vec()),
                images: Vec::new(),
                auto_moderated: false,
                initial_post_pow_bits: 0,
                post_pow_nonce: None,
                created_at: 600,
                nonce: [2u8; 16],
            },
            &member(),
        ));
        let err = member_topic
            .verify(&params())
            .expect_err("non-admin member must not create topic on read-only board");
        assert!(err.contains("read-only"), "unexpected error: {err}");

        // 2) Admin creating a topic at t=600 on read-only board -> allowed.
        let mut admin_topic = member_topic.clone();
        admin_topic.authority.admins.admins.push(AuthorizedAdmin::new(
            Admin {
                member_id: member_id(),
                generation: 1,
                signed_at: at(100),
                appointed_at: None,
                can_edit_news: false,
            },
            &owner(),
        ));
        admin_topic.verify(&params()).unwrap();

        // 3) Regular member topic created BEFORE policy.updated_at (t=400 < 500) -> allowed.
        let mut historical = member_topic;
        historical.header = Some(AuthorizedTopicHeaderV1::new(
            TopicHeaderV1 {
                topic_id: [7u8; 32],
                author: member_id(),
                author_key: member().verifying_key(),
                section: None,
                section_chain: Vec::new(),
                title: SealedBytes::public(b"Historical Topic".to_vec()),
                body: SealedBytes::public(b"Body".to_vec()),
                images: Vec::new(),
                auto_moderated: false,
                initial_post_pow_bits: 0,
                post_pow_nonce: None,
                created_at: 400,
                nonce: [3u8; 16],
            },
            &member(),
        ));
        historical.verify(&params()).unwrap();
    }

    #[test]
    fn incremental_purge_rechecks_close_proof_and_pre_cap_verifies_participants_and_trust() {
        // #68 Low:
        // (1) Purge shifting deterministic_closed_at() must re-verify close_proof authority.
        use fora_core::board_state::ban::{AuthorizedUserBan, UserBan};
        use fora_core::board_state::member::{AuthorizedMember, Member};

        let mut state = base_state();
        // Member was banned from t=150 until t=500 (expires_at = 500).
        state.authority.bans.0.push(AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id(),
                banned_at: at(150),
                banned_user: member_id(),
                expires_at: Some(at(500)),
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: None,
                banned_viso_pk: None,
            },
            owner_id(),
            &owner(),
        ));
        // Add DEFAULT_TOPIC_PAGE_SIZE posts so part 0 is at capacity:
        // earlier posts at t=200 (by owner), last post at t=800 (by owner).
        let mut last_post_id = MessageId::from_bytes([0u8; 32]);
        for i in 0..DEFAULT_TOPIC_PAGE_SIZE {
            let ts = if i + 1 == DEFAULT_TOPIC_PAGE_SIZE {
                800
            } else {
                200
            };
            let entry = post(&owner(), "msg", ts, i as u8);
            last_post_id = entry.id();
            state.posts.insert(entry.id(), entry);
        }
        // Member (not banned at t=800) signs close_proof.
        let close_proof = AuthorizedTopicCloseV1::new(
            TopicCloseV1 {
                topic_id: params().topic_id,
                part: 0,
                next_part: 1,
                signer: member_id(),
            },
            &member(),
        );
        state.generation.close_proof = Some(close_proof);
        state.normalize();
        state.verify(&params()).unwrap();
        assert_eq!(state.deterministic_closed_at(), 800);

        // Purging the t=800 post shifts deterministic_closed_at() back to 200,
        // when `member` WAS banned! Incremental apply must reject this!
        let purge = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Purge,
                target: last_post_id,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 900,
                signer: owner_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        );
        assert!(
            state
                .clone()
                .apply_delta_incremental(
                    &params(),
                    &TopicDeltaV1 {
                        actions: vec![purge],
                        ..Default::default()
                    },
                )
                .is_err(),
            "purge shifting deterministic_closed_at into closer's ban window must fail"
        );

        // (2) Forged participant (losing tie-break against existing participant) must be
        // rejected before enforce_caps/normalize drops it.
        let forged_member_body = Member {
            owner_member_id: owner_id(),
            invited_by: owner_id(),
            member_vk: member().verifying_key(),
            join_proof: None,
            open_join: None,
        };
        let forged_member = AuthorizedMember::with_signature(
            forged_member_body.clone(),
            member().sign_cbor(fora_core::crypto::SIGNING_DOMAIN_BOARD, &forged_member_body), // WRONG signer
        );
        let forged_participant = AuthorizedParticipantV1::new(
            ParticipantRecordV1 {
                member_id: member_id(),
                member_vk: member().verifying_key(),
                certificate: ParticipantCertificateV1 {
                    member: forged_member,
                    chain: Vec::new(),
                    token: None,
                    join_proof: None,
                    board_config: None,
                    grandfathered_proof: None,
                },
                joined_at: 999_999, // loses tie-break against existing joined_at=10
            },
            &member(),
        );
        assert!(
            base_state()
                .apply_delta_incremental(
                    &params(),
                    &TopicDeltaV1 {
                        participants: vec![forged_participant],
                        ..Default::default()
                    },
                )
                .is_err(),
            "forged losing-tiebreak participant must be rejected"
        );

        // (3) Forged trust targeting a non-participant must be rejected before enforce_caps trims it.
        let stranger = ForaSigningKey::from_bytes(&[77u8; 32]);
        let forged_trust = AuthorizedTrustV1::new(
            TrustV1 {
                member_id: stranger.member_id(),
                trusted: true,
                generation: 1,
                signed_by: owner_id(),
                created_at: 100,
            },
            &stranger, // forged signature!
            None,
        );
        assert!(
            base_state()
                .apply_delta_incremental(
                    &params(),
                    &TopicDeltaV1 {
                        trust: vec![forged_trust],
                        ..Default::default()
                    },
                )
                .is_err(),
            "forged trust targeting non-participant must be rejected before enforce_caps"
        );
    }

    #[test]
    fn merge_post_entry_is_commutative_on_differing_signatures() {
        // #70 Low: duplicate non-erased posts with differing ML-DSA-65 signatures
        // must merge deterministically regardless of arrival order.
        let body = TopicPostV1 {
            author: member_id(),
            parent: None,
            content: SealedBytes::public(b"same post".to_vec()),
            images: Vec::new(),
            post_pow_nonce: None,
            created_at: 500,
            nonce: [0x70u8; 16],
        };
        let p1 = AuthorizedTopicPostV1::new(body.clone(), &member());
        let p2 = AuthorizedTopicPostV1::new(body, &owner());
        assert_eq!(p1.id(), p2.id());
        assert_ne!(p1.signature, p2.signature);

        let mut left = BTreeMap::new();
        merge_post_entry(&mut left, &p1);
        merge_post_entry(&mut left, &p2);

        let mut right = BTreeMap::new();
        merge_post_entry(&mut right, &p2);
        merge_post_entry(&mut right, &p1);

        assert_eq!(left, right, "merge_post_entry must be commutative");
    }

    #[test]
    fn max_length_reply_chain_is_not_flagged_as_cycle() {
        let mut posts = BTreeMap::new();
        let mut parent = None;
        let mut last_id = MessageId::from_bytes([0u8; 32]);
        for i in 0..MAX_POSTS {
            let mut nonce = [0u8; 16];
            nonce[..4].copy_from_slice(&(i as u32).to_le_bytes());
            let post = AuthorizedTopicPostV1::new(
                TopicPostV1 {
                    author: owner_id(),
                    parent,
                    content: SealedBytes::public(format!("post {i}").into_bytes()),
                    images: Vec::new(),
                    post_pow_nonce: None,
                    created_at: 100 + i as i64,
                    nonce,
                },
                &owner(),
            );
            last_id = post.id();
            parent = Some(last_id);
            posts.insert(last_id, post);
        }
        assert!(
            !post_cycle(&posts, last_id),
            "valid {MAX_POSTS}-post linear reply chain must not be rejected as a cycle"
        );
    }

    #[test]
    fn expired_ghostkey_ban_does_not_permanently_block_alt_identity() {
        let fp = [0xABu8; 8];
        let alt_member = other().member_id();
        let mut authority = TopicAuthorityV1::default();
        authority.bans.0.push(AuthorizedUserBan::new(
            UserBan {
                owner_member_id: owner_id(),
                banned_at: at(100),
                banned_user: member_id(),
                expires_at: Some(at(500)),
                target_member: None,
                invite_chain: Vec::new(),
                banned_ghostkey_fingerprint: Some(fp),
                banned_viso_pk: None,
            },
            owner_id(),
            &owner(),
        ));
        // Before expiry: alt is blocked.
        assert!(is_ghostkey_banned(&authority, &fp, alt_member, 300));
        // At/after expiry: expired ban must NOT permanently block alt.
        assert!(!is_ghostkey_banned(&authority, &fp, alt_member, 500));
        assert!(!is_ghostkey_banned(&authority, &fp, alt_member, 900));
    }

    #[test]
    fn unsealed_close_and_concurrent_post_converge_via_apply_delta() {
        let mut base = base_state();
        for i in 0..DEFAULT_TOPIC_PAGE_SIZE {
            let mut nonce = [0u8; 16];
            nonce[..4].copy_from_slice(&(i as u32).to_le_bytes());
            let post = AuthorizedTopicPostV1::new(
                TopicPostV1 {
                    author: owner_id(),
                    parent: None,
                    content: SealedBytes::public(format!("seed {i}").into_bytes()),
                    images: Vec::new(),
                    post_pow_nonce: None,
                    created_at: 200 + i as i64,
                    nonce,
                },
                &owner(),
            );
            base.posts.insert(post.id(), post);
        }
        base.normalize();
        base.verify(&params()).unwrap();

        let close_proof = AuthorizedTopicCloseV1::new(
            TopicCloseV1 {
                topic_id: params().topic_id,
                part: 0,
                next_part: 1,
                signer: owner_id(),
            },
            &owner(),
        );
        let close_delta = TopicDeltaV1 {
            generation: Some(TopicGenerationV1 {
                part: 0,
                closed_at: Some(base.deterministic_closed_at()),
                next_part: Some(1),
                previous_hash: None,
                close_proof: Some(close_proof),
            }),
            ..Default::default()
        };
        let concurrent_post = AuthorizedTopicPostV1::new(
            TopicPostV1 {
                author: owner_id(),
                parent: None,
                content: SealedBytes::public(b"concurrent post".to_vec()),
                images: Vec::new(),
                post_pow_nonce: None,
                created_at: 9_000,
                nonce: [0xEEu8; 16],
            },
            &owner(),
        );
        let post_delta = TopicDeltaV1 {
            posts: vec![concurrent_post],
            ..Default::default()
        };

        let mut peer_a = base.clone();
        peer_a.apply_delta(&params(), &close_delta).unwrap();
        peer_a.apply_delta(&params(), &post_delta).unwrap();
        peer_a.verify(&params()).unwrap();

        let mut peer_b = base;
        peer_b.apply_delta(&params(), &post_delta).unwrap();
        peer_b.apply_delta(&params(), &close_delta).unwrap();
        peer_b.verify(&params()).unwrap();

        assert_eq!(peer_a, peer_b, "unsealed close + concurrent post must converge identically");
        assert_eq!(peer_a.generation.closed_at, Some(9_000));
    }

    #[test]
    fn author_edit_flood_cannot_evict_moderator_actions_and_backdated_actions_rejected() {
        // #1: Author self-edits cannot evict moderator Delete/Hide/Close via cap or i64::MAX timestamp.
        let mut state = base_state();
        let p = post(&member(), "reply", 100, 1);
        let p_id = p.id();
        state.posts.insert(p_id, p);

        // Backdated action (created_at < post.created_at) is rejected.
        let backdated = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Edit,
                target: p_id,
                payload: SealedBytes::public(b"backdated".to_vec()),
                generation: 1,
                created_at: 50,
                signer: member_id(),
                replaces_images: false,
            },
            &member(),
            None,
        );
        assert!(state
            .clone()
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![backdated],
                    ..Default::default()
                }
            )
            .is_err());

        // Owner/moderator Delete + Close actions.
        let mod_delete = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Delete,
                target: p_id,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 200,
                signer: owner_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        );
        let mod_close = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Close,
                target: state.header.as_ref().unwrap().header.id(),
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: 200,
                signer: owner_id(),
                replaces_images: false,
            },
            &owner(),
            None,
        );
        state.actions.push(mod_delete.clone());
        state.actions.push(mod_close.clone());

        // Author floods MAX_ACTIONS + 10 self-edits with created_at = i64::MAX.
        for g in 1..=(MAX_ACTIONS as u64 + 10) {
            state.actions.push(AuthorizedTopicActionV1::new(
                TopicActionV1 {
                    kind: TopicActionKind::Edit,
                    target: p_id,
                    payload: SealedBytes::public(format!("spam {g}").into_bytes()),
                    generation: g,
                    created_at: i64::MAX,
                    signer: member_id(),
                    replaces_images: false,
                },
                &member(),
                None,
            ));
        }
        state.enforce_caps();
        assert!(state.actions.len() <= MAX_ACTIONS);
        assert!(state.is_deleted(p_id), "moderator Delete must survive author Edit flood");
        assert!(state.is_closed(), "moderator Close must survive author Edit flood");
        // Per-bucket cap keeps at most 16 edits for the single target.
        let edits = state
            .actions
            .iter()
            .filter(|a| a.action.target == p_id && a.action.kind == TopicActionKind::Edit)
            .count();
        assert!(edits <= 16);
    }

    #[test]
    fn headerless_topic_and_page_reject_non_empty_authority_and_generation() {
        // #5: Headerless state cannot smuggle non-empty authority or generation links/closes.
        let topic = TopicStateV1 {
            authority: authority(),
            ..Default::default()
        };
        assert!(topic.verify(&params()).is_err());

        let mut topic_gen = TopicStateV1::default();
        topic_gen.generation.closed_at = Some(100);
        assert!(topic_gen.verify(&params()).is_err());

        let page_params = TopicParamsV1::new(owner().key_set_id(), [7u8; 32], 1);
        let page = crate::TopicPageStateV1 {
            authority: authority(),
            ..Default::default()
        };
        assert!(page.verify(&page_params).is_err());

        let mut page_gen = crate::TopicPageStateV1::default();
        page_gen.generation.previous_hash = Some([1u8; 32]);
        assert!(page_gen.verify(&page_params).is_err());
    }

    #[test]
    fn move_requires_signed_snapshot_for_role_mod_and_preserves_historical_posts() {
        // #6: Role moderator cannot forge raw SectionSnapshotV1 in Move, and moving to
        // a no-images / role-restricted section does not retroactively break earlier posts.
        use fora_core::board_state::roles::{
            AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment, RoleId,
        };

        let sec_a = MessageId::from_bytes([0xA1; 32]);
        let sec_b = MessageId::from_bytes([0xB2; 32]);
        let mod_role_id: RoleId = [0x33; 16];
        let vip_role_id: RoleId = [0x44; 16];

        let snap_a = SectionSnapshotV1 {
            section: sec_a,
            parent: None,
            chain: vec![sec_a],
            allowed_roles: Vec::new(),
            sealed_name: None,
            hidden: false,
            images_allowed: true,
            auto_moderated_topics: None,
            generation: 1,
            signed_at: 10,
        };
        let snap_b = SectionSnapshotV1 {
            section: sec_b,
            parent: None,
            chain: vec![sec_b],
            allowed_roles: vec![vip_role_id],
            sealed_name: None,
            hidden: false,
            images_allowed: false,
            auto_moderated_topics: None,
            generation: 1,
            signed_at: 50,
        };

        let mut state = base_state();
        state.header = Some(header(&owner(), Some(sec_a)));
        state.section = Some(AuthorizedSectionSnapshotV1::new(snap_a, &owner(), None));
        let mod_role = AuthorizedRole::new(
            Role {
                id: mod_role_id,
                name: "Mover".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: false,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: true,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: at(10),
            },
            &owner(),
        );
        let mod_assign = AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id: mod_role_id,
                member_id: member_id(),
                generation: 1,
                revoked: false,
                signed_at: at(10),
            },
            &owner(),
        );
        state.authority.roles.roles.push(mod_role);
        state.authority.roles.assignments.push(mod_assign);

        // Regular member posts in Section A at t=100 (allowed before move).
        let early_post = post(&member(), "before move", 100, 1);
        state.posts.insert(early_post.id(), early_post);
        state.normalize();
        state.verify(&params()).unwrap();

        let hdr_id = state.header.as_ref().unwrap().header.id();
        // 1) Role moderator trying to Move with UNSIGNED SectionSnapshotV1 -> rejected!
        let unsigned_move = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Move,
                target: hdr_id,
                payload: SealedBytes::public(encode(&snap_b).unwrap()),
                generation: 1,
                created_at: 200,
                signer: member_id(),
                replaces_images: false,
            },
            &member(),
            None,
        );
        assert!(state
            .clone()
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![unsigned_move],
                    ..Default::default()
                }
            )
            .is_err());

        // 2) Role moderator moving with OWNER-SIGNED AuthorizedSectionSnapshotV1 -> accepted!
        let signed_snap_b = AuthorizedSectionSnapshotV1::new(snap_b, &owner(), None);
        let signed_move = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Move,
                target: hdr_id,
                payload: SealedBytes::public(encode(&signed_snap_b).unwrap()),
                generation: 1,
                created_at: 200,
                signer: member_id(),
                replaces_images: false,
            },
            &member(),
            None,
        );
        state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![signed_move],
                    ..Default::default()
                },
            )
            .unwrap();
        // Historical post at t=100 stays valid even though Section B restricts to vip_role_id!
        state.verify(&params()).unwrap();

        // 3) New post by `member` at t=300 (AFTER move into VIP-only Section B) -> rejected!
        let late_post = post(&member(), "after move", 300, 2);
        assert!(state
            .clone()
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    posts: vec![late_post],
                    ..Default::default()
                }
            )
            .is_err());
    }

    #[test]
    fn build_board_view_merges_higher_generation_role_revocation_from_member_proofs() {
        // #2: Higher-generation revoked assignment in member_proofs must override stale
        // lower-generation active assignment in authority.roles.
        use fora_core::board_state::authority::{AuthorityTreeV1, MemberStatusV1};
        use fora_core::board_state::roles::{
            AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment, RoleId,
        };

        let role_id: RoleId = [0x55; 16];
        let role = AuthorizedRole::new(
            Role {
                id: role_id,
                name: "Mod".to_string(),
                generation: 1,
                can_manage_access: false,
                can_distribute_keys: false,
                can_edit_posts: false,
                can_delete_posts: true,
                can_close_posts: false,
                can_pin_posts: false,
                can_move_posts: false,
                can_manage_trash: false,
                can_attach_images: false,
                can_retire_images: false,
                scope: Vec::new(),
                deleted: false,
                signed_at: at(10),
            },
            &owner(),
        );
        let stale_assign = AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id,
                member_id: member_id(),
                generation: 1,
                revoked: false,
                signed_at: at(10),
            },
            &owner(),
        );
        let revoked_assign = AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id,
                member_id: member_id(),
                generation: 2,
                revoked: true,
                signed_at: at(50),
            },
            &owner(),
        );

        let status = MemberStatusV1 {
            member: participant(&member(), 1).record.certificate.member,
            member_info: None,
            roles: vec![role.clone()],
            assignments: vec![revoked_assign],
            bans: Vec::new(),
            revocations: Vec::new(),
            suspensions: Vec::new(),
        };
        let tree = AuthorityTreeV1::new(vec![status]);
        let mut raw_root = tree.root(100);
        raw_root.content_hash = tree.content_hash();
        let root = fora_core::board_state::authority::AuthorizedAuthorityRootV1::new(
            raw_root,
            &owner(),
        );
        let proof = tree.proof(member_id()).unwrap();

        let mut state = base_state();
        state.authority.roles.roles.push(role);
        state.authority.roles.assignments.push(stale_assign);
        state.authority.root = Some(root);
        state.authority.member_proofs = vec![proof];

        let view = state.board_view(&params());
        assert_eq!(view.roles.assignments.len(), 1);
        assert!(view.roles.assignments[0].assignment.revoked);
        assert_eq!(view.roles.assignments[0].assignment.generation, 2);
    }
}

mod edit_history_and_image_edit_tests {
    use super::tests::*;
    use super::*;
    use fora_core::board_state::configuration::{
        AuthorizedConfigurationV1, Configuration, EditHistoryPolicy,
    };
    use fora_core::board_state::images::{ImageAlign, ImagePlacement, ImageRef};
    use fora_core::board_state::rate_limit::system_time_from_ms;

    fn sample_image(tag: u8) -> ImageRef {
        ImageRef {
            instance: [tag; 32],
            sha256: [tag.wrapping_add(1); 32],
            mime: "image/png".to_string(),
            width: 320,
            height: 240,
            bytes: 12_345,
            alt: format!("img-{tag}"),
            display: 100,
            sealed: false,
            animated: false,
            nsfw: false,
            thumb: None,
            placement: ImagePlacement::After,
            align: ImageAlign::Center,
        }
    }

    fn cfg_with_edit_policy(
        version: u32,
        updated_at_ms: i64,
        policy: EditHistoryPolicy,
    ) -> AuthorizedConfigurationV1 {
        let cfg = Configuration {
            owner_member_id: owner_id(),
            configuration_version: version,
            updated_at: system_time_from_ms(updated_at_ms),
            edit_history_policy: policy,
            ..Default::default()
        };
        AuthorizedConfigurationV1::new(cfg, &owner())
    }

    fn post_edit_action(
        signer_sk: &ForaSigningKey,
        target: MessageId,
        text: &str,
        images: Option<Vec<ImageRef>>,
        generation: u64,
        created_at: i64,
    ) -> AuthorizedTopicActionV1 {
        let replaces_images = images.is_some();
        let edit = PostEditV1 {
            content: SealedBytes::public(text.as_bytes().to_vec()),
            images,
        };
        AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Edit,
                target,
                payload: SealedBytes::public(encode(&edit).unwrap()),
                generation,
                created_at,
                signer: MemberId::from(&signer_sk.verifying_key()),
                replaces_images,
            },
            signer_sk,
            None,
        )
    }

    fn header_edit_action(
        signer_sk: &ForaSigningKey,
        target: MessageId,
        title: &str,
        body: &str,
        images: Option<Vec<ImageRef>>,
        generation: u64,
        created_at: i64,
    ) -> AuthorizedTopicActionV1 {
        let replaces_images = images.is_some();
        let edit = TopicEditV1 {
            title: SealedBytes::public(title.as_bytes().to_vec()),
            body: SealedBytes::public(body.as_bytes().to_vec()),
            images,
        };
        AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Edit,
                target,
                payload: SealedBytes::public(encode(&edit).unwrap()),
                generation,
                created_at,
                signer: MemberId::from(&signer_sk.verifying_key()),
                replaces_images,
            },
            signer_sk,
            None,
        )
    }

    #[test]
    fn purged_on_network_erases_history_and_handles_images() {
        let mut state = base_state();
        state.authority.policy = None;
        state.authority.source_configuration = Some(cfg_with_edit_policy(
            1,
            10,
            EditHistoryPolicy::Visible,
        ));
        state.participants.push(participant(&member(), 5));

        let img1 = sample_image(1);
        let img2 = sample_image(2);
        let mut p_raw = TopicPostV1 {
            author: member_id(),
            parent: None,
            content: SealedBytes::public(b"secret original draft".to_vec()),
            images: vec![img1.clone()],
            post_pow_nonce: None,
            created_at: 20,
            nonce: [7u8; 16],
        };
        let p = AuthorizedTopicPostV1::new(p_raw.clone(), &member());
        let p_id = p.id();
        p_raw.nonce = [8u8; 16];
        let p_text_only = AuthorizedTopicPostV1::new(p_raw, &member());
        let p_text_only_id = p_text_only.id();

        state.posts.insert(p_id, p);
        state.posts.insert(p_text_only_id, p_text_only);
        state.normalize();
        state.verify(&params()).unwrap();

        let header_id = state.header.as_ref().unwrap().header.id();

        // Two edits on header, two edits on p (second replaces images with [img2]),
        // and one text-only edit on p_text_only (keeps img1).
        let h_e1 = header_edit_action(&owner(), header_id, "draft title", "draft body", None, 1, 30);
        let h_e2 = header_edit_action(&owner(), header_id, "final title", "final body", None, 2, 40);
        let p_e1 = post_edit_action(&member(), p_id, "intermediate draft", None, 1, 30);
        let p_e2 = post_edit_action(
            &member(),
            p_id,
            "final text",
            Some(vec![img2.clone()]),
            2,
            40,
        );
        let p2_e1 = post_edit_action(&member(), p_text_only_id, "fixed typo", None, 1, 35);

        state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![h_e1.clone(), h_e2.clone(), p_e1.clone(), p_e2.clone(), p2_e1.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.actions.len(), 5);

        // Now owner switches board to PurgedOnNetwork and propagates config.
        let mut purge_auth = state.authority.clone();
        purge_auth.source_configuration = Some(cfg_with_edit_policy(
            2,
            50,
            EditHistoryPolicy::PurgedOnNetwork,
        ));
        state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    authority: Some(purge_auth),
                    ..Default::default()
                },
            )
            .unwrap();

        // Original header/post bytes and superseded edits must be gone from state.
        assert_eq!(
            state.header.as_ref().unwrap().header.title,
            SealedBytes::public(Vec::new())
        );
        assert_eq!(
            state.header.as_ref().unwrap().header.body,
            SealedBytes::public(Vec::new())
        );
        assert_eq!(
            state.posts.get(&p_id).unwrap().post.content,
            SealedBytes::public(Vec::new())
        );
        assert_eq!(
            state.posts.get(&p_text_only_id).unwrap().post.content,
            SealedBytes::public(Vec::new())
        );
        assert!(!state.actions.iter().any(|a| a.id() == h_e1.id()));
        assert!(!state.actions.iter().any(|a| a.id() == p_e1.id()));
        // Verify latest edit payloads decode to the final text.
        let SealedBytes::Public { value: h_bytes } =
            &state.latest_action(header_id, TopicActionKind::Edit).unwrap().action.payload
        else {
            panic!("expected public header edit");
        };
        let h_decoded: TopicEditV1 = fora_core::cbor_de::decode_slice(h_bytes).unwrap();
        assert_eq!(h_decoded.title, SealedBytes::public(b"final title".to_vec()));
        assert_eq!(h_decoded.body, SealedBytes::public(b"final body".to_vec()));
        let SealedBytes::Public { value: p_bytes } =
            &state.latest_action(p_id, TopicActionKind::Edit).unwrap().action.payload
        else {
            panic!("expected public post edit");
        };
        let p_decoded: PostEditV1 = fora_core::cbor_de::decode_slice(p_bytes).unwrap();
        assert_eq!(p_decoded.content, SealedBytes::public(b"final text".to_vec()));
        assert_eq!(p_decoded.images, Some(vec![img2]));

        // Only the 3 latest Edit actions survive, keeping the "edited" indicator.
        assert_eq!(state.actions.len(), 3);
        assert_eq!(state.latest_action(header_id, TopicActionKind::Edit).unwrap().id(), h_e2.id());
        assert_eq!(state.latest_action(p_id, TopicActionKind::Edit).unwrap().id(), p_e2.id());
        assert_eq!(
            state.latest_action(p_text_only_id, TopicActionKind::Edit).unwrap().id(),
            p2_e1.id()
        );

        // Image-replacing edit cleared original img1 from post; text-only edit preserved img1!
        assert!(state.posts.get(&p_id).unwrap().post.images.is_empty());
        assert_eq!(state.posts.get(&p_text_only_id).unwrap().post.images, vec![img1]);
        assert!(state.header.as_ref().unwrap().edit_history_erased);
        assert_eq!(state.posts.get(&p_id).unwrap().edit_erased_id, Some(p_id));
    }

    #[test]
    fn switching_back_to_visible_preserves_witness_blocks_resurrection_and_rejects_forged_erasure() {
        let mut state = base_state();
        state.authority.policy = None;
        state.authority.source_configuration = Some(cfg_with_edit_policy(
            1,
            10,
            EditHistoryPolicy::PurgedOnNetwork,
        ));
        state.participants.push(participant(&member(), 5));
        let p = post(&member(), "initial secret", 20, 9);
        let p_id = p.id();
        state.posts.insert(p_id, p);
        state.normalize();
        state.verify(&params()).unwrap();

        let e1 = post_edit_action(&member(), p_id, "v1 secret", None, 1, 30);
        let e2 = post_edit_action(&member(), p_id, "v2 clean", None, 2, 40);
        state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![e1.clone(), e2.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.actions.len(), 1);
        assert_eq!(state.posts.get(&p_id).unwrap().purged_edits_below_gen, 2);

        // Owner later switches back to Visible.
        let mut vis_auth = state.authority.clone();
        vis_auth.source_configuration = Some(cfg_with_edit_policy(
            2,
            50,
            EditHistoryPolicy::Visible,
        ));
        state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    authority: Some(vis_auth),
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(state.authority.edit_purge_witness.is_some());
        state.verify(&params()).unwrap();

        // A stale peer sending old e1 cannot resurrect it!
        state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![e1.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.actions.len(), 1);

        // New edits after switching back to Visible ARE preserved!
        let e3 = post_edit_action(&member(), p_id, "v3 visible", None, 3, 60);
        let e4 = post_edit_action(&member(), p_id, "v4 visible", None, 4, 70);
        state
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    actions: vec![e3, e4],
                    ..Default::default()
                },
            )
            .unwrap();
        assert_eq!(state.actions.len(), 3); // e2 + e3 + e4

        // Forging edit_erased_id on a board that NEVER enabled PurgedOnNetwork is rejected!
        let mut forged = base_state();
        forged.authority.policy = None;
        forged.authority.source_configuration = Some(cfg_with_edit_policy(
            1,
            10,
            EditHistoryPolicy::Visible,
        ));
        forged.participants.push(participant(&member(), 5));
        let fp = post(&member(), "cannot forge", 20, 11);
        let fp_id = fp.id();
        forged.posts.insert(fp_id, fp);
        forged.actions.push(post_edit_action(&member(), fp_id, "edited", None, 1, 30));
        forged.normalize();
        forged.verify(&params()).unwrap();
        forged.posts.get_mut(&fp_id).unwrap().erase_edit_history(fp_id, false, 1);
        assert!(forged.verify(&params()).is_err());
    }

    #[test]
    fn purged_on_network_merge_is_commutative() {
        let mut base = base_state();
        base.authority.policy = None;
        base.authority.source_configuration = Some(cfg_with_edit_policy(
            1,
            10,
            EditHistoryPolicy::Visible,
        ));
        base.participants.push(participant(&member(), 5));
        let p = post(&member(), "original", 20, 12);
        let p_id = p.id();
        base.posts.insert(p_id, p);
        let e1 = post_edit_action(&member(), p_id, "edit 1", None, 1, 30);
        let e2 = post_edit_action(&member(), p_id, "edit 2", None, 2, 40);
        base.actions.push(e1);
        base.actions.push(e2);
        base.normalize();
        base.verify(&params()).unwrap();

        let peer_visible = base.clone();
        let mut peer_purged = base.clone();
        let mut purge_auth = peer_purged.authority.clone();
        purge_auth.source_configuration = Some(cfg_with_edit_policy(
            2,
            50,
            EditHistoryPolicy::PurgedOnNetwork,
        ));
        peer_purged
            .apply_delta(
                &params(),
                &TopicDeltaV1 {
                    authority: Some(purge_auth),
                    ..Default::default()
                },
            )
            .unwrap();

        let mut ab = peer_visible.clone();
        ab.merge(&params(), &peer_purged).unwrap();
        let mut ba = peer_purged.clone();
        ba.merge(&params(), &peer_visible).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.actions.len(), 1);
    }
}
