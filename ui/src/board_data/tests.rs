use super::*;
use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
use fora_core::board_state::identity::IdentityExport;
use fora_core::board_state::member::{AuthorizedMember, Member, MemberId};

fn gen_key() -> ForaSigningKey {
    let mut seed = [0u8; 32];
    rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
    ForaSigningKey::from_bytes(&seed)
}

fn empty_boards() -> Boards {
    Boards {
        map: HashMap::new(),
        current_board_key: None,
        profiles: Vec::new(),
        forgotten_profiles: std::collections::BTreeMap::new(),
        forgotten_hd_profiles: std::collections::BTreeMap::new(),
        archived_hd_profile_names: std::collections::BTreeMap::new(),
        removed: Vec::new(),
        removed_at: HashMap::new(),
        joined_at: HashMap::new(),
        board_order: Vec::new(),
        archived: Vec::new(),
        client_features: ClientFeatures::default(),
        migrated_boards: Vec::new(),
        blocked_image_hashes: Vec::new(),
        auto_renew_images: false,
        last_auto_renew_at: 0,
        owned_images: Vec::new(),
    }
}

/// The image index lives under its own delegate key, so the board map does
/// not carry its megabytes. A blob from before the split still loads and
/// keeps its entries for the migration.
#[test]
fn a_board_can_have_a_separate_owner_and_profile() {
    let owner_sk = gen_key();
    let profile = IdentityProfile::new("Shared profile".to_string(), gen_key());
    let profile_vk = profile.signing_key.verifying_key();
    let mut boards = empty_boards();
    let owner_vk = owner_sk.key_set_id();
    let key = boards.create_new_board_with_identity(
        owner_sk,
        profile,
        BoardIdentityMode::Same,
        "Shared board".to_string(),
        "Shared profile".to_string(),
        false,
    );
    assert_eq!(key, owner_vk);
    let board = boards.map.get(&key).expect("board inserted");
    assert!(board.owner_sk.is_some());
    assert_eq!(board.owner_key().key_set_id(), owner_vk);
    assert_eq!(board.self_sk.verifying_key(), profile_vk);
    assert!(board
        .board_state
        .members
        .members
        .iter()
        .any(|member| member.member.member_vk == profile_vk));
    assert!(board
        .board_state
        .admin
        .admins
        .iter()
        .any(|admin| admin.admin.member_id == MemberId::from(&profile_vk)));
    let parameters = ChatBoardParametersV1 { owner: owner_vk };
    board
        .board_state
        .verify(&board.board_state, &parameters)
        .expect("board state verifies");
}

/// Management records use the owner key when this client holds it, and the
/// profile key (as a named member) otherwise.
#[test]
fn management_signing_uses_the_key_that_holds_the_authority() {
    let owner_sk = gen_key();
    let profile_sk = gen_key();
    let member_sk = gen_key();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk.clone(),
        IdentityProfile::new("Owner profile".to_string(), profile_sk),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "Owner".to_string(),
        false,
    );

    let owner_view = boards.map.get(&key).unwrap().clone();
    let (signing_key, signer) = owner_view.management_signer();
    assert_eq!(signing_key.key_set_id(), owner_sk.key_set_id());
    assert_eq!(signer, None, "the owner signs without an authority proof");

    // A member only ever holds its own key.
    let mut member_view = owner_view;
    member_view.self_sk = member_sk.clone();
    member_view.owner_sk = None;
    let (signing_key, signer) = member_view.management_signer();
    assert_eq!(signing_key.key_set_id(), member_sk.key_set_id());
    assert_eq!(signer, Some(member_sk.member_id()));
}

/// The owner's profile is a member like any other: if the contract prunes
/// its record, the stored signed membership puts it back.
#[test]
fn a_split_owner_profile_can_republish_its_membership() {
    let owner_sk = gen_key();
    let profile_sk = gen_key();
    let profile_vk = profile_sk.verifying_key();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk,
        IdentityProfile::new("Profile".to_string(), profile_sk),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "Profile".to_string(),
        false,
    );
    let mut board = boards.map.get(&key).unwrap().clone();
    assert!(board.self_authorized_member.is_some());

    // The contract pruned the profile because it had no recent messages.
    board.board_state.members.members.clear();
    let (members, profile_info) = crate::util::messaging::self_membership_delta(&board)
        .expect("the stored record is republished");

    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &ChatBoardParametersV1 { owner: key },
            &Some(fora_core::board_state::ChatBoardStateV1Delta {
                members: Some(members),
                member_info: Some(vec![profile_info]),
                ..Default::default()
            }),
        )
        .expect("the republished membership verifies");
    assert!(board
        .board_state
        .members
        .members
        .iter()
        .any(|member| member.member.member_vk == profile_vk));
}

/// The owner key, not the visible profile, signs an admin revocation.
#[test]
fn a_split_owner_can_revoke_an_admin() {
    use fora_core::board_state::admin::{AdminsDelta, AuthorizedAdminRevocation};

    let owner_sk = gen_key();
    let profile_sk = gen_key();
    let profile_id = profile_sk.member_id();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk,
        IdentityProfile::new("Profile".to_string(), profile_sk),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "Profile".to_string(),
        false,
    );
    let board = boards.map.get_mut(&key).unwrap();
    assert!(board.is_current_owner());
    assert!(board
        .board_state
        .admin
        .admins
        .iter()
        .any(|admin| admin.admin.id() == profile_id));

    let generation = board.board_state.admin.next_generation(&profile_id);
    let revocation =
        AuthorizedAdminRevocation::new(profile_id, generation, board.owner_key());
    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &ChatBoardParametersV1 { owner: key },
            &Some(fora_core::board_state::ChatBoardStateV1Delta {
                admin: Some(AdminsDelta::revocation(vec![revocation])),
                ..Default::default()
            }),
        )
        .expect("the owner revocation verifies");

    assert!(board.board_state.admin.admins.is_empty());
    assert!(board.board_state.admin.is_revoked(&profile_id));
}

/// A handover to this client's own profile must make the profile the
/// owner even though `owner_sk` still holds the old owner key.
#[test]
fn a_handover_to_the_own_profile_makes_the_profile_the_owner() {
    use fora_core::board_state::ownership::{
        AuthorizedOwnerTransfer, OutgoingOwnerAction, OwnerTransferV1, OwnershipDelta,
    };

    let owner_sk = gen_key();
    let profile_sk = gen_key();
    let profile_vk = profile_sk.verifying_key();
    let profile_key_id = profile_sk.key_set_id();
    let profile_id = profile_sk.member_id();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk.clone(),
        IdentityProfile::new("Profile".to_string(), profile_sk),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "Profile".to_string(),
        false,
    );
    let board = boards.map.get_mut(&key).unwrap();
    let params = ChatBoardParametersV1 { owner: key };
    let now = get_current_system_time();
    let transfer = AuthorizedOwnerTransfer::new(
        OwnerTransferV1 {
            from: MemberId::from(key),
            to: profile_id,
            to_key: profile_vk,
            generation: 1,
            transferred_at: now + std::time::Duration::from_millis(2),
            outgoing: OutgoingOwnerAction::KeepAdmin,
        },
        &owner_sk,
    );

    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &params,
            &Some(fora_core::board_state::ChatBoardStateV1Delta {
                ownership: Some(OwnershipDelta {
                    transfers: vec![transfer],
                    deactivations: Vec::new(),
                    ..Default::default()
                }),
                ..Default::default()
            }),
        )
        .expect("the handover to the profile applies");

    assert_eq!(board.current_owner_key(), profile_key_id);
    assert!(board.is_current_owner());
    assert_eq!(board.owner_key().key_set_id(), profile_key_id);
    board
        .board_state
        .verify(&board.board_state, &params)
        .expect("the board verifies after the handover");
}

/// Deactivating both the owner key and the visible profile is accepted
/// when the board goes to a third member.
#[test]
fn deactivating_both_keys_on_handover_verifies() {
    use fora_core::board_state::admin::{Admin, AuthorizedAdmin};
    use fora_core::board_state::ownership::{
        AuthorizedKeyDeactivation, AuthorizedOwnerTransfer, KeyDeactivationV1,
        OutgoingOwnerAction, OwnerTransferV1, OwnershipDelta,
    };

    let owner_sk = gen_key();
    let owner_vks = owner_sk.verifying_key();
    let profile_sk = gen_key();
    let profile_vks = profile_sk.verifying_key();
    let profile_id = profile_sk.member_id();
    let third_sk = gen_key();
    let third_vks = third_sk.verifying_key();
    let third_key_id = third_sk.key_set_id();
    let third_id = third_sk.member_id();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk.clone(),
        IdentityProfile::new("Profile".to_string(), profile_sk.clone()),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "Profile".to_string(),
        false,
    );
    let board = boards.map.get_mut(&key).unwrap();
    let params = ChatBoardParametersV1 { owner: key };
    let now = get_current_system_time();

    // A third member, promoted to admin so it can receive the board.
    let member = Member {
        owner_member_id: MemberId::from(key),
        invited_by: MemberId::from(key),
        member_vk: third_vks.clone(),
        join_proof: None,
        open_join: None,
    };
    let admin = Admin {
        member_id: third_id,
        generation: 0,
        signed_at: now,
        appointed_at: None,
        can_edit_news: false,
    };
    board
        .board_state
        .members
        .members
        .push(fora_core::board_state::member::AuthorizedMember::new(
            member, &owner_sk,
        ));
    board
        .board_state
        .admin
        .admins
        .push(AuthorizedAdmin::new(admin, &owner_sk));
    // Cleanup keeps an owner-invited member that has a nickname.
    board
        .board_state
        .member_info
        .member_info
        .push(fora_core::board_state::member_info::AuthorizedMemberInfo::new_with_member_key(
            fora_core::board_state::member_info::MemberInfo {
                member_id: third_id,
                version: 0,
                preferred_nickname: fora_core::board_state::privacy::SealedBytes::public(
                    b"Third".to_vec(),
                ),
            },
            &third_sk,
        ));

    let transfer = AuthorizedOwnerTransfer::new(
        OwnerTransferV1 {
            from: MemberId::from(key),
            to: third_id,
            to_key: third_vks,
            generation: 1,
            transferred_at: now + std::time::Duration::from_millis(2),
            outgoing: OutgoingOwnerAction::Deactivate,
        },
        &owner_sk,
    );
    let deactivations = vec![
        AuthorizedKeyDeactivation::new(
            KeyDeactivationV1 {
                member: MemberId::from(key),
                key: owner_vks,
                generation: 1,
                deactivated_at: now,
            },
            &owner_sk,
        ),
        AuthorizedKeyDeactivation::new(
            KeyDeactivationV1 {
                member: profile_id,
                key: profile_vks,
                generation: 1,
                deactivated_at: now,
            },
            &profile_sk,
        ),
    ];
    let mut trial = board.board_state.ownership.clone();
    trial.transfers.push(transfer.clone());
    trial.deactivations.extend(deactivations.clone());
    trial
        .verify(&board.board_state, &params)
        .expect("the test transfer verifies");

    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &params,
            &Some(fora_core::board_state::ChatBoardStateV1Delta {
                ownership: Some(OwnershipDelta {
                    transfers: vec![transfer],
                    deactivations,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        )
        .expect("the handover with both deactivations applies");

    assert_eq!(board.current_owner_key(), third_key_id);
    assert!(
        board
            .board_state
            .members
            .members
            .iter()
            .any(|member| member.member.id() == third_id),
        "the new owner stays in the members list"
    );
    assert!(board
        .board_state
        .ownership
        .is_deactivated_now(&MemberId::from(key)));
    assert!(board.board_state.ownership.is_deactivated_now(&profile_id));
    board
        .board_state
        .verify(&board.board_state, &params)
        .expect("the board verifies after the deactivations");
}

/// Two tabs renamed the same profile: the newer name wins on merge.
#[test]
fn a_newer_profile_rename_wins_on_merge() {
    let profile = IdentityProfile::new("Old".to_string(), gen_key());
    let mut local = empty_boards();
    local.profiles = vec![profile.clone()];
    local.profiles[0].updated_at = 10;
    let mut other = empty_boards();
    other.profiles = vec![profile];
    other.profiles[0].name = "New".to_string();
    other.profiles[0].updated_at = 20;

    local.merge(other).expect("the profiles merge");
    assert_eq!(local.profiles.len(), 1);
    assert_eq!(local.profiles[0].name, "New");
    assert_eq!(local.profiles[0].updated_at, 20);
}

/// A profile that is already a member can take over posting on the open
/// board without leaving it.
#[test]
fn switch_profile_uses_an_existing_member() {
    use fora_core::board_state::member::AuthorizedMember;
    use fora_core::board_state::member_info::{AuthorizedMemberInfo, MemberInfo};
    use fora_core::board_state::privacy::SealedBytes;

    let owner_sk = gen_key();
    let profile_sk = gen_key();
    let second_sk = gen_key();
    let second_vk = second_sk.verifying_key();
    let second_id = second_sk.member_id();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk.clone(),
        IdentityProfile::new("First".to_string(), profile_sk),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "First".to_string(),
        false,
    );
    let board = boards.map.get_mut(&key).unwrap();
    board
        .board_state
        .members
        .members
        .push(AuthorizedMember::new(
            Member {
                owner_member_id: MemberId::from(key),
                invited_by: MemberId::from(key),
                member_vk: second_vk.clone(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        ));
    board
        .board_state
        .member_info
        .member_info
        .push(AuthorizedMemberInfo::new_with_member_key(
            MemberInfo {
                member_id: second_id,
                version: 0,
                preferred_nickname: SealedBytes::public(b"Second".to_vec()),
            },
            &second_sk,
        ));

    assert!(board.switch_profile(&second_sk).is_ok());
    assert_eq!(board.self_sk.verifying_key(), second_vk);
    assert!(board.self_authorized_member.is_some());
    assert!(board.can_participate().is_ok());
    assert!(board.switch_profile(&gen_key()).is_err());
}

/// The client keeps the owner key when it switches to a member profile.
/// Owner controls must follow the visible profile, not that retained key.
#[test]
fn owner_controls_follow_the_active_profile_not_the_retained_owner_key() {
    use fora_core::board_state::member::AuthorizedMember;

    let owner_sk = gen_key();
    let first_sk = gen_key();
    let second_sk = gen_key();
    let second_vk = second_sk.verifying_key();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk.clone(),
        IdentityProfile::new("Owner".to_string(), first_sk),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "Owner".to_string(),
        false,
    );
    let owner_profile_id = boards
        .map
        .get(&key)
        .unwrap()
        .owner_profile_id
        .clone()
        .expect("the creator profile is recorded");
    let board = boards.map.get_mut(&key).unwrap();
    board
        .board_state
        .members
        .members
        .push(AuthorizedMember::new(
            Member {
                owner_member_id: MemberId::from(key),
                invited_by: MemberId::from(key),
                member_vk: second_vk,
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        ));

    assert!(board.is_active_owner(), "the creator profile is the owner");
    assert!(board.is_current_owner());

    assert!(board.switch_profile(&second_sk).is_ok());
    board.profile_id = Some("member-profile".to_string());
    assert!(
        board.is_current_owner(),
        "the owner key is still available for management"
    );
    assert!(
        !board.is_active_owner(),
        "the member profile must not show owner controls"
    );

    board.profile_id = Some(owner_profile_id);
    assert!(board.is_active_owner(), "switching back restores the crown");
}

/// Boards written before `owner_profile_id` existed can still recover the
/// owner profile from the first admin when that admin is visible.
#[test]
fn a_legacy_board_backfills_the_first_admin_as_owner_profile() {
    let owner_sk = gen_key();
    let profile = IdentityProfile::new("Owner".to_string(), gen_key());
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk,
        profile.clone(),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "Owner".to_string(),
        false,
    );
    let board = boards.map.get_mut(&key).unwrap();
    board.owner_profile_id = None;
    board.profile_id = Some(profile.id.clone());

    board.backfill_owner_profile();

    assert_eq!(
        board.owner_profile_id.as_deref(),
        Some(profile.id.as_str())
    );
    assert!(board.is_active_owner());
}

/// A profile switch changes `self_sk`; the save merge must accept it and
/// keep the new identity instead of dropping the board.
#[test]
fn merge_accepts_a_profile_switch() {
    use fora_core::board_state::member::AuthorizedMember;

    let owner_sk = gen_key();
    let first_sk = gen_key();
    let second_sk = gen_key();
    let second_vk = second_sk.verifying_key();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk.clone(),
        IdentityProfile::new("First".to_string(), first_sk),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "First".to_string(),
        false,
    );
    let board = boards.map.get_mut(&key).unwrap();
    board
        .board_state
        .members
        .members
        .push(AuthorizedMember::new(
            Member {
                owner_member_id: MemberId::from(key),
                invited_by: MemberId::from(key),
                member_vk: second_vk.clone(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        ));
    board.switch_profile(&second_sk).expect("the profile switches");
    boards.current_board_key = Some(key);

    let mut stored = empty_boards();
    stored.current_board_key = Some(key);
    stored.profiles = boards.profiles.clone();
    let mut old_board = boards.map.get(&key).cloned().unwrap();
    old_board.self_sk = gen_key();
    stored.map.insert(key, old_board);

    stored.merge(boards).expect("the switch merges");
    assert_eq!(
        stored.map.get(&key).unwrap().self_sk.verifying_key(),
        second_vk
    );
    assert!(stored.map.get(&key).unwrap().owner_sk.is_some());
}

#[test]
fn owned_images_are_saved_outside_the_boards_blob() {
    let owned = OwnedImage {
        image: fora_core::board_state::images::ImageRef {
            instance: [7u8; 32],
            sha256: [8u8; 32],
            mime: "image/webp".to_string(),
            width: 10,
            height: 10,
            bytes: 2,
            alt: String::new(),
            display: 0,
            sealed: false,
            animated: false,
            nsfw: false,
            thumb: None,
            placement: Default::default(),
            align: Default::default(),
        },
        parameters: vec![1],
        state: vec![2, 3],
        chunks: Vec::new(),
        uploaded_at: 1,
        renewed_at: 1,
        published: true,
    };
    let boards = Boards {
        map: HashMap::new(),
        current_board_key: None,
        profiles: Vec::new(),
        forgotten_profiles: std::collections::BTreeMap::new(),
        forgotten_hd_profiles: std::collections::BTreeMap::new(),
        archived_hd_profile_names: std::collections::BTreeMap::new(),
        removed: Vec::new(),
        removed_at: HashMap::new(),
        joined_at: HashMap::new(),
        board_order: Vec::new(),
        archived: Vec::new(),
        client_features: ClientFeatures::default(),
        migrated_boards: Vec::new(),
        blocked_image_hashes: Vec::new(),
        auto_renew_images: false,
        last_auto_renew_at: 0,
        owned_images: vec![owned.clone()],
    };
    let mut buffer = Vec::new();
    ciborium::ser::into_writer(&boards, &mut buffer).unwrap();
    let decoded: Boards = ciborium::from_reader(&buffer[..]).unwrap();
    assert!(decoded.owned_images.is_empty());

    // Older versions wrote the field into the same blob.
    #[derive(Serialize)]
    struct LegacyBoards {
        map: HashMap<KeySetId, BoardData>,
        current_board_key: Option<KeySetId>,
        removed: Vec<KeySetId>,
        blocked_image_hashes: Vec<[u8; 32]>,
        owned_images: Vec<OwnedImage>,
    }
    let legacy = LegacyBoards {
        map: HashMap::new(),
        current_board_key: None,
        removed: Vec::new(),
        blocked_image_hashes: Vec::new(),
        owned_images: vec![owned],
    };
    let mut legacy_buffer = Vec::new();
    ciborium::ser::into_writer(&legacy, &mut legacy_buffer).unwrap();
    let decoded = Boards::decode(&legacy_buffer).expect("legacy blob decodes");
    assert_eq!(decoded.owned_images.len(), 1);
}

/// The composer queues can hold 24 MiB of file bytes; they are stored
/// under their own key too, so the board map stays small.
#[test]
fn pending_uploads_are_saved_outside_the_boards_blob() {
    let owner_sk = gen_key();
    let mut boards = empty_boards();
    let key =
        boards.create_new_board_with_name(owner_sk, "Queue".to_string(), "alice".to_string(), false);
    boards
        .map
        .get_mut(&key)
        .unwrap()
        .pending_uploads
        .push(PendingUpload {
            id: "p1".to_string(),
            name: "photo.png".to_string(),
            alt: "photo".to_string(),
            nsfw: false,
            mime: "image/png".to_string(),
            width: 2,
            height: 2,
            animated: false,
            bytes: vec![1, 2, 3],
            secret: None,
            image: None,
        });

    let mut buffer = Vec::new();
    ciborium::ser::into_writer(&boards, &mut buffer).unwrap();
    let decoded: Boards = ciborium::from_reader(&buffer[..]).unwrap();
    assert!(decoded.map[&key].pending_uploads.is_empty());
}

/// A suspended member keeps the role assignment but loses its powers until
/// the suspension ends. The contract still verifies records signed before
/// it against the raw roles.
#[test]
fn a_suspension_hides_role_powers_until_it_ends() {
    use fora_core::board_state::member_moderation::{
        AuthorizedSuspension, SuspensionV1,
    };
    use fora_core::board_state::reports::ReportReason;
    use fora_core::board_state::roles::{
        AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment,
    };

    let owner_sk = gen_key();
    let member_sk = gen_key();
    let member = member_sk.member_id();
    let role_id = [7u8; 16];
    let mut state = ChatBoardStateV1 {
        owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
        ..Default::default()
    };
    state.roles.roles.push(AuthorizedRole::new(
        Role {
            id: role_id,
            name: "moderator".to_string(),
            generation: 1,
            can_manage_access: false,
            can_distribute_keys: false,
            can_edit_posts: false,
            can_delete_posts: false,
            can_close_posts: false,
            can_pin_posts: true,
            can_move_posts: false,
            can_manage_trash: true,
            can_attach_images: false,
            can_retire_images: false,
            scope: Vec::new(),
            deleted: false,
            signed_at: get_current_system_time(),
        },
        &owner_sk,
    ));
    state
        .roles
        .assignments
        .push(AuthorizedRoleAssignment::new(
            RoleAssignment {
                role_id,
                member_id: member,
                generation: 1,
                revoked: false,
                signed_at: get_current_system_time(),
            },
            &owner_sk,
        ));
    assert!(can_manage_trash(&state, member));

    let now = chrono::Utc::now().timestamp_millis();
    state
        .suspensions
        .suspensions
        .push(AuthorizedSuspension::new(
            SuspensionV1 {
                target: member,
                reason: ReportReason::Spam,
                until: now + 60_000,
                created_at: now,
                generation: 1,
            },
            &owner_sk,
        ));
    assert!(is_suspended_now(&state, member));
    assert!(!can_manage_trash(&state, member));
    assert!(!has_moderation_power(&state, member, ModerationPower::Pin, &[]));
    assert!(state.roles.can_manage_trash(&member), "the role stays");

    // Lifting writes a past `until`, which ends the suspension.
    state.suspensions.suspensions.clear();
    state
        .suspensions
        .suspensions
        .push(AuthorizedSuspension::new(
            SuspensionV1 {
                target: member,
                reason: ReportReason::Spam,
                until: now - 1_000,
                created_at: now - 60_000,
                generation: 2,
            },
            &owner_sk,
        ));
    assert!(!is_suspended_now(&state, member));
    assert!(can_manage_trash(&state, member));
    assert!(has_moderation_power(&state, member, ModerationPower::Pin, &[]));
}

/// A board written by an older schema must not cost the whole list: the
/// lenient decode keeps every entry that still deserializes.
#[test]
fn an_incompatible_stored_board_does_not_drop_the_others() {
    let owner_sk = gen_key();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_name(
        owner_sk,
        "Kept".to_string(),
        "alice".to_string(),
        false,
    );

    let mut value = ciborium::value::Value::serialized(&boards).expect("boards serialize");
    let entries = value.as_map_mut().expect("boards are a map");
    let map_value = entries
        .iter_mut()
        .find(|(key, _)| key.as_text() == Some("map"))
        .map(|(_, value)| value)
        .expect("map entry");
    let map = map_value.as_map_mut().expect("board map");
    let old_owner = gen_key().key_set_id();
    map.push((
        ciborium::value::Value::serialized(&old_owner).expect("owner key serializes"),
        ciborium::value::Value::Text("written by an old schema".to_string()),
    ));

    let mut bytes = Vec::new();
    ciborium::into_writer(&value, &mut bytes).expect("encode");
    let decoded = Boards::decode(&bytes).expect("the blob decodes per board");
    assert!(decoded.map.contains_key(&key), "the compatible board survives");
    assert_eq!(decoded.map.len(), 1);
}

/// A freshly created board must already be a cleanup fixpoint: the contract
/// rejects published states that cleanup would change, so a PUT of a
/// non-normalized new board would never be accepted.
#[test]
fn test_new_board_state_is_normalized() {
    for private in [false, true] {
        let owner_sk = gen_key();
        let mut boards = empty_boards();
        let key = boards.create_new_board_with_name(
            owner_sk.clone(),
            "Normalized?".to_string(),
            "alice".to_string(),
            private,
        );
        let params = ChatBoardParametersV1 { owner: key };
        let board = boards.map.get(&key).unwrap();
        let mut normalized = board.board_state.clone();
        normalized
            .normalize(&params)
            .expect("cleanup must succeed on a fresh board");
        assert_eq!(
            normalized,
            board.board_state,
            "a freshly created {} board must be a cleanup fixpoint",
            if private { "private" } else { "public" }
        );
    }
}

#[test]
fn fresh_hd_board_slim_root_verifies_and_is_normalized() {
    for private in [false, true] {
        let owner_sk = gen_key();
        let profile_sk = gen_key();
        let mut boards = empty_boards();
        let key = boards.create_new_board_with_identity(
            owner_sk,
            IdentityProfile::new("Alice".to_string(), profile_sk),
            BoardIdentityMode::Same,
            "HD Forum".to_string(),
            "Alice".to_string(),
            private,
        );
        let params = ChatBoardParametersV1 { owner: key };
        let board = boards.map.get(&key).unwrap();
        let slim = crate::components::app::sync_info::slim_root_state(&board.board_state);
        slim.verify_slim_root()
            .expect("slim root invariant must hold on fresh HD board");
        slim.verify_with_section(&params, None)
            .expect("slim root must pass fora-contract verification");
        let mut normalized = slim.clone();
        normalized
            .normalize(&params)
            .expect("slim root cleanup must succeed");
        assert_eq!(
            normalized,
            slim,
            "fresh {} HD board slim root must be a fixpoint",
            if private { "private" } else { "public" }
        );
    }
}

/// Two participants: the owner creates a private board, the invitee joins,
/// and both read the encrypted board name and a private post while an
/// outsider cannot. This is the data path the "Private board" checkbox
/// drives.
/// A reload drops the in-memory secrets. The owner key stored with the
/// board still opens the private board, even when the active profile is a
/// member with no recipient blob.
#[test]
fn the_owner_key_recovers_a_private_board_key_after_a_reload() {
    let owner_sk = gen_key();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_name(
        owner_sk.clone(),
        "Private".to_string(),
        "Owner".to_string(),
        true,
    );
    let mut board = boards.map.get(&key).unwrap().clone();
    let secret = *board.get_secret().expect("the owner holds the key").0;

    board.secrets.clear();
    board.current_secret_version = None;
    board.self_sk = gen_key();
    board.owner_sk = Some(owner_sk);

    board.decrypt_board_secrets_with_extra_keys(&[]);

    assert_eq!(
        board.get_secret().map(|(secret, _)| *secret),
        Some(secret),
        "the owner key restores the board secret"
    );
}

/// A stored profile key can also recover a private board after a reload,
/// for a board whose owner key is not on this device.
#[test]
fn a_stored_profile_recovers_a_private_board_key_after_a_reload() {
    let owner_sk = gen_key();
    let profile = IdentityProfile::new("Reader".to_string(), gen_key());
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_identity(
        owner_sk,
        profile.clone(),
        BoardIdentityMode::Derived,
        "Private".to_string(),
        "Reader".to_string(),
        true,
    );
    let mut board = boards.map.get(&key).unwrap().clone();
    let secret = *board.get_secret().expect("the profile holds the key").0;

    board.secrets.clear();
    board.current_secret_version = None;
    board.self_sk = gen_key();
    board.owner_sk = None;

    let derived = profile.derive_for_board(&key);
    board.decrypt_board_secrets_with_extra_keys(&[profile.signing_key.clone(), derived]);

    assert_eq!(
        board.get_secret().map(|(secret, _)| *secret),
        Some(secret),
        "the stored profile restores the board secret"
    );
}

#[test]
fn merging_keeps_the_owner_profile_id() {
    let owner_sk = gen_key();
    let profile = IdentityProfile::new("Owner".to_string(), gen_key());
    let mut local = empty_boards();
    let key = local.create_new_board_with_identity(
        owner_sk,
        profile.clone(),
        BoardIdentityMode::Same,
        "Board".to_string(),
        "Owner".to_string(),
        false,
    );
    let expected = local.map.get(&key).unwrap().owner_profile_id.clone();
    assert_eq!(expected, Some(profile.id.clone()));

    let mut incoming = empty_boards();
    let mut board = local.map.get(&key).unwrap().clone();
    board.profile_id = Some("member-profile".to_string());
    board.owner_profile_id = None;
    incoming.map.insert(key, board);

    local.merge(incoming).expect("the board merge succeeds");
    assert_eq!(
        local.map.get(&key).unwrap().owner_profile_id,
        expected,
        "a member profile save must not erase the owner profile"
    );
}

#[test]
fn board_order_archive_and_notification_mode_survive_serialization() {
    let mut boards = empty_boards();
    let first = boards.create_new_board_with_name(
        gen_key(),
        "First".to_string(),
        "Owner".to_string(),
        false,
    );
    let second = boards.create_new_board_with_name(
        gen_key(),
        "Second".to_string(),
        "Owner".to_string(),
        false,
    );
    boards.move_board(second, -1);
    boards.set_archived(first, true);
    boards.map.get_mut(&first).unwrap().notification_mode =
        NotificationMode::Muted;

    let mut buffer = Vec::new();
    ciborium::ser::into_writer(&boards, &mut buffer).unwrap();
    let decoded: Boards = ciborium::from_reader(&buffer[..]).unwrap();

    assert!(decoded.ordered_keys().iter().position(|key| *key == second) <
        decoded.ordered_keys().iter().position(|key| *key == first));
    assert!(decoded.is_archived(first));
    assert_eq!(
        decoded.map.get(&first).unwrap().notification_mode,
        NotificationMode::Muted
    );
}

#[test]
fn nickname_requests_move_from_pending_to_approved() {
    let owner_sk = gen_key();
    let mut boards = empty_boards();
    let key = boards.create_new_board_with_name(
        owner_sk,
        "Board".to_string(),
        "Owner".to_string(),
        false,
    );
    let member = MemberId::from_bytes([9; 32]);
    let board = boards.map.get_mut(&key).unwrap();
    board.add_nickname_request(member, "Old".to_string(), "New".to_string());

    let pending = board.pending_nickname_request(member).unwrap().clone();
    assert_eq!(pending.requested_name, "New");
    assert_eq!(pending.status, NicknameRequestStatus::Pending);

    board.decide_nickname_request(&pending.id, NicknameRequestStatus::Approved);
    assert!(board.pending_nickname_request(member).is_none());
    assert_eq!(
        board.latest_nickname_request(member).unwrap().status,
        NicknameRequestStatus::Approved
    );
}

#[test]
fn test_private_board_is_readable_by_members_only() {
    use crate::util::ecies::{decrypt_with_symmetric_key, seal_bytes, unseal_bytes};
    use fora_core::board_state::privacy::SealedBytes;
    use fora_core::board_state::ChatBoardStateV1Delta;

    let owner_sk = gen_key();
    let mut boards = empty_boards();

    let key = boards.create_new_board_with_name(
        owner_sk.clone(),
        "Secret Plans".to_string(),
        "alice".to_string(),
        true,
    );
    let board = boards.map.get(&key).expect("board created");
    assert!(board.is_private(), "board must be created private");
    let (secret, version) = board.get_secret().expect("owner holds the secret");
    let secret = *secret;
    assert!(
        board
            .board_state
            .pq_secrets
            .keys
            .iter()
            .any(|entry| entry.key.member_id == MemberId::from(&key)),
        "the owner must publish a PQ key"
    );
    assert!(
        board.board_state.pq_secrets.sets.iter().any(|entry| {
            matches!(
                entry.set.scope,
                fora_core::board_state::pq_secrets::PqScope::Board
            ) && entry
                .set
                .secrets
                .iter()
                .any(|secret| secret.member_id == MemberId::from(&key))
        }),
        "the owner must receive a PQ-sealed board secret"
    );
    board
        .board_state
        .verify(&board.board_state, &ChatBoardParametersV1 { owner: key })
        .expect("the PQ records verify in the contract state");

    // The owner reads the sealed board name.
    match &board.board_state.configuration.configuration.display.name {
        SealedBytes::Private {
            ciphertext,
            nonce,
            secret_version,
            ..
        } => assert_eq!(
            decrypt_with_symmetric_key(&secret, ciphertext, nonce, *secret_version).unwrap(),
            b"Secret Plans"
        ),
        _ => panic!("a private board name must be sealed"),
    }

    // The invitee joins with their own key.
    let invitee_sk = gen_key();
    let invitee_id: MemberId = invitee_sk.member_id();
    let owner_id: MemberId = key.into();
    let board = boards.map.get_mut(&key).unwrap();
    board
        .board_state
        .members
        .members
        .push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: invitee_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        ));

    // Strict PQ-only: before the invitee publishes a PQ KEM key, no legacy
    // X25519-only secret blob is emitted.
    assert!(
        board.generate_missing_member_secrets().is_none(),
        "strict PQ-only must not emit X25519-only secret blobs"
    );
    assert!(board.board_state.secrets.encrypted_secrets.is_empty());

    // The invitee publishes its hybrid X25519 + ML-KEM-1024 key, the owner
    // seals the board secret, and the invitee opens it from the PQ set.
    use fora_core::board_state::pq_secrets::{
        AuthorizedPqMemberKey, PqMemberKey, PqSecretsDelta,
    };
    let invitee_pq_key = AuthorizedPqMemberKey::new(
        PqMemberKey {
            member_id: invitee_id,
            ek: crate::util::pq::kem_public_key(&invitee_sk),
            version: 1,
        },
        &invitee_sk,
    );
    assert!(
        board
            .board_state
            .members
            .members
            .iter()
            .any(|member| member.member.id() == invitee_id),
        "the invitee is in the members list before the PQ key"
    );
    let state_before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &state_before,
            &ChatBoardParametersV1 { owner: key },
            &Some(ChatBoardStateV1Delta {
                pq_secrets: Some(PqSecretsDelta {
                    keys: vec![invitee_pq_key],
                    sets: vec![],
                }),
                ..Default::default()
            }),
        )
        .expect("the invitee KEM key applies");

    assert!(
        board.generate_missing_pq_secrets(),
        "the owner seals the secret to the invitee key"
    );

    let mut invitee_view = board.clone();
    invitee_view.self_sk = invitee_sk.clone();
    invitee_view.secrets.clear();
    invitee_view.current_secret_version = None;
    invitee_view.decrypt_pq_board_secrets();
    let invitee_secret = invitee_view
        .get_secret()
        .map(|(s, _)| *s)
        .expect("the invitee opens the PQ-sealed secret");
    assert_eq!(invitee_secret, secret, "both clients share the secret");

    // A private post from the owner opens for the invitee, not for others.
    let post = seal_bytes(b"hello from the owner", &secret, version);
    assert_eq!(
        unseal_bytes(&post, Some(&invitee_secret)).unwrap(),
        b"hello from the owner"
    );
    assert!(
        unseal_bytes(&post, Some(&[9u8; 32])).is_err(),
        "an outsider without the secret must not read the post"
    );
}

/// A restricted category shares its key with the members of the chosen
/// roles only. Members of the roles read the real name and its posts; other
/// board members see the placeholder and cannot open them.
#[test]
fn restricted_category_reaches_only_role_members() {
    use crate::util::ecies::seal_bytes;
    use fora_core::board_state::category_secrets::CategorySecretsDelta;
    use fora_core::board_state::content::CategoryContentV1;
    use fora_core::board_state::roles::{
        AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment, RolesDelta,
    };
    use fora_core::board_state::sections::{AuthorizedSectionV1, SectionV1, SectionsDelta};
    use fora_core::board_state::ChatBoardStateV1Delta;

    let owner_sk = gen_key();
    let invitee_sk = gen_key();
    let outsider_sk = gen_key();

    let mut boards = empty_boards();
    let key = boards.create_new_board_with_name(
        owner_sk.clone(),
        "Public Board".to_string(),
        "alice".to_string(),
        false,
    );
    let params = ChatBoardParametersV1 { owner: key };
    let owner_id: MemberId = key.into();
    let invitee_id: MemberId = invitee_sk.member_id();
    let role_id = [7u8; 16];

    let board = boards.map.get_mut(&key).unwrap();
    board
        .board_state
        .members
        .members
        .push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: invitee_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        ));

    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &params,
            &Some(ChatBoardStateV1Delta {
                roles: Some(RolesDelta {
                    roles: vec![AuthorizedRole::new(
                        Role {
                            id: role_id,
                            name: "Members".to_string(),
                            generation: 0,
                            can_manage_access: false,
                            can_distribute_keys: true,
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
                            signed_at: get_current_system_time(),
                        },
                        &owner_sk,
                    )],
                    assignments: vec![AuthorizedRoleAssignment::new(
                        RoleAssignment {
                            role_id,
                            member_id: invitee_id,
                            generation: 1,
                            revoked: false,
                            signed_at: get_current_system_time(),
                        },
                        &owner_sk,
                    )],
                }),
                ..Default::default()
            }),
        )
        .expect("roles apply");

    let category_secret = [3u8; 32];
    let sealed_name = seal_bytes(b"Members only", &category_secret, 0);
    let category_id = MessageId::from_bytes([11u8; 32]);
    let category = CategoryContentV1::new(
        "Restricted category".to_string(),
        None,
        "#6366f1".to_string(),
    )
    .with_allowed_roles(vec![role_id], sealed_name.clone(), true);
    let authorized_section = AuthorizedSectionV1::new(
        SectionV1 {
            id: category_id,
            parent: None,
            name: "Restricted category".to_string(),
            description: None,
            icon: None,
            color: "#6366f1".to_string(),
            allowed_roles: vec![role_id],
            sealed_name: Some(sealed_name),
            hidden: true,
            is_group: false,
            images_allowed: true,
            auto_moderated_topics: None,
            sort_order: 0,
            generation: 1,
            deleted: false,
            contract: None,
            signed_at: get_current_system_time(),
        },
        &owner_sk,
        None,
    );

    let readers = board.category_readers(&category);
    assert!(readers.contains(&invitee_id));
    let secret_set = board.new_category_secret_set(&category_id, &category_secret, 0, &readers);

    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &params,
            &Some(ChatBoardStateV1Delta {
                sections: Some(SectionsDelta {
                    sections: vec![authorized_section],
                }),
                category_secrets: Some(CategorySecretsDelta {
                    sets: vec![secret_set],
                }),
                ..Default::default()
            }),
        )
        .expect("section and its secret set apply");
    board.category_secrets.insert(category_id, (0, category_secret));
    board.ensure_pq_key();
    assert!(
        board.generate_missing_pq_category_secrets(),
        "the owner seals the category key via hybrid ML-KEM-1024"
    );
    assert!(
        board
            .board_state
            .category_secrets
            .set(&category_id)
            .unwrap()
            .encrypted_secrets
            .is_empty(),
        "strict PQ-only must not emit legacy X25519-only category blobs"
    );
    board.category_secrets.clear();
    board.decrypt_pq_category_secrets();
    assert_eq!(
        board.category_secret(&category_id),
        Some((0, category_secret)),
        "the owner recovers the key via hybrid ML-KEM-1024"
    );

    // Publish the invitee's PQ key and seal the category key to it with
    // the hybrid set.
    use fora_core::board_state::pq_secrets::{
        AuthorizedPqMemberKey, PqMemberKey, PqScope, PqSecretsDelta,
    };
    let invitee_pq_key = AuthorizedPqMemberKey::new(
        PqMemberKey {
            member_id: invitee_id,
            ek: crate::util::pq::kem_public_key(&invitee_sk),
            version: 1,
        },
        &invitee_sk,
    );
    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &params,
            &Some(ChatBoardStateV1Delta {
                pq_secrets: Some(PqSecretsDelta {
                    keys: vec![invitee_pq_key],
                    sets: vec![],
                }),
                ..Default::default()
            }),
        )
        .expect("the invitee PQ key applies");
    assert!(
        board.generate_missing_pq_category_secrets(),
        "the owner seals the category key to the invitee"
    );
    assert!(board.board_state.pq_secrets.sets.iter().any(|entry| {
        entry.set.scope == PqScope::Category(category_id)
            && entry
                .set
                .secrets
                .iter()
                .any(|secret| secret.member_id == invitee_id)
    }));

    let owner_view = boards.map.get(&key).unwrap().clone();
    assert_eq!(
        owner_view.restricted_categories().len(),
        1,
        "restricted section is discovered from sections state"
    );

    // The invitee decrypts their blob and recovers the category key.
    let mut invitee_view = owner_view.clone();
    invitee_view.self_sk = invitee_sk.clone();
    invitee_view.owner_sk = None;
    invitee_view.category_secrets.clear();
    invitee_view.decrypt_pq_category_secrets();
    assert_eq!(
        invitee_view.category_secret(&category_id),
        Some((0, category_secret))
    );

    // The outsider is a board member but not in the role: no blob.
    let outsider_id: MemberId = outsider_sk.member_id();
    let mut outsider_view = owner_view.clone();
    outsider_view.self_sk = outsider_sk.clone();
    outsider_view.owner_sk = None;
    outsider_view.category_secrets.clear();
    outsider_view.decrypt_category_secrets();
    assert!(outsider_view.category_secret(&category_id).is_none());

    // A post sealed with the category key opens only for key holders.
    let category_post = seal_bytes(b"members only post", &category_secret, 0);
    let plaintext =
        crate::util::ecies::unseal_bytes(&category_post, Some(&category_secret)).unwrap();
    assert_eq!(plaintext, b"members only post");

    // Adding a member to the role later: the owner's next distribution
    // carries the key, and the new member can read the category.
    let board = boards.map.get_mut(&key).unwrap();
    board
        .board_state
        .members
        .members
        .push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: outsider_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        ));
    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &params,
            &Some(ChatBoardStateV1Delta {
                roles: Some(RolesDelta {
                    roles: vec![],
                    assignments: vec![AuthorizedRoleAssignment::new(
                        RoleAssignment {
                            role_id,
                            member_id: outsider_id,
                            generation: 1,
                            revoked: false,
                            signed_at: get_current_system_time(),
                        },
                        &owner_sk,
                    )],
                }),
                ..Default::default()
            }),
        )
        .expect("the role grant applies");

    // Both the delegated distributor and the newcomer publish their hybrid
    // X25519 + ML-KEM-1024 keys; category keys are sealed strictly via PQ KEM.
    {
        use fora_core::board_state::pq_secrets::{
            AuthorizedPqMemberKey, PqMemberKey, PqSecretsDelta,
        };
        let board = boards.map.get_mut(&key).unwrap();
        let before = board.board_state.clone();
        board
            .board_state
            .apply_delta(
                &before,
                &params,
                &Some(ChatBoardStateV1Delta {
                    pq_secrets: Some(PqSecretsDelta {
                        keys: vec![
                            AuthorizedPqMemberKey::new(
                                PqMemberKey {
                                    member_id: invitee_id,
                                    ek: crate::util::pq::kem_public_key(&invitee_sk),
                                    version: 1,
                                },
                                &invitee_sk,
                            ),
                            AuthorizedPqMemberKey::new(
                                PqMemberKey {
                                    member_id: outsider_id,
                                    ek: crate::util::pq::kem_public_key(&outsider_sk),
                                    version: 1,
                                },
                                &outsider_sk,
                            ),
                        ],
                        sets: vec![],
                    }),
                    ..Default::default()
                }),
            )
            .expect("PQ keys apply");
        assert!(board.generate_missing_pq_category_secrets());
    }

    // The distribution comes from the invitee, a member of the role with
    // the key-distribution permission, not from the owner.
    let mut distributor_view = boards.map.get(&key).unwrap().clone();
    distributor_view.self_sk = invitee_sk.clone();
    distributor_view.owner_sk = None;
    distributor_view.category_secrets.clear();
    distributor_view.decrypt_pq_category_secrets();
    assert_eq!(
        distributor_view.category_secret(&category_id),
        Some((0, category_secret)),
        "the distributor holds the category key"
    );

    // Strict PQ-only: no legacy X25519-only blobs emitted.
    assert!(distributor_view.generate_missing_category_secrets().is_none());

    // Remove outsider from existing PQ category set so the delegated
    // distributor is the one sealing it for outsider.
    distributor_view.board_state.pq_secrets.sets.retain(|s| {
        !matches!(
            s.set.scope,
            fora_core::board_state::pq_secrets::PqScope::Category(cid) if cid == category_id
        )
    });
    assert!(distributor_view.generate_missing_pq_category_secrets());
    let pq_set = distributor_view
        .board_state
        .pq_secrets
        .sets
        .iter()
        .find(|s| {
            matches!(
                s.set.scope,
                fora_core::board_state::pq_secrets::PqScope::Category(cid) if cid == category_id
            )
        })
        .expect("distributor sealed PQ category set");
    assert_eq!(pq_set.signer, Some(invitee_id));

    let mut newcomer = distributor_view.clone();
    newcomer.self_sk = outsider_sk;
    newcomer.owner_sk = None;
    newcomer.category_secrets.clear();
    newcomer.decrypt_pq_category_secrets();
    assert_eq!(
        newcomer.category_secret(&category_id),
        Some((0, category_secret)),
        "the new role member can read the category via hybrid ML-KEM-1024"
    );
}

/// Regression test for #85: accepting an invitation for a board that already
/// exists in the boards map must update self_sk so can_send_message() passes.
#[test]
fn test_can_send_message_after_self_sk_update() {
    // Create owner
    let owner_sk = gen_key();
    let owner_vk = owner_sk.key_set_id();

    // Create board state with owner config
    let config = AuthorizedConfigurationV1::new(Configuration::default(), &owner_sk);
    let mut board_state = ChatBoardStateV1 {
        owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
        configuration: config,
        ..Default::default()
    };

    // Create an invitee and add them as a member
    let invitee_sk = gen_key();
    let invitee_vk = invitee_sk.verifying_key();
    let member = Member {
        owner_member_id: owner_vk.into(),
        invited_by: owner_vk.into(),
        member_vk: invitee_vk,
        join_proof: None,
        open_join: None,
    };
    let authorized_member = AuthorizedMember::new(member, &owner_sk);
    board_state.members.members.push(authorized_member);

    // Create BoardData with a STALE self_sk (different from the invitee key)
    let stale_sk = gen_key();
    let params = ChatBoardParametersV1 { owner: owner_vk };
    let params_bytes = to_cbor_vec(&params);
    let contract_key =
        contract_key_for(WasmAsset::BoardContract, Parameters::from(params_bytes));

    let mut board_data = BoardData {
        owner_vk,
        board_state,
        self_sk: stale_sk,
        owner_sk: None,
        owner_profile_id: None,
        profile_id: None,
        contract_key,
        secrets: HashMap::new(),
        category_secrets: HashMap::new(),
        old_category_secrets: HashMap::new(),
        collapsed_groups: Vec::new(),
        last_visit: 0,
        topic_read: HashMap::new(),
        topic_read_replies: HashMap::new(),
        read_all_before: 0,
        participated_topics: std::collections::HashSet::new(),
        topic_drafts: HashMap::new(),
        pending_uploads: Vec::new(),
        subscribed_categories: Vec::new(),
        notification_mode: NotificationMode::All,
        notification_mode_updated_at: 0,
        mail_visibility: MailVisibility::Hidden,
        nickname_requests: Vec::new(),
        current_secret_version: None,
        last_secret_rotation: None,
        key_migrated_to_delegate: false,
        self_authorized_member: None,
        invite_chain: vec![],
        self_member_info: None,
        self_avatar: None,
        self_stats: None,
        spectator: false,
        owner_hd_index: None,
        standalone: false,
    };

    // With stale key, user should NOT be recognized as a member
    assert_eq!(
        board_data.can_participate(),
        Err(SendMessageError::NotMember)
    );

    // After updating self_sk to the invitee's key, user should be a member
    board_data.self_sk = invitee_sk;
    assert_eq!(board_data.can_participate(), Ok(()));
}

/// Test that capture_self_membership_data captures and updates member_info.
#[test]
fn test_capture_self_membership_data_preserves_nickname() {
    use fora_core::board_state::privacy::SealedBytes;

    let owner_sk = gen_key();
    let owner_vk = owner_sk.key_set_id();
    let invitee_sk = gen_key();
    let invitee_vk = invitee_sk.verifying_key();
    let member_id = invitee_sk.member_id();

    let config = AuthorizedConfigurationV1::new(Configuration::default(), &owner_sk);
    let mut board_state = ChatBoardStateV1 {
        owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
        configuration: config,
        ..Default::default()
    };

    // Add invitee as member
    let member = Member {
        owner_member_id: owner_vk.into(),
        invited_by: owner_vk.into(),
        member_vk: invitee_vk,
        join_proof: None,
        open_join: None,
    };
    board_state
        .members
        .members
        .push(AuthorizedMember::new(member, &owner_sk));

    // Add member_info with a custom nickname
    let info = MemberInfo {
        member_id,
        version: 0,
        preferred_nickname: SealedBytes::public("Alice".to_string().into_bytes()),
    };
    let authorized_info = AuthorizedMemberInfo::new_with_member_key(info, &invitee_sk);
    board_state.member_info.member_info.push(authorized_info);

    let params = ChatBoardParametersV1 { owner: owner_vk };
    let params_bytes = to_cbor_vec(&params);
    let contract_key =
        contract_key_for(WasmAsset::BoardContract, Parameters::from(params_bytes));

    let mut board_data = BoardData {
        owner_vk,
        board_state,
        self_sk: invitee_sk.clone(),
        owner_sk: None,
        owner_profile_id: None,
        profile_id: None,
        contract_key,
        secrets: HashMap::new(),
        category_secrets: HashMap::new(),
        old_category_secrets: HashMap::new(),
        collapsed_groups: Vec::new(),
        last_visit: 0,
        topic_read: HashMap::new(),
        topic_read_replies: HashMap::new(),
        read_all_before: 0,
        participated_topics: std::collections::HashSet::new(),
        topic_drafts: HashMap::new(),
        pending_uploads: Vec::new(),
        subscribed_categories: Vec::new(),
        notification_mode: NotificationMode::All,
        notification_mode_updated_at: 0,
        mail_visibility: MailVisibility::Hidden,
        nickname_requests: Vec::new(),
        current_secret_version: None,
        last_secret_rotation: None,
        key_migrated_to_delegate: false,
        self_authorized_member: None,
        invite_chain: vec![],
        self_member_info: None,
        self_avatar: None,
        self_stats: None,
        spectator: false,
        owner_hd_index: None,
        standalone: false,
    };

    // Before capture, self_member_info should be None
    assert!(board_data.self_member_info.is_none());

    // Capture should populate self_member_info
    board_data.capture_self_membership_data(&params);
    assert!(board_data.self_member_info.is_some());
    let stored = board_data.self_member_info.as_ref().unwrap();
    assert_eq!(stored.member_info.member_id, member_id);
    assert_eq!(stored.member_info.version, 0);

    // Simulate nickname edit: update member_info in board_state with higher version
    let updated_info = MemberInfo {
        member_id,
        version: 1,
        preferred_nickname: SealedBytes::public("Bob".to_string().into_bytes()),
    };
    let updated_authorized =
        AuthorizedMemberInfo::new_with_member_key(updated_info, &invitee_sk);
    board_data.board_state.member_info.member_info[0] = updated_authorized;

    // Re-capture should update to latest version
    board_data.capture_self_membership_data(&params);
    let stored = board_data.self_member_info.as_ref().unwrap();
    assert_eq!(stored.member_info.version, 1);
}

#[test]
fn test_is_awaiting_initial_sync() {
    let owner_sk = gen_key();
    let owner_vk = owner_sk.key_set_id();
    let invitee_sk = gen_key();

    let params = ChatBoardParametersV1 { owner: owner_vk };
    let params_bytes = to_cbor_vec(&params);
    let contract_key =
        contract_key_for(WasmAsset::BoardContract, Parameters::from(params_bytes));

    let make_board = |sk: ForaSigningKey, members: Vec<AuthorizedMember>| {
        let config = AuthorizedConfigurationV1::new(Configuration::default(), &owner_sk);
        let mut board_state = ChatBoardStateV1 {
            owner_keys: OwnerKeysV1::new(owner_sk.verifying_key()),
            configuration: config,
            ..Default::default()
        };
        board_state.members.members = members;
        BoardData {
            owner_vk,
            board_state,
            self_sk: sk,
            owner_sk: None,
            owner_profile_id: None,
            profile_id: None,
            contract_key,
            secrets: HashMap::new(),
            category_secrets: HashMap::new(),
            old_category_secrets: HashMap::new(),

            collapsed_groups: Vec::new(),
            last_visit: 0,
            topic_read: HashMap::new(),
            topic_read_replies: HashMap::new(),
            read_all_before: 0,
            participated_topics: std::collections::HashSet::new(),
            topic_drafts: HashMap::new(),
            pending_uploads: Vec::new(),
            subscribed_categories: Vec::new(),
            notification_mode: NotificationMode::All,
            notification_mode_updated_at: 0,
            mail_visibility: MailVisibility::Hidden,
            nickname_requests: Vec::new(),
            current_secret_version: None,
            last_secret_rotation: None,
            key_migrated_to_delegate: false,
            self_authorized_member: None,
            invite_chain: vec![],
            self_member_info: None,
            self_avatar: None,
            self_stats: None,
            spectator: false,
            owner_hd_index: None,
            standalone: false,
        }
    };

    // Owner with empty members: NOT awaiting sync (owner created the board)
    let owner_board = make_board(owner_sk.clone(), vec![]);
    assert!(!owner_board.is_awaiting_initial_sync());

    // Imported board with empty members: IS awaiting sync
    let imported_board = make_board(invitee_sk.clone(), vec![]);
    assert!(imported_board.is_awaiting_initial_sync());

    // Imported board after sync (members populated): NOT awaiting sync
    let member = Member {
        owner_member_id: owner_vk.into(),
        invited_by: owner_vk.into(),
        member_vk: invitee_sk.verifying_key(),
        join_proof: None,
        open_join: None,
    };
    let auth_member = AuthorizedMember::new(member, &owner_sk);
    let synced_board = make_board(invitee_sk.clone(), vec![auth_member]);
    assert!(!synced_board.is_awaiting_initial_sync());

    // Synced board with members pruned but sections present: NOT awaiting sync
    let mut pruned_board = make_board(invitee_sk, vec![]);
    use fora_core::board_state::sections::{AuthorizedSectionV1, SectionV1};
    let dummy_section = AuthorizedSectionV1::new(
        SectionV1 {
            id: fora_core::board_state::message::MessageId::from_bytes([1u8; 32]),
            parent: None,
            name: "General".to_string(),
            description: None,
            icon: None,
            color: "#6366f1".to_string(),
            allowed_roles: Vec::new(),
            sealed_name: None,
            hidden: false,
            is_group: false,
            images_allowed: true,
            auto_moderated_topics: None,
            sort_order: 0,
            generation: 1,
            deleted: false,
            contract: None,
            signed_at: std::time::SystemTime::UNIX_EPOCH,
        },
        &owner_sk,
        None,
    );
    pruned_board
        .board_state
        .sections
        .sections
        .push(dummy_section);
    assert!(!pruned_board.is_awaiting_initial_sync());

    // Brand-new empty board opened in read-only preview whose real configuration
    // has already arrived from Freenet: NOT awaiting sync even with 0 members/sections/topics.
    let mut empty_synced_preview = make_board(gen_key(), vec![]);
    empty_synced_preview.spectator = true;
    empty_synced_preview
        .board_state
        .configuration
        .configuration
        .owner_member_id = owner_vk.into();
    assert!(!empty_synced_preview.is_awaiting_initial_sync());
}

/// The board-scoped key is stable for one board, differs between boards,
/// and is not the root key.
#[test]
fn profile_derivation_is_deterministic_and_board_scoped() {
    let profile = IdentityProfile::new("Profile".to_string(), gen_key());
    let board_a = gen_key().key_set_id();
    let board_b = gen_key().key_set_id();

    let first = profile.derive_for_board(&board_a);
    let again = profile.derive_for_board(&board_a);
    let other = profile.derive_for_board(&board_b);

    assert_eq!(first.to_bytes(), again.to_bytes());
    assert_ne!(first.to_bytes(), other.to_bytes());
    assert_ne!(first.key_set_id(), profile.signing_key.key_set_id());
}

/// A private board in derived mode signs as a board key; the root profile
/// stays local and is reachable through `profile_id`.
#[test]
fn a_private_board_can_use_a_derived_profile_key() {
    let owner_sk = gen_key();
    let profile = IdentityProfile::new("Shared".to_string(), gen_key());
    let root_vk = profile.signing_key.verifying_key();
    let mut boards = empty_boards();

    let key = boards.create_new_board_with_identity(
        owner_sk,
        profile.clone(),
        BoardIdentityMode::Derived,
        "Private".to_string(),
        "Shared".to_string(),
        true,
    );
    let board = boards.map.get(&key).unwrap();
    let derived_vk = profile.derive_for_board(&key).verifying_key();

    assert_ne!(board.self_sk.verifying_key(), root_vk);
    assert_eq!(board.self_sk.verifying_key(), derived_vk);
    assert_eq!(board.profile_id.as_deref(), Some(profile.id.as_str()));
    assert!(!board.uses_same_identity_as(&profile));
    assert!(board
        .board_state
        .members
        .members
        .iter()
        .any(|member| member.member.member_vk == derived_vk));
    assert!(board
        .board_state
        .admin
        .admins
        .iter()
        .any(|admin| admin.admin.member_id == MemberId::from(&derived_vk)));
    assert!(!board
        .board_state
        .member_info
        .member_info
        .iter()
        .any(|info| info.member_info.member_id == MemberId::from(&root_vk)));
    board
        .board_state
        .verify(&board.board_state, &ChatBoardParametersV1 { owner: key })
        .expect("the derived membership verifies");
    assert_eq!(
        boards.profile_for_board(board).map(|p| p.id.clone()),
        Some(profile.id.clone())
    );
}

/// Public boards keep the root key. Private boards signed with the same
/// root key are flagged; derived boards are not.
#[test]
fn profile_linkability_flags_a_shared_root_key_across_privacy_modes() {
    let profile = IdentityProfile::new("Shared".to_string(), gen_key());
    let mut boards = empty_boards();

    let public_key = boards.create_new_board_with_identity(
        gen_key(),
        profile.clone(),
        BoardIdentityMode::Derived,
        "Public".to_string(),
        "Shared".to_string(),
        false,
    );
    let derived_key = boards.create_new_board_with_identity(
        gen_key(),
        profile.clone(),
        BoardIdentityMode::Derived,
        "Derived private".to_string(),
        "Shared".to_string(),
        true,
    );

    assert_eq!(
        boards.map[&public_key].self_sk.key_set_id(),
        profile.signing_key.key_set_id()
    );
    let linkability = boards.profile_linkability(&profile);
    assert_eq!(linkability.public_boards, vec![public_key]);
    assert!(linkability.private_boards.is_empty());
    assert_eq!(linkability.derived_boards, vec![derived_key]);
    assert!(!linkability.linked_across);

    // Same identity on a private board: the root key now appears on both.
    let same_key = boards.create_new_board_with_identity(
        gen_key(),
        profile.clone(),
        BoardIdentityMode::Same,
        "Same private".to_string(),
        "Shared".to_string(),
        true,
    );
    let linkability = boards.profile_linkability(&profile);
    assert_eq!(
        boards.map[&same_key].self_sk.key_set_id(),
        profile.signing_key.key_set_id()
    );
    assert_eq!(linkability.private_boards, vec![same_key]);
    assert!(linkability.linked_across);
    assert_eq!(linkability.derived_boards, vec![derived_key]);
}

/// A derived board exports its root profile; importing it restores the
/// profile id, the root key and the owner key path.
#[test]
fn an_identity_export_roundtrips_the_root_profile() {
    let owner_sk = gen_key();
    let owner_vk = owner_sk.key_set_id();
    let profile = IdentityProfile::new("Root".to_string(), gen_key());
    let mut boards = empty_boards();

    let key = boards.create_new_board_with_identity(
        owner_sk,
        profile.clone(),
        BoardIdentityMode::Derived,
        "Private".to_string(),
        "Root".to_string(),
        true,
    );
    let board = boards.map.get(&key).unwrap();
    let root = boards
        .export_root_profile(board)
        .expect("the board names its root profile");
    let export = IdentityExport {
        board_owner: key,
        signing_key: board.self_sk.clone(),
        owner_signing_key: Some(board.owner_key().clone()),
        authorized_member: board.self_authorized_member.clone().unwrap(),
        invite_chain: board.invite_chain.clone(),
        member_info: board.self_member_info.clone(),
        board_name: Some("Private".to_string()),
        category_keys: Vec::new(),
        board_secrets: Vec::new(),
        current_board_secret: None,
        profile_id: Some(root.id.clone()),
        profile_name: Some(root.name.clone()),
        profile_signing_key: Some(root.signing_key.clone()),
    };
    let decoded =
        IdentityExport::from_armored_string(&export.to_armored_string()).expect("decodes");

    let mut imported = empty_boards();
    let profile_id = imported
        .register_imported_profile(&decoded)
        .expect("the root profile is registered");
    let mut imported_board = board.clone();
    imported_board.self_sk = decoded.signing_key.clone();
    imported_board.owner_sk = decoded.owner_signing_key.clone();
    imported_board.profile_id = Some(profile_id.clone());
    imported.map.insert(key, imported_board);

    let resolved = imported
        .profile_for_board(&imported.map[&key])
        .expect("the board resolves to its root profile");
    assert_eq!(resolved.id, profile_id);
    assert_eq!(
        resolved.signing_key.to_bytes(),
        profile.signing_key.to_bytes()
    );
    assert_eq!(
        imported.map[&key].self_sk.key_set_id(),
        root.derive_for_board(&key).key_set_id()
    );
    assert_eq!(
        imported.map[&key].owner_sk.as_ref().map(|key| key.key_set_id()),
        Some(owner_vk)
    );
}

#[test]
fn private_board_avoids_x25519_only_blobs_for_pq_capable_members() {
    use fora_core::board_state::member::{AuthorizedMember, Member, MemberId};
    use fora_core::board_state::pq_secrets::{
        AuthorizedPqMemberKey, PqMemberKey, PqScope, PqSecretsDelta, PqSuite,
    };
    use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};

    let mut boards = empty_boards();
    let owner_sk = ForaSigningKey::from_bytes(&[71u8; 32]);
    let owner_vk = boards.create_new_board_with_name(
        owner_sk.clone(),
        "PQ Private".to_string(),
        "Owner".to_string(),
        true,
    );
    let board = boards.map.get_mut(&owner_vk).expect("board created");
    let owner_id = MemberId::from(&owner_vk);

    // Newly created private board must NOT emit any legacy X25519-only blob:
    // its secret is carried exclusively in the hybrid PQ set.
    assert!(
        board.board_state.secrets.encrypted_secrets.is_empty(),
        "new private board should not publish X25519-only encrypted_secrets"
    );
    let v0_set = board
        .board_state
        .pq_secrets
        .sets
        .iter()
        .find(|s| matches!(s.set.scope, PqScope::Board) && s.set.secret_version == 0)
        .expect("v0 PQ secret set exists");
    assert!(v0_set
        .set
        .secrets
        .iter()
        .all(|s| matches!(s.suite, PqSuite::Hybrid)));

    // Add a PQ-capable member who has published their hybrid KEM key.
    let member_sk = ForaSigningKey::from_bytes(&[72u8; 32]);
    let member_id = member_sk.member_id();
    board
        .board_state
        .members
        .members
        .push(AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: member_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        ));
    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &ChatBoardParametersV1 { owner: owner_vk },
            &Some(ChatBoardStateV1Delta {
                pq_secrets: Some(PqSecretsDelta {
                    keys: vec![AuthorizedPqMemberKey::new(
                        PqMemberKey {
                            member_id,
                            ek: crate::util::pq::kem_public_key(&member_sk),
                            version: 1,
                        },
                        &member_sk,
                    )],
                    sets: vec![],
                }),
                ..Default::default()
            }),
        )
        .expect("member PQ key applies");

    assert!(board.distribute_missing_board_secrets());
    assert!(
        board.board_state.secrets.encrypted_secrets.is_empty(),
        "PQ-capable member must not trigger an X25519-only secret blob"
    );

    // Rotate the board secret: still zero X25519-only blobs for PQ members,
    // and the member opens the rotated secret from the hybrid PQ set.
    let rotation = board.rotate_secret().expect("rotate succeeds");
    assert!(
        rotation.new_encrypted_secrets.is_empty(),
        "rotation must skip X25519-only blobs for PQ-capable members"
    );
    let before = board.board_state.clone();
    board
        .board_state
        .apply_delta(
            &before,
            &ChatBoardParametersV1 { owner: owner_vk },
            &Some(ChatBoardStateV1Delta {
                secrets: Some(rotation),
                ..Default::default()
            }),
        )
        .expect("rotation delta applies");
    assert!(board.generate_missing_pq_secrets());
    let (expected_v1, v1_num) = board.get_secret().expect("owner holds v1 secret");
    assert_eq!(v1_num, 1);

    let mut member_view = board.clone();
    member_view.self_sk = member_sk;
    member_view.owner_sk = None;
    member_view.secrets.clear();
    member_view.current_secret_version = None;
    member_view.decrypt_board_secrets();
    assert_eq!(
        member_view.get_secret(),
        Some((expected_v1, 1)),
        "PQ-capable member decrypts rotated secret purely via hybrid PQ"
    );
}

#[test]
fn legacy_pre_pq_boards_data_rescues_profiles_on_decode() {
    #[derive(Serialize)]
    struct OldProfile {
        id: String,
        name: String,
        signing_key: ed25519_dalek::SigningKey,
        updated_at: u64,
    }
    #[derive(Serialize)]
    struct OldBoards {
        map: HashMap<ed25519_dalek::VerifyingKey, String>,
        profiles: Vec<OldProfile>,
    }

    let seed = [0x42u8; 32];
    let old_sk = ed25519_dalek::SigningKey::from_bytes(&seed);
    let old_vk = old_sk.verifying_key();
    let old = OldBoards {
        map: HashMap::from([(old_vk, "legacy-ed25519-board-state".to_string())]),
        profiles: vec![OldProfile {
            id: bs58::encode(old_vk.as_bytes()).into_string(),
            name: "Legacy Alice".to_string(),
            signing_key: old_sk,
            updated_at: 12345,
        }],
    };
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(&old, &mut bytes).unwrap();

    let decoded = Boards::decode(&bytes).expect("legacy pre-PQ blob decodes and rescues profiles");
    assert!(decoded.map.is_empty(), "incompatible pre-PQ board dropped");
    assert_eq!(decoded.profiles.len(), 1);
    assert_eq!(decoded.profiles[0].name, "Legacy Alice");
    assert_eq!(decoded.profiles[0].signing_key.to_bytes(), seed);
}

#[test]
fn test_owner_display_badge_visibility_and_hide() {
    use fora_core::board_state::configuration::OwnerDisplayBadge;

    let mut boards = empty_boards();
    let profile_sk = gen_key();
    let profile = IdentityProfile::new("Ivvor".to_string(), profile_sk.clone());
    let owner_vk = boards.create_new_board_with_identity(
        gen_key(),
        profile,
        BoardIdentityMode::Same,
        "Test Forum".to_string(),
        "Ivvor".to_string(),
        false,
    );
    let board = boards.map.get(&owner_vk).expect("board created").clone();
    let profile_id = profile_sk.member_id();
    assert_ne!(profile_id, board.current_owner_id());

    // Default on creation: split-owner profile displays Owner badge publicly.
    assert_eq!(
        board.board_state.configuration.configuration.owner_display_badge,
        OwnerDisplayBadge::Member(profile_id)
    );
    assert!(board.is_public_owner_member(profile_id));

    // Another node (spectator/member view without owner_sk) also sees Owner badge!
    let mut remote_view = board.clone();
    remote_view.owner_sk = None;
    remote_view.self_sk = gen_key();
    remote_view.spectator = true;
    assert!(remote_view.is_public_owner_member(profile_id));

    // When owner hides the badge, both owner view and remote view hide Owner badge
    // so the split-owner profile displays as Admin.
    let mut hidden_board = board.clone();
    let mut cfg = hidden_board.board_state.configuration.configuration.clone();
    cfg.owner_display_badge = OwnerDisplayBadge::Hidden;
    cfg.configuration_version += 1;
    hidden_board.board_state.configuration =
        AuthorizedConfigurationV1::new(cfg, hidden_board.owner_key());
    assert!(!hidden_board.is_public_owner_member(profile_id));

    let mut remote_hidden = hidden_board.clone();
    remote_hidden.owner_sk = None;
    remote_hidden.self_sk = gen_key();
    assert!(!remote_hidden.is_public_owner_member(profile_id));
}
