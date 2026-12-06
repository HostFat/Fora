//! Board membership, admin revocation, and category secret distribution helpers.

use crate::components::app::{mark_needs_sync, BOARDS};
use dioxus::logger::tracing::{error, info};
use dioxus::prelude::ReadableExt;
use fora_core::board_state::admin::{AdminsDelta, AuthorizedAdminRevocation};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use fora_core::crypto::KeySetId;
use freenet_scaffold::ComposableState;

/// Membership and member-info records that put this client back on the board
/// after it was pruned or banned. `None` when it is already a member or has no
/// stored signed membership.
pub(crate) fn self_membership_delta(
    board_data: &crate::board_data::BoardData,
) -> Option<(
    fora_core::board_state::member::MembersDelta,
    fora_core::board_state::member_info::AuthorizedMemberInfo,
)> {
    let self_id = board_data.self_sk.member_id();
    let is_in_members = board_data.self_sk.key_set_id() == board_data.current_owner_key()
        || board_data
            .board_state
            .members
            .members
            .iter()
            .any(|member| member.member.id() == self_id);
    if is_in_members {
        return None;
    }
    let authorized_member = board_data.self_authorized_member.as_ref()?;
    let current_member_ids: std::collections::HashSet<_> = board_data
        .board_state
        .members
        .members
        .iter()
        .map(|member| member.member.id())
        .collect();
    let mut members_to_add = vec![authorized_member.clone()];
    // A token join carries its own join_proof; replaying a stale invite chain
    // on top of it makes the membership delta fail verification.
    if authorized_member.member.join_proof.is_none() {
        for chain_member in &board_data.invite_chain {
            if !current_member_ids.contains(&chain_member.member.id()) {
                members_to_add.push(chain_member.clone());
            }
        }
    }

    use fora_core::board_state::member_info::{AuthorizedMemberInfo, MemberInfo};
    let authorized_info: AuthorizedMemberInfo =
        if let Some(stored_info) = board_data.self_member_info.as_ref() {
            stored_info.clone()
        } else {
            use fora_core::board_state::privacy::SealedBytes;
            let member_id = self_id;
            let existing_version = board_data
                .board_state
                .member_info
                .member_info
                .iter()
                .find(|info| info.member_info.member_id == member_id)
                .map(|info| info.member_info.version)
                .unwrap_or(0);
            AuthorizedMemberInfo::new_with_member_key(
                MemberInfo {
                    member_id,
                    version: existing_version,
                    preferred_nickname: SealedBytes::public("Member".to_string().into_bytes()),
                },
                &board_data.self_sk,
            )
        };

    Some((
        fora_core::board_state::member::MembersDelta::new(members_to_add),
        authorized_info,
    ))
}

/// Remove an admin's rights.
///
/// Only the board owner can do this: the revocation is signed with the owner's
/// key and is permanent for that member.
pub fn revoke_admin(member_id: MemberId) -> Result<(), String> {
    use crate::components::app::CURRENT_BOARD;

    let (current_board, owner_sk, board_state_clone, generation, appointed_at) = {
        let current_board_read = CURRENT_BOARD.read();
        let boards_read = BOARDS.read();

        let current_board = current_board_read.owner_key.ok_or("No forum selected")?;
        let board_data = boards_read
            .map
            .get(&current_board)
            .ok_or("Forum not found")?;

        if !board_data.is_current_owner() {
            return Err("Only the forum owner can remove an admin".to_string());
        }

        let appointed_at = board_data
            .board_state
            .admin
            .admins
            .iter()
            .find(|a| a.admin.id() == member_id)
            .map(|a| a.admin.effective_appointed_at());

        (
            current_board,
            board_data.owner_key().clone(),
            board_data.board_state.clone(),
            board_data.board_state.admin.next_generation(&member_id),
            appointed_at,
        )
    };

    let revocation = AuthorizedAdminRevocation::new_at_with_appointment(
        member_id,
        generation,
        crate::util::get_current_system_time(),
        appointed_at,
        &owner_sk,
    );
    let delta = ChatBoardStateV1Delta {
        admin: Some(AdminsDelta::revocation(vec![revocation])),
        ..Default::default()
    };

    let mut apply_error: Option<String> = None;
    BOARDS.with_mut(|boards| {
        if let Some(board_data) = boards.map.get_mut(&current_board) {
            match board_data.board_state.apply_delta(
                &board_state_clone,
                &ChatBoardParametersV1 {
                    owner: current_board,
                },
                &Some(delta),
            ) {
                Ok(_) => mark_needs_sync(current_board),
                Err(e) => apply_error = Some(e),
            }
        }
    });

    match apply_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Grant or revoke an existing admin's permission to edit the board news banner.
///
/// Only the current board owner can issue this update.
pub fn set_admin_can_edit_news(member_id: MemberId, can_edit_news: bool) -> Result<(), String> {
    use crate::components::app::CURRENT_BOARD;
    use fora_core::board_state::admin::{Admin, AuthorizedAdmin};

    let (current_board, owner_sk, board_state_clone, generation, appointed_at) = {
        let current_board_read = CURRENT_BOARD.read();
        let boards_read = BOARDS.read();

        let current_board = current_board_read.owner_key.ok_or("No forum selected")?;
        let board_data = boards_read
            .map
            .get(&current_board)
            .ok_or("Forum not found")?;

        if !board_data.is_current_owner() {
            return Err("Only the forum owner can update admin permissions".to_string());
        }
        let existing_admin = board_data
            .board_state
            .admin
            .admins
            .iter()
            .find(|a| a.admin.id() == member_id)
            .ok_or_else(|| "Member is not currently an admin".to_string())?;

        (
            current_board,
            board_data.owner_key().clone(),
            board_data.board_state.clone(),
            board_data.board_state.admin.next_generation(&member_id),
            Some(existing_admin.admin.effective_appointed_at()),
        )
    };

    let admin = Admin {
        member_id,
        generation,
        signed_at: crate::util::get_current_system_time(),
        appointed_at,
        can_edit_news,
    };
    let authorized_admin = AuthorizedAdmin::new(admin, &owner_sk);
    let delta = ChatBoardStateV1Delta {
        admin: Some(AdminsDelta::new(vec![authorized_admin])),
        ..Default::default()
    };

    let mut apply_error: Option<String> = None;
    BOARDS.with_mut(|boards| {
        if let Some(board_data) = boards.map.get_mut(&current_board) {
            match board_data.board_state.apply_delta(
                &board_state_clone,
                &ChatBoardParametersV1 {
                    owner: current_board,
                },
                &Some(delta),
            ) {
                Ok(_) => mark_needs_sync(current_board),
                Err(e) => apply_error = Some(e),
            }
        }
    });

    match apply_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Update or toggle the forum's top news banner.
///
/// Allowed for the active board owner or any active admin whom the owner has
/// explicitly granted `can_edit_news`.
pub fn save_board_notice(
    board_vk: KeySetId,
    enabled: bool,
    show_label: bool,
    text: String,
) -> Result<(), String> {
    use fora_core::board_state::notice::{
        AuthorizedBoardNoticeV1, BoardNoticeV1, OptionalBoardNoticeV1, MAX_BOARD_NOTICE_BYTES,
    };
    use fora_core::board_state::privacy::{PrivacyMode, SealedBytes};
    use fora_core::board_state::roles::AuthorityProof;

    let trimmed = text.trim();
    if enabled && trimmed.is_empty() {
        return Err("Enter a news message before enabling the banner.".to_string());
    }
    if trimmed.len() > MAX_BOARD_NOTICE_BYTES {
        return Err(format!(
            "News banner is too long ({} / {} bytes).",
            trimmed.len(),
            MAX_BOARD_NOTICE_BYTES
        ));
    }

    let (board_state_clone, entry) = {
        let boards_read = BOARDS.read();
        let board_data = boards_read
            .map
            .get(&board_vk)
            .ok_or("Forum not found")?;

        if !board_data.can_edit_news() {
            return Err(
                "Only the forum owner or an authorized admin can edit the news banner.".to_string(),
            );
        }

        let sealed_text = match board_data.board_state.configuration.configuration.privacy_mode {
            PrivacyMode::Public => SealedBytes::public(trimmed.as_bytes().to_vec()),
            PrivacyMode::Private => {
                let (secret, version) = board_data
                    .get_secret()
                    .ok_or("Private forum encryption key is not available yet.")?;
                crate::util::ecies::seal_bytes(trimmed.as_bytes(), secret, version)
            }
        };

        let notice = BoardNoticeV1 {
            enabled,
            text: sealed_text,
            version: board_data.board_state.notice.next_version(),
            updated_at: crate::util::get_current_system_time(),
            show_label,
        };

        let entry = if board_data.is_active_owner() {
            let owner_sk = board_data.owner_key().clone();
            if owner_sk.key_set_id() == board_vk {
                AuthorizedBoardNoticeV1::new(notice, &owner_sk)
            } else {
                AuthorizedBoardNoticeV1::new_by(notice, &owner_sk, None)
            }
        } else {
            let self_id = board_data.self_sk.member_id();
            let admin_record = board_data
                .board_state
                .admin
                .admins
                .iter()
                .find(|a| a.admin.id() == self_id && a.admin.can_edit_news)
                .cloned()
                .ok_or("Your admin account is not authorized to edit the news banner.")?;
            let proof = AuthorityProof {
                admin: Some(admin_record),
                grant: None,
            };
            AuthorizedBoardNoticeV1::new_by(notice, &board_data.self_sk, Some(proof))
        };

        (board_data.board_state.clone(), entry)
    };

    let delta = ChatBoardStateV1Delta {
        notice: Some(OptionalBoardNoticeV1(Some(entry))),
        ..Default::default()
    };

    let mut apply_error: Option<String> = None;
    BOARDS.with_mut(|boards| {
        if let Some(board_data) = boards.map.get_mut(&board_vk) {
            match board_data.board_state.apply_delta(
                &board_state_clone,
                &ChatBoardParametersV1 { owner: board_vk },
                &Some(delta),
            ) {
                Ok(_) => mark_needs_sync(board_vk),
                Err(e) => apply_error = Some(e),
            }
        }
    });

    match apply_error {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Hand per-category secrets to members who are now in an allowed role.
///
/// Only the owner signs these records, so this is a no-op on other clients.
/// Returns true when a delta was applied and should be pushed to the network.
pub fn distribute_category_secrets(owner: KeySetId) -> bool {
    let mut distributed = false;
    BOARDS.with_mut(|boards| {
        let Some(board_data) = boards.map.get_mut(&owner) else {
            return;
        };
        let Some(delta) = board_data.generate_missing_category_secrets() else {
            return;
        };
        let state_before = board_data.board_state.clone();
        let params = ChatBoardParametersV1 { owner };
        match board_data.board_state.apply_delta(
            &state_before,
            &params,
            &Some(ChatBoardStateV1Delta {
                category_secrets: Some(delta),
                ..Default::default()
            }),
        ) {
            Ok(_) => {
                info!("Distributed category secrets to new members");
                board_data.decrypt_category_secrets();
                mark_needs_sync(owner);
                distributed = true;
            }
            Err(e) => error!("Failed to distribute category secrets: {}", e),
        }
    });
    distributed
}
