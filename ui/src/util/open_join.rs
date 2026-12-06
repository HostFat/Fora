//! Open Public Join helper: join a public board without an invite link by
//! presenting a verified global Identity PoW, Viso `ante` proof, or GhostKey
//! donation bypass.

use crate::board_data::IdentityProfile;
use crate::components::app::chat_delegate::save_boards_and_wait;
use crate::components::app::{mark_needs_sync, BOARDS};
use crate::util::get_current_system_time;
use dioxus::prelude::*;
use fora_core::board_state::member::{AuthorizedMember, Member, MemberId, MembersDelta};
use fora_core::board_state::member_info::{AuthorizedMemberInfo, MemberInfo};
use fora_core::board_state::privacy::{PrivacyMode, SealedBytes};
use fora_core::board_state::rate_limit::system_time_ms;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1Delta};
use fora_core::crypto::KeySetId;
use freenet_scaffold::ComposableState;

/// Join a public board that has `open_join_enabled = true`, upgrading the local
/// spectator `BoardData` into a full member and syncing the signed delta +
/// member shard entry to Freenet.
pub async fn join_public_board_open(
    owner_vk: KeySetId,
    profile: IdentityProfile,
    nickname: String,
    include_ghostkey: bool,
    include_viso: bool,
) -> Result<(), String> {
    let nickname = nickname.trim().to_string();
    if nickname.is_empty() {
        return Err("Please choose a nickname.".to_string());
    }

    let (parent_state, config) = {
        let boards = BOARDS.peek();
        let board = boards
            .map
            .get(&owner_vk)
            .ok_or_else(|| "Forum not loaded yet.".to_string())?;
        (
            board.board_state.clone(),
            board.board_state.configuration.configuration.clone(),
        )
    };

    if config.privacy_mode != PrivacyMode::Public {
        return Err("Open join is only available on public forums.".to_string());
    }
    if !config.open_join_enabled {
        return Err("Open join is not enabled on this forum.".to_string());
    }
    if nickname.len() > config.max_nickname_size {
        return Err(format!(
            "Nickname is too long (max {} bytes).",
            config.max_nickname_size
        ));
    }

    let member_sk = profile.signing_key.clone();
    let member_vk = member_sk.verifying_key();
    let member_id = MemberId::from(&member_vk);
    let owner_id = MemberId::from(&owner_vk);
    let joined_at = system_time_ms(get_current_system_time());

    let credential = profile.build_open_join_credential(include_ghostkey, include_viso, joined_at);
    // Validate locally against board policy before modifying board state.
    credential.verify_against_policy(
        &member_id,
        config.min_identity_pow_bits,
        config.ghostkey_bypass_min_usd,
        config.ghostkey_only_join,
    )?;

    let member = Member {
        owner_member_id: owner_id,
        invited_by: member_id,
        member_vk: member_vk.clone(),
        join_proof: None,
        open_join: Some(credential),
    };
    let authorized_member = AuthorizedMember::new(member, &member_sk);

    let next_version = parent_state
        .member_info
        .member_info
        .iter()
        .filter(|i| i.member_info.member_id == member_id)
        .map(|i| i.member_info.version)
        .max()
        .map(|v| v.saturating_add(1))
        .unwrap_or(0);
    let member_info = MemberInfo {
        member_id,
        version: next_version,
        preferred_nickname: SealedBytes::public(nickname.into_bytes()),
    };
    let authorized_info = AuthorizedMemberInfo::new_with_member_key(member_info, &member_sk);

    let delta = ChatBoardStateV1Delta {
        members: Some(MembersDelta::new(vec![authorized_member.clone()])),
        member_info: Some(vec![authorized_info.clone()]),
        ..Default::default()
    };
    let params = ChatBoardParametersV1 { owner: owner_vk };

    let profile_id = profile.id.clone();
    let mut apply_err = None;
    BOARDS.with_mut(|boards| {
        let Some(board) = boards.map.get_mut(&owner_vk) else {
            apply_err = Some("Forum disappeared while joining.".to_string());
            return;
        };
        let mut candidate_state = board.board_state.clone();
        if let Err(e) = candidate_state.apply_delta(&board.board_state, &params, &Some(delta)) {
            apply_err = Some(format!("Failed to join forum: {e}"));
            return;
        }
        board.board_state = candidate_state;
        board.spectator = false;
        board.self_sk = member_sk.clone();
        board.profile_id = Some(profile_id);
        board.self_authorized_member = Some(authorized_member.clone());
        board.invite_chain.clear();
        board.self_member_info = Some(authorized_info.clone());
        boards.remember_profile(profile);
        boards.mark_board_joined(owner_vk, joined_at);
    });
    if let Some(err) = apply_err {
        return Err(err);
    }

    // Mirror signing key into delegate, persist boards, push profile & member shards, and sync board.
    let _ = crate::signing::migrate_signing_key(owner_vk.to_bytes(), &member_sk).await;
    let _ = save_boards_and_wait().await;
    mark_needs_sync(owner_vk);
    let profile_info_for_shard = authorized_info.clone();
    crate::util::safe_spawn_local(async move {
        if let Err(e) = crate::components::app::profile_contract::record_member_info(
            owner_vk,
            profile_info_for_shard,
            member_vk,
        )
        .await
        {
            dioxus::logger::tracing::warn!(
                "Failed to record member profile info on open join: {e}"
            );
        }
    });
    let shard_entry = BOARDS.peek().map.get(&owner_vk).map(|board| {
        crate::components::app::member_contract::build_member_shard_entry(board, authorized_member)
    });
    if let Some(entry) = shard_entry {
        crate::util::safe_spawn_local(async move {
            let _ =
                crate::components::app::member_contract::record_member(owner_vk, entry).await;
        });
    }
    Ok(())
}
