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

    let mut credential =
        profile.build_open_join_credential(include_ghostkey, include_viso, joined_at);

    // If the board rotated to an open-join epoch > 0, bind the credential to
    // the current epoch + owner-signed nonce and grind epoch-bound PoW when
    // required (unless bypassed by a qualifying GhostKey).
    if config.open_join_epoch > 0 {
        let epoch_nonce = config
            .open_join_epoch_nonce
            .ok_or_else(|| "Forum open-join epoch is missing its signed nonce.".to_string())?;
        credential.open_join_epoch = config.open_join_epoch;
        credential.open_join_epoch_nonce = Some(epoch_nonce);

        let verified_base = credential.verify_against_policy(
            &member_id,
            0,
            config.ghostkey_bypass_min_usd,
            config.ghostkey_only_join,
        )?;
        let ghostkey_bypass_ok = match (config.ghostkey_bypass_min_usd, &verified_base.ghostkey) {
            (Some(min_usd), Some(gk)) if min_usd >= 1 => gk.amount_usd >= min_usd,
            _ => false,
        };
        if config.min_identity_pow_bits > 0 && !config.ghostkey_only_join && !ghostkey_bypass_ok {
            let mut cursor = 0u64;
            let found_nonce = loop {
                if let Some((found, _)) =
                    fora_core::board_state::identity_proof::grind_open_join_epoch_pow_chunk(
                        &owner_vk,
                        &member_id,
                        config.open_join_epoch,
                        &epoch_nonce,
                        config.min_identity_pow_bits,
                        cursor,
                        16_384,
                    )
                {
                    break found;
                }
                cursor = cursor.wrapping_add(16_384);
                crate::util::sleep(std::time::Duration::from_millis(0)).await;
            };
            credential.epoch_pow_nonce = Some(found_nonce);
        }
    }

    // Validate locally against board policy before modifying board state.
    credential.verify_open_join_admission(&owner_vk, &member_id, &config, None)?;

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

/// Governance action for closing or cleaning up Open Join without relying on a
/// wall clock.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OpenJoinGovernanceAction {
    /// Disable new open-join admissions while grandfathering all current
    /// unpromoted open-join members via per-bucket BLAKE3 Merkle roots (Mode A).
    CloseKeepExisting {
        ghostkey_only: bool,
        ghostkey_min_usd: Option<u32>,
    },
    /// Disable open-join admissions and clear grandfathered roots so unpromoted
    /// open-join members can no longer post and are purged from shards (Mode B).
    CloseBlockUnpromoted {
        ghostkey_only: bool,
        ghostkey_min_usd: Option<u32>,
    },
    /// Anti-attack cleanup: increment `open_join_epoch` with a fresh 128-bit
    /// nonce, optionally grandfathering active contributors / GhostKey holders,
    /// and purge all remaining unapproved open-join bots across all 64 shards.
    RotateAndClean {
        keep_contributors: bool,
        keep_open_join_enabled: bool,
    },
}

/// Apply an owner-signed Open-Join close or anti-attack cleanup action and push
/// the updated configuration + grandfathered IDs to all 64 member shards.
/// Returns `(grandfathered_member_count, shards_updated)`.
pub async fn apply_open_join_governance_action(
    owner_vk: KeySetId,
    action: OpenJoinGovernanceAction,
) -> Result<(usize, usize), String> {
    // Ensure all 64 member shards have been requested so the snapshot covers
    // every existing open-join member on the forum.
    crate::components::app::member_contract::load_all_member_shards(owner_vk).await;
    crate::util::sleep(std::time::Duration::from_millis(300)).await;

    let (board_snapshot, is_owner) = {
        let boards = BOARDS.peek();
        let Some(board) = boards.map.get(&owner_vk) else {
            return Err("Forum not found.".to_string());
        };
        (board.clone(), board.is_active_owner())
    };
    if !is_owner {
        return Err("Only the forum owner can change open-join policy.".to_string());
    }
    if board_snapshot.board_state.configuration.configuration.privacy_mode != PrivacyMode::Public {
        return Err("Open join is only available on public forums.".to_string());
    }

    let all_oj_by_bucket = crate::components::app::member_contract::collect_open_join_members_by_bucket(
        owner_vk,
        &board_snapshot,
    );

    // Collect authors with at least one visible topic in the board/section
    // index OR a verified GhostKey credential (used by RotateAndClean).
    let mut contributors: std::collections::HashSet<MemberId> = std::collections::HashSet::new();
    for entry in &board_snapshot.board_state.topics.entries {
        if !board_snapshot
            .board_state
            .topics
            .is_hidden(&entry.entry.topic_id)
        {
            contributors.insert(entry.entry.author);
        }
    }
    for m in &board_snapshot.board_state.members.members {
        if m.member
            .open_join
            .as_ref()
            .and_then(|oj| oj.ghostkey_fingerprint_if_valid())
            .is_some()
        {
            contributors.insert(m.member.id());
        }
    }
    for ids in all_oj_by_bucket.values() {
        for id in ids {
            if let Some(entry) =
                crate::components::app::member_contract::cached_member_entry(owner_vk, *id)
            {
                if entry
                    .member
                    .member
                    .open_join
                    .as_ref()
                    .and_then(|oj| oj.ghostkey_fingerprint_if_valid())
                    .is_some()
                {
                    contributors.insert(*id);
                }
            }
        }
    }

    let grandfathered_by_bucket: std::collections::BTreeMap<u16, Vec<MemberId>> = match action {
        OpenJoinGovernanceAction::CloseKeepExisting { .. } => all_oj_by_bucket,
        OpenJoinGovernanceAction::CloseBlockUnpromoted { .. } => std::collections::BTreeMap::new(),
        OpenJoinGovernanceAction::RotateAndClean {
            keep_contributors, ..
        } => {
            if !keep_contributors {
                std::collections::BTreeMap::new()
            } else {
                let mut filtered = std::collections::BTreeMap::new();
                for (bucket, ids) in all_oj_by_bucket {
                    let kept: Vec<MemberId> = ids
                        .into_iter()
                        .filter(|id| contributors.contains(id))
                        .collect();
                    if !kept.is_empty() {
                        filtered.insert(bucket, kept);
                    }
                }
                filtered
            }
        }
    };

    let mut roots: std::collections::BTreeMap<u16, [u8; 32]> = std::collections::BTreeMap::new();
    let mut gf_total = 0usize;
    for (bucket, ids) in &grandfathered_by_bucket {
        if let Some(root) =
            fora_core::board_state::identity_proof::compute_open_join_merkle_root(ids)
        {
            roots.insert(*bucket, root);
            gf_total += ids.len();
        }
    }

    let mut new_cfg = board_snapshot.board_state.configuration.configuration.clone();
    new_cfg.configuration_version = new_cfg.configuration_version.saturating_add(1);
    new_cfg.updated_at = get_current_system_time();
    new_cfg.open_join_grandfathered_roots = roots;

    match action {
        OpenJoinGovernanceAction::CloseKeepExisting {
            ghostkey_only,
            ghostkey_min_usd,
        }
        | OpenJoinGovernanceAction::CloseBlockUnpromoted {
            ghostkey_only,
            ghostkey_min_usd,
        } => {
            new_cfg.open_join_enabled = false;
            new_cfg.ghostkey_only_join = ghostkey_only;
            new_cfg.allow_invites_without_ghostkey = false;
            if ghostkey_only && new_cfg.ghostkey_bypass_min_usd.is_none() {
                new_cfg.ghostkey_bypass_min_usd = Some(ghostkey_min_usd.unwrap_or(1).max(1));
            }
        }
        OpenJoinGovernanceAction::RotateAndClean {
            keep_open_join_enabled,
            ..
        } => {
            new_cfg.open_join_enabled = keep_open_join_enabled;
            new_cfg.open_join_epoch = new_cfg.open_join_epoch.saturating_add(1);
            let mut nonce = [0u8; 16];
            let _ = getrandom::getrandom(&mut nonce);
            new_cfg.open_join_epoch_nonce = Some(nonce);
        }
    }

    new_cfg.validate()?;
    let required_algs = new_cfg.required_sig_algs()?;
    let owner_sk = board_snapshot.owner_key().clone();
    let auth_cfg = fora_core::board_state::configuration::AuthorizedConfigurationV1::new_with_algs(
        new_cfg,
        &owner_sk,
        &required_algs,
    );
    let transfers = crate::components::app::member_contract::ownership_proof_for(&board_snapshot);

    let delta = ChatBoardStateV1Delta {
        configuration: Some(auth_cfg.clone()),
        ..Default::default()
    };
    let params = ChatBoardParametersV1 { owner: owner_vk };

    let mut apply_err = None;
    BOARDS.with_mut(|boards| {
        let Some(board) = boards.map.get_mut(&owner_vk) else {
            apply_err = Some("Forum disappeared while updating open-join policy.".to_string());
            return;
        };
        let mut candidate = board.board_state.clone();
        if let Err(e) = candidate.apply_delta(&board.board_state, &params, &Some(delta)) {
            apply_err = Some(format!("Failed to apply open-join policy: {e}"));
            return;
        }
        board.board_state = candidate;
    });
    if let Some(err) = apply_err {
        return Err(err);
    }

    let _ = save_boards_and_wait().await;
    mark_needs_sync(owner_vk);

    let shards_updated =
        crate::components::app::member_contract::publish_open_join_policy_to_shards(
            owner_vk,
            auth_cfg,
            transfers,
            grandfathered_by_bucket,
        )
        .await?;

    Ok((gf_total, shards_updated))
}

/// Promote/sponsor an existing Open-Join member to a permanent full invited
/// member signed by the active owner or an authorized member/admin. Preserves
/// the member's exact `MemberId`, nickname, history, and GhostKey/Viso binding,
/// making them immune to Open-Join shutdowns or epoch purges.
pub async fn promote_open_join_member(
    owner_vk: KeySetId,
    target_member_id: MemberId,
) -> Result<(), String> {
    let (board_snapshot, target_member) = {
        let boards = BOARDS.peek();
        let Some(board) = boards.map.get(&owner_vk) else {
            return Err("Forum not found.".to_string());
        };
        let target = crate::components::app::member_contract::cached_member_entry(
            owner_vk,
            target_member_id,
        )
        .map(|e| e.member)
        .or_else(|| {
            board
                .board_state
                .members
                .members
                .iter()
                .find(|m| m.member.id() == target_member_id)
                .cloned()
        })
        .ok_or_else(|| "Member record not found on this forum.".to_string())?;
        (board.clone(), target)
    };

    if target_member.member.invited_by != target_member_id
        || target_member.member.join_proof.is_some()
        || target_member.member.open_join.is_none()
    {
        return Err("This member is already a full member.".to_string());
    }

    let signer_sk = if board_snapshot.is_active_owner() {
        board_snapshot.owner_key().clone()
    } else if board_snapshot.is_active_admin() {
        board_snapshot.self_sk.clone()
    } else {
        return Err("Only the forum owner or an admin can promote open-join members.".to_string());
    };
    let signer_id = signer_sk.member_id();
    let owner_id = MemberId::from(&owner_vk);

    let promoted = AuthorizedMember::new(
        Member {
            owner_member_id: owner_id,
            invited_by: signer_id,
            member_vk: target_member.member.member_vk.clone(),
            join_proof: None,
            open_join: target_member.member.open_join.clone(),
        },
        &signer_sk,
    );

    let delta = ChatBoardStateV1Delta {
        members: Some(MembersDelta::new(vec![promoted.clone()])),
        ..Default::default()
    };
    let params = ChatBoardParametersV1 { owner: owner_vk };

    let mut apply_err = None;
    BOARDS.with_mut(|boards| {
        let Some(board) = boards.map.get_mut(&owner_vk) else {
            apply_err = Some("Forum disappeared while promoting member.".to_string());
            return;
        };
        let mut candidate = board.board_state.clone();
        if let Err(e) = candidate.apply_delta(&board.board_state, &params, &Some(delta)) {
            apply_err = Some(format!("Failed to promote member: {e}"));
            return;
        }
        board.board_state = candidate;
    });
    if let Some(err) = apply_err {
        return Err(err);
    }

    let _ = save_boards_and_wait().await;
    mark_needs_sync(owner_vk);

    let shard_entry = BOARDS.peek().map.get(&owner_vk).map(|board| {
        crate::components::app::member_contract::build_member_shard_entry(board, promoted)
    });
    if let Some(entry) = shard_entry {
        crate::components::app::member_contract::record_member(owner_vk, entry).await?;
    }
    Ok(())
}
