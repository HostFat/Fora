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
    /// Snapshot and grandfather all currently known unpromoted open-join
    /// members (across shards, inline state, and loaded section pages),
    /// optionally raising `min_identity_pow_bits` in the same signed config
    /// update so existing members are never locked out.
    GrandfatherAndSetPow {
        min_identity_pow_bits: Option<u8>,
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
        OpenJoinGovernanceAction::CloseKeepExisting { .. }
        | OpenJoinGovernanceAction::GrandfatherAndSetPow { .. } => all_oj_by_bucket,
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
        OpenJoinGovernanceAction::GrandfatherAndSetPow {
            min_identity_pow_bits,
        } => {
            if let Some(bits) = min_identity_pow_bits {
                new_cfg.min_identity_pow_bits =
                    bits.min(fora_core::board_state::identity_proof::MAX_IDENTITY_POW_BITS);
            }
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

/// Whether the active viewer on `board` is allowed to promote/sponsor an existing
/// Open-Join newcomer to a permanent full member (Option 2A):
/// - Owner & active Admins: always allowed.
/// - Regular full members (invited, token-joined, or already-promoted ex-PoW — NEVER
///   unpromoted self-open-join newcomers, and not suspended/banned): allowed when
///   `personal_invites_enabled` is turned on by the forum Owner.
pub fn can_viewer_promote_open_join(
    board: &crate::board_data::BoardData,
    viewing_as_member: bool,
) -> bool {
    if board.spectator {
        return false;
    }
    if !viewing_as_member && (board.is_active_owner() || board.is_active_admin()) {
        return true;
    }
    if !board.board_state.configuration.configuration.personal_invites_enabled {
        return false;
    }
    let self_id = board.self_sk.member_id();
    let is_banned = board
        .board_state
        .bans
        .0
        .iter()
        .any(|b| b.ban.banned_user == self_id);
    if is_banned || board.is_suspended_now() {
        return false;
    }
    // Check active member record (from local `self_authorized_member`, shard cache, or root).
    let self_record = board
        .self_authorized_member
        .clone()
        .or_else(|| crate::components::app::member_contract::cached_member_entry(board.owner_vk, self_id).map(|e| e.member))
        .or_else(|| {
            board
                .board_state
                .members
                .members
                .iter()
                .find(|m| m.member.id() == self_id)
                .cloned()
        });
    match self_record {
        Some(m) => !is_self_open_join_member(&m),
        None => board.is_active_owner(),
    }
}

/// Promote/sponsor an existing Open-Join member to a permanent full invited
/// member signed by the active owner, an admin, or (when `personal_invites_enabled`
/// is on) any permanent full member. Preserves the member's exact `MemberId`,
/// nickname, history, and GhostKey/Viso binding, making them immune to Open-Join
/// shutdowns or epoch purges while anchoring them into the sponsor's invite tree.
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

    let viewing_as_member = crate::components::app::view_as_member();
    if !can_viewer_promote_open_join(&board_snapshot, viewing_as_member) {
        return Err(
            "Only full members (when member invites are enabled), admins, or the owner can sponsor open-join newcomers."
                .to_string(),
        );
    }

    let signer_sk = if !viewing_as_member && board_snapshot.is_active_owner() {
        board_snapshot.owner_key().clone()
    } else {
        board_snapshot.self_sk.clone()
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

    // Include any missing ancestor records from the sponsor's invite chain so
    // slim-root forums can verify the full invite chain when applying the delta.
    let mut delta_members = vec![promoted.clone()];
    if signer_id != owner_id && !board_snapshot.is_active_owner() {
        let mut needed = Vec::new();
        if let Some(self_m) = board_snapshot
            .self_authorized_member
            .clone()
            .or_else(|| {
                crate::components::app::member_contract::cached_member_entry(owner_vk, signer_id)
                    .map(|e| e.member)
            })
        {
            needed.push(self_m);
        }
        needed.extend(board_snapshot.invite_chain.iter().cloned());
        for anc in needed {
            let aid = anc.member.id();
            let already_in_root = board_snapshot
                .board_state
                .members
                .members
                .iter()
                .any(|m| m.member.id() == aid && !is_self_open_join_member(m));
            if !already_in_root && !delta_members.iter().any(|m| m.member.id() == aid) {
                delta_members.push(anc);
            }
        }
    }

    let delta = ChatBoardStateV1Delta {
        members: Some(MembersDelta::new(delta_members)),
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

/// True when `member` is a self-signed open-join membership record (not
/// owner/member-invited and not token-joined).
pub fn is_self_open_join_member(member: &AuthorizedMember) -> bool {
    member.member.invited_by == member.member.id()
        && member.member.join_proof.is_none()
        && member.member.open_join.is_some()
}

/// Choose the strongest / most-valid `AuthorizedMember` record among local,
/// inline, and shard candidates for a single `MemberId` under `cfg`.
///
/// Precedence:
/// 1. Any promoted / invited / token-joined full member beats self-open-join.
/// 2. Among self-open-join records, one that passes `verify_open_join_admission`
///    against the board's current `cfg` (+ optional `grandfathered_proof`) beats
///    stale records (e.g. an upgraded 18-bit record beats a stale 16-bit record).
/// 3. Tie-breakers: valid GhostKey > higher effective PoW bits > newer `joined_at`.
pub fn pick_best_member_record(
    owner_vk: KeySetId,
    cfg: &fora_core::board_state::configuration::Configuration,
    grandfathered_proof: Option<&fora_core::board_state::identity_proof::OpenJoinMerkleProofV1>,
    candidates: impl IntoIterator<Item = AuthorizedMember>,
) -> Option<AuthorizedMember> {
    let score = |m: &AuthorizedMember| -> (u8, bool, u8, i64) {
        if !is_self_open_join_member(m) {
            return (2, true, u8::MAX, i64::MAX);
        }
        let Some(oj) = &m.member.open_join else {
            return (0, false, 0, 0);
        };
        let member_id = m.member.id();
        let valid_now = oj
            .verify_open_join_admission(&owner_vk, &member_id, cfg, grandfathered_proof)
            .is_ok();
        let tier = if valid_now { 1 } else { 0 };
        let has_gk = oj.ghostkey_fingerprint_if_valid().is_some();
        let native_bits = oj
            .pow
            .as_ref()
            .map(|p| fora_core::board_state::identity_proof::identity_pow_bits(&member_id, p.nonce))
            .unwrap_or(0);
        let viso_bits = oj
            .viso
            .as_ref()
            .and_then(|v| v.verify(&member_id).ok().flatten())
            .unwrap_or(0);
        let eff_bits = native_bits.max(viso_bits);
        (tier, has_gk, eff_bits, oj.joined_at)
    };
    candidates.into_iter().max_by_key(score)
}

fn shard_entry_tie(
    e: &fora_core::board_state::member_shards::MemberShardEntryV1,
) -> (u8, [u8; 32], [u8; 32]) {
    let priority = if e.is_self_open_join() { 1u8 } else { 0u8 };
    let sig = fora_core::crypto::sig_tie_hash(&e.member.signature);
    let mut bytes = Vec::new();
    let _ = ciborium::ser::into_writer(e, &mut bytes);
    (priority, sig, *blake3::hash(&bytes).as_bytes())
}

/// Sign an upgraded open-join `AuthorizedMember` with the member's existing
/// `self_sk`, nudging `joined_at` by +1ms if needed so its `member_shard`
/// `entry_tie` strictly beats any stale self-open-join entry already in the
/// shard (guaranteeing deterministic replacement without contract changes).
fn sign_upgraded_open_join_member(
    board: &crate::board_data::BoardData,
    mut credential: fora_core::board_state::identity_proof::OpenJoinCredentialV1,
) -> AuthorizedMember {
    let member_vk = board.self_sk.verifying_key();
    let member_id = MemberId::from(&member_vk);
    let owner_id = MemberId::from(&board.owner_vk);
    let existing_shard_tie = crate::components::app::member_contract::cached_member_entry(
        board.owner_vk,
        member_id,
    )
    .filter(|e| e.is_self_open_join())
    .map(|e| shard_entry_tie(&e));

    let mut chosen = AuthorizedMember::new(
        Member {
            owner_member_id: owner_id,
            invited_by: member_id,
            member_vk: member_vk.clone(),
            join_proof: None,
            open_join: Some(credential.clone()),
        },
        &board.self_sk,
    );

    if let Some(old_tie) = existing_shard_tie {
        for attempt in 0..64i64 {
            if attempt > 0 {
                credential.joined_at = credential.joined_at.saturating_add(1);
                chosen = AuthorizedMember::new(
                    Member {
                        owner_member_id: owner_id,
                        invited_by: member_id,
                        member_vk: member_vk.clone(),
                        join_proof: None,
                        open_join: Some(credential.clone()),
                    },
                    &board.self_sk,
                );
            }
            let candidate_entry = crate::components::app::member_contract::build_member_shard_entry(
                board,
                chosen.clone(),
            );
            if shard_entry_tie(&candidate_entry) < old_tie {
                break;
            }
        }
    }
    chosen
}

/// Ensure the active user's self-signed open-join membership record on
/// `owner_vk` meets the board's current `Configuration` (e.g. if the owner
/// raised `min_identity_pow_bits` from 16 to 18 after the user joined).
///
/// If the existing record fails `verify_open_join_admission`, this seamlessly:
/// 1. Adopts any promoted full-member record from shards/board if available.
/// 2. Reuses any qualifying GhostKey / Viso / stronger Identity PoW already on
///    the user's `IdentityProfile`.
/// 3. Automatically mines the required native (or epoch-bound) Identity PoW
///    without changing keys (`MemberId` stays identical), saves it to the
///    profile, re-signs `board.self_authorized_member`, persists locally, and
///    publishes the upgraded entry to `member_contract`.
pub async fn ensure_self_open_join_meets_policy<F>(
    owner_vk: KeySetId,
    cancel: std::rc::Rc<std::cell::Cell<bool>>,
    mut on_progress: F,
) -> Result<(), String>
where
    F: FnMut(crate::util::pow_miner::PowProgress),
{
    let (board, matched_profile) = {
        let boards = BOARDS.peek();
        let Some(board) = boards.map.get(&owner_vk).cloned() else {
            return Ok(());
        };
        if board.spectator || board.is_current_owner() {
            return Ok(());
        }
        let self_id = board.self_sk.member_id();
        let profile = board
            .profile_id
            .as_ref()
            .and_then(|pid| boards.profiles.iter().find(|p| p.id == *pid))
            .or_else(|| {
                boards
                    .profiles
                    .iter()
                    .find(|p| p.signing_key.member_id() == self_id)
            })
            .cloned();
        (board, profile)
    };

    let self_id = board.self_sk.member_id();
    let cfg = &board.board_state.configuration.configuration;
    if cfg.privacy_mode != PrivacyMode::Public {
        return Ok(());
    }

    let gf_proof =
        crate::components::app::member_contract::grandfathered_proof_for(owner_vk, self_id);

    // Collect all known records for self_id (inline, shard, local self_authorized_member).
    let mut candidates = Vec::new();
    if let Some(m) = board
        .board_state
        .members
        .members
        .iter()
        .find(|m| m.member.id() == self_id)
    {
        candidates.push(m.clone());
    }
    if let Some(entry) =
        crate::components::app::member_contract::cached_member_entry(owner_vk, self_id)
    {
        candidates.push(entry.member);
    }
    if let Some(m) = board
        .self_authorized_member
        .as_ref()
        .filter(|m| m.member.id() == self_id)
    {
        candidates.push(m.clone());
    }

    let Some(best) = pick_best_member_record(owner_vk, cfg, gf_proof.as_ref(), candidates) else {
        return Ok(());
    };

    // Promoted / invited / token-joined full members are never subject to open-join tightening.
    if !is_self_open_join_member(&best) {
        if board
            .self_authorized_member
            .as_ref()
            .is_none_or(is_self_open_join_member)
        {
            BOARDS.with_mut(|boards| {
                if let Some(b) = boards.map.get_mut(&owner_vk) {
                    b.self_authorized_member = Some(best);
                }
            });
        }
        return Ok(());
    }

    // Already passes current board admission (or valid grandfathered Merkle proof)!
    if let Some(oj) = &best.member.open_join {
        if oj
            .verify_open_join_admission(&owner_vk, &self_id, cfg, gf_proof.as_ref())
            .is_ok()
        {
            if board.self_authorized_member.as_ref() != Some(&best) {
                BOARDS.with_mut(|boards| {
                    if let Some(b) = boards.map.get_mut(&owner_vk) {
                        b.self_authorized_member = Some(best);
                    }
                });
            }
            return Ok(());
        }
    }

    // Open-join was disabled completely and this member was not grandfathered or promoted.
    if !cfg.open_join_enabled {
        return Err(crate::i18n::t(
            "Open join has been closed on this forum. Ask the forum owner or a member for an invite link or promotion to continue posting.",
        ));
    }

    // Build an upgraded credential keeping the exact same self_sk (MemberId) and
    // preserving the strongest PoW / GhostKey / Viso proofs from both the profile
    // and the existing membership record.
    let now = system_time_ms(get_current_system_time());
    let existing_oj = best.member.open_join.clone();
    let mut credential = if let Some(ref prof) = matched_profile {
        prof.build_open_join_credential(
            prof.ghostkey_proof.is_some(),
            prof.viso_proof.is_some(),
            now,
        )
    } else {
        fora_core::board_state::identity_proof::OpenJoinCredentialV1 {
            pow: existing_oj.as_ref().and_then(|o| o.pow.clone()),
            viso: existing_oj.as_ref().and_then(|o| o.viso.clone()),
            ghostkey: existing_oj.as_ref().and_then(|o| o.ghostkey.clone()),
            joined_at: now,
            open_join_epoch: 0,
            open_join_epoch_nonce: None,
            epoch_pow_nonce: None,
        }
    };
    // Preserve any GhostKey / Viso / higher PoW already attached to the existing member record.
    if let Some(ref old) = existing_oj {
        if credential.ghostkey.is_none() && old.ghostkey.is_some() {
            credential.ghostkey = old.ghostkey.clone();
        }
        if credential.viso.is_none() && old.viso.is_some() {
            credential.viso = old.viso.clone();
        }
        let old_bits = old
            .pow
            .as_ref()
            .map(|p| fora_core::board_state::identity_proof::identity_pow_bits(&self_id, p.nonce))
            .unwrap_or(0);
        let cur_bits = credential
            .pow
            .as_ref()
            .map(|p| fora_core::board_state::identity_proof::identity_pow_bits(&self_id, p.nonce))
            .unwrap_or(0);
        if old_bits > cur_bits {
            credential.pow = old.pow.clone();
        }
    }

    let min_usd = cfg.ghostkey_bypass_min_usd.unwrap_or(1).max(1);
    let has_valid_gk = credential
        .ghostkey
        .as_ref()
        .is_some_and(|gk| gk.verify(&self_id).is_ok_and(|v| v.amount_usd >= min_usd));
    let gk_bypass_ok =
        cfg.ghostkey_bypass_min_usd.is_some_and(|u| u >= 1) && has_valid_gk;

    if cfg.ghostkey_only_join && !has_valid_gk {
        return Err(crate::i18n::tf(
            "This forum now requires a GhostKey certificate >= ${usd}. Link a GhostKey in Device & Identities to continue posting.",
            &[("usd", &min_usd.to_string())],
        ));
    }

    let mut mined_new_native_pow: Option<fora_core::board_state::identity_proof::IdentityPowV1> =
        None;

    if cfg.open_join_epoch > 0 {
        let epoch_nonce = cfg
            .open_join_epoch_nonce
            .ok_or_else(|| "Forum open-join epoch is missing its signed nonce.".to_string())?;
        credential.open_join_epoch = cfg.open_join_epoch;
        credential.open_join_epoch_nonce = Some(epoch_nonce);
        if cfg.min_identity_pow_bits > 0 && !cfg.ghostkey_only_join && !gk_bypass_ok {
            let mut cursor = 0u64;
            let found_nonce = loop {
                if cancel.get() {
                    return Err("Cancelled.".to_string());
                }
                if let Some((found, _)) =
                    fora_core::board_state::identity_proof::grind_open_join_epoch_pow_chunk(
                        &owner_vk,
                        &self_id,
                        cfg.open_join_epoch,
                        &epoch_nonce,
                        cfg.min_identity_pow_bits,
                        cursor,
                        16_384,
                    )
                {
                    break found;
                }
                cursor = cursor.wrapping_add(16_384);
                on_progress(crate::util::pow_miner::PowProgress {
                    hashes_done: cursor,
                    target_bits: cfg.min_identity_pow_bits,
                });
                crate::util::sleep(std::time::Duration::from_millis(0)).await;
            };
            credential.epoch_pow_nonce = Some(found_nonce);
        }
    } else if cfg.min_identity_pow_bits > 0 && !cfg.ghostkey_only_join && !gk_bypass_ok {
        let native_bits = credential
            .pow
            .as_ref()
            .map(|p| fora_core::board_state::identity_proof::identity_pow_bits(&self_id, p.nonce))
            .unwrap_or(0);
        let viso_bits = credential
            .viso
            .as_ref()
            .and_then(|v| v.verify(&self_id).ok().flatten())
            .unwrap_or(0);
        if native_bits.max(viso_bits) < cfg.min_identity_pow_bits {
            let (pow, _bits) = crate::util::pow_miner::mine_identity_pow(
                self_id,
                cfg.min_identity_pow_bits,
                cancel,
                on_progress,
            )
            .await?;
            credential.pow = Some(pow.clone());
            mined_new_native_pow = Some(pow);
        }
    }

    credential.verify_open_join_admission(&owner_vk, &self_id, cfg, None)?;

    let upgraded = sign_upgraded_open_join_member(&board, credential);

    BOARDS.with_mut(|boards| {
        if let Some(ref new_pow) = mined_new_native_pow {
            if let Some(p) = boards
                .profiles
                .iter_mut()
                .find(|p| p.signing_key.member_id() == self_id)
            {
                p.identity_pow = Some(new_pow.clone());
            }
        }
        if let Some(b) = boards.map.get_mut(&owner_vk) {
            b.self_authorized_member = Some(upgraded.clone());
            if let Some(slot) = b
                .board_state
                .members
                .members
                .iter_mut()
                .find(|m| m.member.id() == self_id && is_self_open_join_member(m))
            {
                *slot = upgraded.clone();
            }
        }
    });

    let _ = save_boards_and_wait().await;
    let shard_entry = BOARDS.peek().map.get(&owner_vk).map(|b| {
        crate::components::app::member_contract::build_member_shard_entry(b, upgraded)
    });
    if let Some(entry) = shard_entry {
        crate::util::safe_spawn_local(async move {
            let _ = crate::components::app::member_contract::record_member(owner_vk, entry).await;
        });
    }
    crate::components::app::toasts::show(crate::i18n::t(
        "Forum membership proof upgraded to match current anti-spam settings.",
    ));
    Ok(())
}

/// Re-sign `self_authorized_member` on every joined public open-join forum
/// backed by `profile_id` after the user manually raises their Identity PoW or
/// links a GhostKey in Device & Identities.
pub async fn refresh_open_join_memberships_for_profile(profile_id: &str) {
    let targets: Vec<KeySetId> = {
        let boards = BOARDS.peek();
        let Some(prof) = boards.profiles.iter().find(|p| p.id == profile_id) else {
            return;
        };
        let member_id = prof.signing_key.member_id();
        boards
            .map
            .iter()
            .filter_map(|(owner_vk, b)| {
                if b.spectator || b.is_current_owner() || b.self_sk.member_id() != member_id {
                    return None;
                }
                if b.board_state.configuration.configuration.privacy_mode != PrivacyMode::Public {
                    return None;
                }
                let is_oj = b
                    .self_authorized_member
                    .as_ref()
                    .is_some_and(is_self_open_join_member);
                is_oj.then_some(*owner_vk)
            })
            .collect()
    };

    if targets.is_empty() {
        return;
    }

    let mut updated_any = false;
    let mut shard_pushes = Vec::new();
    let now = system_time_ms(get_current_system_time());

    for owner_vk in targets {
        let snap = {
            let boards = BOARDS.peek();
            let prof = boards.profiles.iter().find(|p| p.id == profile_id).cloned();
            let b = boards.map.get(&owner_vk).cloned();
            match (prof, b) {
                (Some(p), Some(b)) => (p, b),
                _ => continue,
            }
        };
        let (prof, board) = snap;
        let cfg = &board.board_state.configuration.configuration;
        if !cfg.open_join_enabled || cfg.open_join_epoch > 0 {
            continue;
        }
        let self_id = board.self_sk.member_id();
        let cred = prof.build_open_join_credential(
            prof.ghostkey_proof.is_some(),
            prof.viso_proof.is_some(),
            now,
        );
        if cred
            .verify_open_join_admission(&owner_vk, &self_id, cfg, None)
            .is_err()
        {
            continue;
        }
        let upgraded = sign_upgraded_open_join_member(&board, cred);
        let entry = crate::components::app::member_contract::build_member_shard_entry(
            &board,
            upgraded.clone(),
        );
        BOARDS.with_mut(|boards| {
            if let Some(b) = boards.map.get_mut(&owner_vk) {
                b.self_authorized_member = Some(upgraded.clone());
                if let Some(slot) = b
                    .board_state
                    .members
                    .members
                    .iter_mut()
                    .find(|m| m.member.id() == self_id && is_self_open_join_member(m))
                {
                    *slot = upgraded;
                }
            }
        });
        shard_pushes.push((owner_vk, entry));
        updated_any = true;
    }

    if updated_any {
        let _ = save_boards_and_wait().await;
        for (owner_vk, entry) in shard_pushes {
            crate::util::safe_spawn_local(async move {
                let _ =
                    crate::components::app::member_contract::record_member(owner_vk, entry).await;
            });
        }
    }
}

#[cfg(test)]
mod sponsorship_tests {
    use super::*;
    use fora_core::board_state::configuration::{AuthorizedConfigurationV1, Configuration};
    use fora_core::board_state::identity_proof::{
        member_shard_bucket, IdentityPowV1, OpenJoinCredentialV1,
    };
    use fora_core::board_state::member_shards::MemberShardParametersV1;
    use fora_core::crypto::ForaSigningKey;

    #[test]
    fn full_members_and_promoted_ex_pow_can_sponsor_and_shard_verifies() {
        let owner_sk = ForaSigningKey::from_bytes(&[1u8; 32]);
        let owner_keys = owner_sk.verifying_key();
        let owner_vk = owner_sk.key_set_id();
        let owner_id = owner_vk.to_member_id();
        let invited_sk = ForaSigningKey::from_bytes(&[2u8; 32]);
        let pow_a_sk = ForaSigningKey::from_bytes(&[3u8; 32]);
        let pow_b_sk = ForaSigningKey::from_bytes(&[4u8; 32]);

        let mut boards = crate::board_data::Boards {
            map: std::collections::HashMap::new(),
            current_board_key: None,
            profiles: Vec::new(),
            forgotten_profiles: std::collections::BTreeMap::new(),
            forgotten_hd_profiles: std::collections::BTreeMap::new(),
            archived_hd_profile_names: std::collections::BTreeMap::new(),
            removed: Vec::new(),
            removed_at: std::collections::HashMap::new(),
            joined_at: std::collections::HashMap::new(),
            board_order: Vec::new(),
            archived: Vec::new(),
            client_features: crate::board_data::ClientFeatures::default(),
            migrated_boards: Vec::new(),
            blocked_image_hashes: Vec::new(),
            auto_renew_images: false,
            last_auto_renew_at: 0,
            owned_images: Vec::new(),
        };
        let key = boards.create_new_board_with_name(
            owner_sk.clone(),
            "Sponsor Test".to_string(),
            "Owner".to_string(),
            false,
        );
        let base_board = boards.map.get(&key).expect("board created").clone();

        let mut cfg = Configuration::default();
        cfg.privacy_mode = fora_core::board_state::privacy::PrivacyMode::Public;
        cfg.open_join_enabled = true;
        cfg.personal_invites_enabled = false;
        cfg.min_identity_pow_bits = 0;

        let mut state = base_board.board_state.clone();
        state.configuration = AuthorizedConfigurationV1::new(cfg.clone(), &owner_sk);

        let invited_member = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: owner_id,
                member_vk: invited_sk.verifying_key(),
                join_proof: None,
                open_join: None,
            },
            &owner_sk,
        );
        let pow_a_id = pow_a_sk.member_id();
        let pow_a_cred = OpenJoinCredentialV1 {
            pow: Some(IdentityPowV1 { nonce: 0 }),
            joined_at: 1_000,
            ..Default::default()
        };
        let pow_a_self = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: pow_a_id,
                member_vk: pow_a_sk.verifying_key(),
                join_proof: None,
                open_join: Some(pow_a_cred.clone()),
            },
            &pow_a_sk,
        );
        state.members.members.push(invited_member.clone());
        state.members.members.push(pow_a_self.clone());

        let mut invited_board = base_board.clone();
        invited_board.owner_sk = None;
        invited_board.self_sk = invited_sk.clone();
        invited_board.board_state = state.clone();
        invited_board.self_authorized_member = Some(invited_member.clone());

        // When personal_invites_enabled == false, regular full members CANNOT sponsor.
        assert!(!can_viewer_promote_open_join(&invited_board, false));

        // Enable personal_invites_enabled -> regular full member CAN sponsor!
        cfg.personal_invites_enabled = true;
        state.configuration = AuthorizedConfigurationV1::new(cfg.clone(), &owner_sk);
        invited_board.board_state = state.clone();
        assert!(can_viewer_promote_open_join(&invited_board, false));

        // Unpromoted PoW member CANNOT sponsor even when personal_invites_enabled == true!
        let mut pow_a_board = base_board.clone();
        pow_a_board.owner_sk = None;
        pow_a_board.self_sk = pow_a_sk.clone();
        pow_a_board.board_state = state.clone();
        pow_a_board.self_authorized_member = Some(pow_a_self.clone());
        assert!(!can_viewer_promote_open_join(&pow_a_board, false));

        // Regular full member sponsors PoW A -> shard entry MUST verify cryptographically!
        let pow_a_promoted = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: invited_sk.member_id(),
                member_vk: pow_a_sk.verifying_key(),
                join_proof: None,
                open_join: Some(pow_a_cred),
            },
            &invited_sk,
        );
        let shard_a = crate::components::app::member_contract::build_member_shard_entry(
            &invited_board,
            pow_a_promoted.clone(),
        );
        assert!(!shard_a.is_self_open_join());
        assert_eq!(shard_a.invite_chain.len(), 1);
        let shard_params_a = MemberShardParametersV1::new(owner_vk, member_shard_bucket(&pow_a_id));
        shard_a
            .verify(&shard_params_a, &owner_keys)
            .expect("sponsored member shard entry must verify");

        // Option 2A: Once PoW A is promoted, PoW A becomes a full member and can sponsor PoW B!
        pow_a_board.self_authorized_member = Some(pow_a_promoted.clone());
        pow_a_board.invite_chain = vec![invited_member.clone()];
        assert!(can_viewer_promote_open_join(&pow_a_board, false));

        let pow_b_id = pow_b_sk.member_id();
        let pow_b_promoted = AuthorizedMember::new(
            Member {
                owner_member_id: owner_id,
                invited_by: pow_a_id,
                member_vk: pow_b_sk.verifying_key(),
                join_proof: None,
                open_join: Some(OpenJoinCredentialV1 {
                    pow: Some(IdentityPowV1 { nonce: 0 }),
                    joined_at: 2_000,
                    ..Default::default()
                }),
            },
            &pow_a_sk,
        );
        let shard_b = crate::components::app::member_contract::build_member_shard_entry(
            &pow_a_board,
            pow_b_promoted,
        );
        assert_eq!(shard_b.invite_chain.len(), 2);
        let shard_params_b = MemberShardParametersV1::new(owner_vk, member_shard_bucket(&pow_b_id));
        shard_b
            .verify(&shard_params_b, &owner_keys)
            .expect("2A chain-sponsored member shard entry must verify");
    }
}
