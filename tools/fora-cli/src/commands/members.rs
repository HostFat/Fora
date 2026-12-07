//! Member invite, promotion, and ban/unban commands.

use crate::board::{
    apply_and_publish_board_delta, load_board_context, now_system_time, publish_member_shard_entry,
};
use crate::client::FreenetClient;
use crate::store::{
    encode_direct_invite, load_store, member_id_to_hex, parse_key_set_id, parse_member_id,
    DirectInvitation,
};
use fora_core::board_state::ban::{
    AuthorizedBanRevocation, AuthorizedUserBan, BanRevocationV1, UserBan,
};
use fora_core::board_state::member::{AuthorizedMember, Member, MemberId};
use fora_core::board_state::member_shards::{
    member_shard_bucket, MemberShardEntryV1, MemberShardStateV1,
};
use fora_core::board_state::ChatBoardStateV1Delta;
use fora_core::crypto::ForaSigningKey;
use rand::RngCore;
use serde_json::json;
use std::path::Path;
use std::time::Duration;

/// Generate a one-time direct invite link signed by the CLI agent (must be a
/// board member/admin/owner), publishing the invitee's `AuthorizedMember` to
/// their member shard so the link stays compact.
pub async fn cmd_member_invite(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let ctx = load_board_context(client, &mut store, owner).await?;
    if ctx.is_banned() {
        return Err("Agent account is currently banned on this board".to_string());
    }
    if !ctx.is_owner() && ctx.self_member.is_none() {
        return Err("Agent is not a member of this board".to_string());
    }

    let mut seed = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut seed);
    let invitee_sk = ForaSigningKey::from_bytes(&seed);
    let invitee_id = invitee_sk.member_id();

    let member = Member {
        owner_member_id: MemberId::from(&owner),
        invited_by: ctx.self_member_id,
        member_vk: invitee_sk.verifying_key(),
        join_proof: None,
        open_join: None,
    };
    let auth_member = AuthorizedMember::new(member, &ctx.self_sk);

    // Build invite chain from inviter up to (excluding) owner.
    let mut invite_chain = Vec::new();
    if let Some(self_m) = &ctx.self_member {
        invite_chain.push(self_m.clone());
        invite_chain.extend(ctx.invite_chain.clone());
    }

    let entry = MemberShardEntryV1 {
        member: auth_member.clone(),
        invite_chain,
        invite_token: ctx.invite_token.clone(),
        ownership_transfers: ctx.state.ownership.transfers.clone(),
        board_config: None,
        grandfathered_proof: None,
    };
    publish_member_shard_entry(client, owner, ctx.founding_owner_keys().ok(), entry).await?;

    let board_name = ctx
        .state
        .configuration
        .configuration
        .display
        .name
        .as_public_bytes()
        .map(|b| String::from_utf8_lossy(b).to_string());
    let invitation = DirectInvitation {
        board: owner,
        invitee_signing_key: invitee_sk,
        board_name,
        invitee: Some(auth_member),
    };
    let code = encode_direct_invite(&invitation)?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "invitee_member_id": member_id_to_hex(&invitee_id),
                "invite_code": code,
            }))
            .unwrap()
        );
    } else {
        println!("Created direct invite for member {}", member_id_to_hex(&invitee_id));
        println!("Invite code: {code}");
    }
    Ok(())
}

/// Promote an open-join newcomer to a permanent full member (`priority 0 < 1`).
pub async fn cmd_member_promote(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    member_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let target_id = parse_member_id(member_str)?;
    let mut store = load_store(state_dir)?;
    let ctx = load_board_context(client, &mut store, owner).await?;
    let _ = ctx.admin_authority()?; // Verify active owner/admin status

    // Locate target's verifying key from member shard or board state.
    let bucket = member_shard_bucket(&target_id);
    let (shard_key, _) = client.member_shard_key(owner, bucket, 0)?;
    let target_vk = client
        .get_cbor::<MemberShardStateV1>(shard_key)
        .await?
        .and_then(|shard| {
            shard
                .entries
                .into_iter()
                .find(|e| e.member.member.id() == target_id)
                .map(|e| e.member.member.member_vk)
        })
        .or_else(|| {
            ctx.state
                .members
                .members
                .iter()
                .find(|m| m.member.id() == target_id)
                .map(|m| m.member.member_vk.clone())
        })
        .ok_or_else(|| format!("Member {} not found on board or shard", member_id_to_hex(&target_id)))?;

    let promoted = AuthorizedMember::new(
        Member {
            owner_member_id: MemberId::from(&owner),
            invited_by: ctx.self_member_id,
            member_vk: target_vk,
            join_proof: None,
            open_join: None,
        },
        &ctx.self_sk,
    );

    let mut invite_chain = Vec::new();
    if let Some(self_m) = &ctx.self_member {
        invite_chain.push(self_m.clone());
        invite_chain.extend(ctx.invite_chain.clone());
    }
    let entry = MemberShardEntryV1 {
        member: promoted,
        invite_chain,
        invite_token: ctx.invite_token.clone(),
        ownership_transfers: ctx.state.ownership.transfers.clone(),
        board_config: None,
        grandfathered_proof: None,
    };
    publish_member_shard_entry(client, owner, ctx.founding_owner_keys().ok(), entry).await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "promoted": true,
                "member_id": member_id_to_hex(&target_id),
            }))
            .unwrap()
        );
    } else {
        println!(
            "Promoted {} to permanent full member!",
            member_id_to_hex(&target_id)
        );
    }
    Ok(())
}

pub async fn cmd_member_ban(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    member_str: &str,
    hours: Option<u64>,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let target_id = parse_member_id(member_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    let _ = ctx.admin_authority()?;

    let now = now_system_time();
    let expires_at = hours.map(|h| now + Duration::from_secs(h.saturating_mul(3600)));

    let bucket = member_shard_bucket(&target_id);
    let (shard_key, _) = client.member_shard_key(owner, bucket, 0)?;
    let shard_entry = client
        .get_cbor::<MemberShardStateV1>(shard_key)
        .await?
        .and_then(|s| {
            s.entries
                .into_iter()
                .find(|e| e.member.member.id() == target_id)
        });

    let (target_member, invite_chain) = match shard_entry {
        Some(e) => (Some(e.member), e.invite_chain),
        None => (None, Vec::new()),
    };

    let ban = UserBan {
        owner_member_id: MemberId::from(&owner),
        banned_at: now,
        banned_user: target_id,
        expires_at,
        target_member,
        invite_chain,
        banned_ghostkey_fingerprint: None,
        banned_viso_pk: None,
    };
    let auth_ban = AuthorizedUserBan::new(ban, ctx.self_member_id, &ctx.self_sk);
    let ban_id = auth_ban.id();

    let delta = ChatBoardStateV1Delta {
        bans: Some(vec![auth_ban]),
        ..Default::default()
    };
    apply_and_publish_board_delta(client, &mut ctx, delta).await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "banned": true,
                "member_id": member_id_to_hex(&target_id),
                "ban_id": hex::encode(ban_id.0.as_bytes()),
                "hours": hours,
            }))
            .unwrap()
        );
    } else {
        println!("Banned member {}", member_id_to_hex(&target_id));
    }
    Ok(())
}

pub async fn cmd_member_unban(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    member_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let target_id = parse_member_id(member_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    let _ = ctx.admin_authority()?;

    let now = now_system_time();
    let active_bans: Vec<_> = ctx
        .state
        .bans
        .0
        .iter()
        .filter(|b| b.ban.banned_user == target_id && !ctx.state.ban_revocations.revoked(&b.id()))
        .cloned()
        .collect();
    if active_bans.is_empty() {
        return Err(format!(
            "No active ban found for member {}",
            member_id_to_hex(&target_id)
        ));
    }

    let revocations: Vec<_> = active_bans
        .into_iter()
        .map(|b| {
            AuthorizedBanRevocation::new(
                BanRevocationV1 {
                    ban_id: b.id(),
                    banned_user: target_id,
                    revoked_at: now,
                },
                &ctx.self_sk,
            )
        })
        .collect();
    let count = revocations.len();

    let delta = ChatBoardStateV1Delta {
        ban_revocations: Some(revocations),
        ..Default::default()
    };
    apply_and_publish_board_delta(client, &mut ctx, delta).await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "unbanned": true,
                "member_id": member_id_to_hex(&target_id),
                "revocations_published": count,
            }))
            .unwrap()
        );
    } else {
        println!(
            "Unbanned member {} ({count} ban revocation(s) published)",
            member_id_to_hex(&target_id)
        );
    }
    Ok(())
}
