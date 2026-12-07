//! Board status and member listing commands.

use crate::board::load_board_context;
use crate::client::FreenetClient;
use crate::store::{key_set_id_to_b58, load_store, member_id_to_hex, parse_key_set_id, save_store};
use fora_core::board_state::identity_proof::MEMBER_SHARD_COUNT;
use fora_core::board_state::member::{AuthorizedMember, MemberId};
use fora_core::board_state::member_shards::MemberShardStateV1;
use fora_core::board_state::profiles::{ProfileStateV1, PROFILE_SHARD_COUNT};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::path::Path;

pub async fn cmd_board_status(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let ctx = load_board_context(client, &mut store, owner).await?;
    let _ = save_store(state_dir, &store);

    let cfg = &ctx.state.configuration.configuration;
    let board_name = String::from_utf8_lossy(
        cfg.display.name.as_public_bytes().unwrap_or(b"(private)"),
    )
    .to_string();
    let groups = ctx
        .state
        .sections
        .sections
        .iter()
        .filter(|s| !s.section.deleted && s.section.is_group)
        .count();
    let sections = ctx
        .state
        .sections
        .sections
        .iter()
        .filter(|s| !s.section.deleted && !s.section.is_group)
        .count();
    let roles = ctx
        .state
        .roles
        .roles
        .iter()
        .filter(|r| !r.role.deleted)
        .count();
    let admins = ctx.state.admin.admins.len();
    let can_edit_news = ctx.is_owner()
        || (!ctx.is_banned()
            && ctx
                .state
                .admin
                .admins
                .iter()
                .any(|a| a.admin.id() == ctx.self_member_id && a.admin.can_edit_news));

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "board": key_set_id_to_b58(&owner),
                "name": board_name,
                "privacy": format!("{:?}", cfg.privacy_mode),
                "open_join_enabled": cfg.open_join_enabled,
                "open_join_epoch": cfg.open_join_epoch,
                "min_identity_pow_bits": cfg.min_identity_pow_bits,
                "min_post_pow_bits": cfg.min_post_pow_bits,
                "agent_member_id": member_id_to_hex(&ctx.self_member_id),
                "agent_role": ctx.role_label(),
                "agent_is_admin": ctx.is_admin(),
                "agent_can_edit_news": can_edit_news,
                "agent_is_owner": ctx.is_owner(),
                "agent_is_banned": ctx.is_banned(),
                "groups": groups,
                "sections": sections,
                "roles": roles,
                "admins": admins,
            }))
            .unwrap()
        );
    } else {
        println!("Board:       {board_name} ({})", key_set_id_to_b58(&owner));
        println!("Privacy:     {:?}", cfg.privacy_mode);
        println!(
            "Open Join:   {} (epoch={}, identity_pow={} bits, post_pow={} bits)",
            cfg.open_join_enabled,
            cfg.open_join_epoch,
            cfg.min_identity_pow_bits,
            cfg.min_post_pow_bits
        );
        println!("Agent ID:    {}", member_id_to_hex(&ctx.self_member_id));
        println!("Agent Role:  {}", ctx.role_label());
        println!("Structure:   {groups} groups, {sections} sections, {roles} roles, {admins} admins");
    }
    Ok(())
}

pub async fn cmd_board_members(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let ctx = load_board_context(client, &mut store, owner).await?;

    let mut members: BTreeMap<MemberId, AuthorizedMember> = BTreeMap::new();
    for m in &ctx.state.members.members {
        members.insert(m.member.id(), m.clone());
    }
    for bucket in 0..MEMBER_SHARD_COUNT {
        let (key, _) = client.member_shard_key(owner, bucket, 0)?;
        if let Ok(Some(shard)) = client.get_cbor::<MemberShardStateV1>(key).await {
            for entry in shard.entries {
                let id = entry.member.member.id();
                let replace = match members.get(&id) {
                    None => true,
                    Some(prev) => {
                        prev.member.open_join.is_some() && entry.member.member.open_join.is_none()
                    }
                };
                if replace {
                    members.insert(id, entry.member);
                }
            }
        }
    }

    let mut nicknames: HashMap<MemberId, String> = HashMap::new();
    for info in &ctx.state.member_info.member_info {
        if let Some(raw) = info.member_info.preferred_nickname.as_public_bytes() {
            nicknames.insert(
                info.member_info.member_id,
                String::from_utf8_lossy(raw).to_string(),
            );
        }
    }
    for bucket in 0..PROFILE_SHARD_COUNT {
        let (key, _) = client.profile_shard_key(owner, bucket, 0)?;
        if let Ok(Some(shard)) = client.get_cbor::<ProfileStateV1>(key).await {
            for entry in shard.entries {
                if let Some(raw) = entry.info.preferred_nickname.as_public_bytes() {
                    nicknames.insert(
                        entry.info.member_id,
                        String::from_utf8_lossy(raw).to_string(),
                    );
                }
            }
        }
    }

    let owner_id = ctx.current_owner_id();
    let mut rows = Vec::new();
    // Always include owner row first
    rows.push(json!({
        "member_id": member_id_to_hex(&owner_id),
        "nickname": nicknames.get(&owner_id).cloned().unwrap_or_else(|| "(owner)".to_string()),
        "kind": "owner",
        "is_admin": false,
        "is_banned": false,
        "is_self": owner_id == ctx.self_member_id,
    }));

    for (id, m) in members {
        if id == owner_id {
            continue;
        }
        let is_admin = ctx.state.admin.admins.iter().any(|a| a.admin.id() == id);
        let is_banned = ctx.state.bans.0.iter().any(|b| {
            b.ban.banned_user == id && !ctx.state.ban_revocations.revoked(&b.id())
        });
        let kind = if m.member.open_join.is_some() {
            "open_join"
        } else {
            "full"
        };
        rows.push(json!({
            "member_id": member_id_to_hex(&id),
            "nickname": nicknames.get(&id).cloned().unwrap_or_default(),
            "kind": kind,
            "is_admin": is_admin,
            "is_banned": is_banned,
            "is_self": id == ctx.self_member_id,
        }));
    }

    if json_out {
        println!("{}", serde_json::to_string_pretty(&rows).unwrap());
    } else {
        println!("Members ({}):", rows.len());
        for r in &rows {
            let mut badges = Vec::new();
            let kind = r["kind"].as_str().unwrap_or("");
            if kind == "owner" {
                badges.push("OWNER");
            } else if kind == "open_join" {
                badges.push("open-join");
            }
            if r["is_admin"].as_bool() == Some(true) {
                badges.push("ADMIN");
            }
            if r["is_banned"].as_bool() == Some(true) {
                badges.push("BANNED");
            }
            if r["is_self"].as_bool() == Some(true) {
                badges.push("YOU");
            }
            let badge_str = if badges.is_empty() {
                String::new()
            } else {
                format!(" [{}]", badges.join(", "))
            };
            println!(
                "  {}  {}{}",
                r["member_id"].as_str().unwrap_or(""),
                r["nickname"].as_str().unwrap_or(""),
                badge_str
            );
        }
    }
    Ok(())
}
