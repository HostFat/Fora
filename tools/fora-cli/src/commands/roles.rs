//! Role management commands (`role list/create/update/delete/assign/revoke`).

use crate::board::{apply_and_publish_board_delta, load_board_context, now_system_time};
use crate::client::FreenetClient;
use crate::store::{
    load_store, member_id_to_hex, message_id_to_hex, parse_key_set_id, parse_member_id,
    parse_message_id, parse_role_id,
};
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::roles::{
    AuthorizedRole, AuthorizedRoleAssignment, Role, RoleAssignment, RoleId, RolesDelta,
};
use fora_core::board_state::ChatBoardStateV1Delta;
use rand::RngCore;
use serde_json::json;
use std::path::Path;

#[derive(Clone, Debug, Default)]
pub struct RolePermsInput {
    pub can_manage_access: bool,
    pub can_distribute_keys: bool,
    pub can_edit_posts: bool,
    pub can_delete_posts: bool,
    pub can_close_posts: bool,
    pub can_pin_posts: bool,
    pub can_move_posts: bool,
    pub can_manage_trash: bool,
    pub can_attach_images: bool,
    pub can_retire_images: bool,
    pub scope: Vec<String>,
}

pub async fn cmd_role_list(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let ctx = load_board_context(client, &mut store, owner).await?;

    let active_roles: Vec<_> = ctx
        .state
        .roles
        .roles
        .iter()
        .filter(|r| !r.role.deleted)
        .collect();

    if json_out {
        let items: Vec<_> = active_roles
            .iter()
            .map(|r| {
                let role = &r.role;
                let members: Vec<String> = ctx
                    .state
                    .roles
                    .assignments
                    .iter()
                    .filter(|a| a.assignment.role_id == role.id && !a.assignment.revoked)
                    .map(|a| member_id_to_hex(&a.assignment.member_id))
                    .collect();
                json!({
                    "id": hex::encode(role.id),
                    "name": role.name,
                    "generation": role.generation,
                    "can_manage_access": role.can_manage_access,
                    "can_distribute_keys": role.can_distribute_keys,
                    "can_edit_posts": role.can_edit_posts,
                    "can_delete_posts": role.can_delete_posts,
                    "can_close_posts": role.can_close_posts,
                    "can_pin_posts": role.can_pin_posts,
                    "can_move_posts": role.can_move_posts,
                    "can_manage_trash": role.can_manage_trash,
                    "can_attach_images": role.can_attach_images,
                    "can_retire_images": role.can_retire_images,
                    "scope": role.scope.iter().map(message_id_to_hex).collect::<Vec<_>>(),
                    "members": members,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items).unwrap());
    } else if active_roles.is_empty() {
        println!("No roles defined on this board.");
    } else {
        for r in active_roles {
            let role = &r.role;
            let mut perms = Vec::new();
            if role.can_manage_access { perms.push("access"); }
            if role.can_distribute_keys { perms.push("keys"); }
            if role.can_edit_posts { perms.push("edit"); }
            if role.can_delete_posts { perms.push("delete"); }
            if role.can_close_posts { perms.push("close"); }
            if role.can_pin_posts { perms.push("pin"); }
            if role.can_move_posts { perms.push("move"); }
            if role.can_manage_trash { perms.push("trash"); }
            if role.can_attach_images { perms.push("images"); }
            if role.can_retire_images { perms.push("retire_images"); }
            let count = ctx
                .state
                .roles
                .assignments
                .iter()
                .filter(|a| a.assignment.role_id == role.id && !a.assignment.revoked)
                .count();
            println!(
                "ROLE  {}  \"{}\"  perms=[{}]  members={}",
                hex::encode(role.id),
                role.name,
                perms.join(", "),
                count
            );
        }
    }
    Ok(())
}

pub async fn cmd_role_create(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    name: String,
    perms: RolePermsInput,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    let authority = ctx.admin_authority()?;

    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Role name cannot be empty".to_string());
    }
    let mut scope: Vec<MessageId> = Vec::new();
    for s in perms.scope {
        scope.push(parse_message_id(&s)?);
    }
    scope.sort();
    scope.dedup();

    let mut id: RoleId = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut id);

    let role = Role {
        id,
        name: name.clone(),
        generation: 1,
        can_manage_access: perms.can_manage_access,
        can_distribute_keys: perms.can_distribute_keys,
        can_edit_posts: perms.can_edit_posts,
        can_delete_posts: perms.can_delete_posts,
        can_close_posts: perms.can_close_posts,
        can_pin_posts: perms.can_pin_posts,
        can_move_posts: perms.can_move_posts,
        can_manage_trash: perms.can_manage_trash,
        can_attach_images: perms.can_attach_images,
        can_retire_images: perms.can_retire_images,
        scope,
        deleted: false,
        signed_at: now_system_time(),
    };

    let authorized = if ctx.self_member_id == MemberId::from(&ctx.owner) {
        AuthorizedRole::new(role, &ctx.self_sk)
    } else {
        AuthorizedRole::signed_by(role, ctx.self_member_id, &ctx.self_sk)
            .with_optional_authority(authority)
    };

    let delta = ChatBoardStateV1Delta {
        roles: Some(RolesDelta {
            roles: vec![authorized],
            assignments: Vec::new(),
        }),
        ..Default::default()
    };
    apply_and_publish_board_delta(client, &mut ctx, delta).await?;

    let id_hex = hex::encode(id);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "id": id_hex,
                "name": name,
            }))
            .unwrap()
        );
    } else {
        println!("Created role \"{name}\" -> {id_hex}");
    }
    Ok(())
}

pub async fn cmd_role_delete(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    role_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let role_id = parse_role_id(role_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    let authority = ctx.admin_authority()?;

    let existing = ctx
        .state
        .roles
        .roles
        .iter()
        .find(|r| r.role.id == role_id)
        .ok_or_else(|| format!("Role {role_str} not found on board"))?
        .role
        .clone();

    let mut deleted = existing;
    deleted.deleted = true;
    deleted.generation = deleted.generation.saturating_add(1);
    deleted.signed_at = now_system_time();

    let authorized = if ctx.self_member_id == MemberId::from(&ctx.owner) {
        AuthorizedRole::new(deleted, &ctx.self_sk)
    } else {
        AuthorizedRole::signed_by(deleted, ctx.self_member_id, &ctx.self_sk)
            .with_optional_authority(authority)
    };

    let delta = ChatBoardStateV1Delta {
        roles: Some(RolesDelta {
            roles: vec![authorized],
            assignments: Vec::new(),
        }),
        ..Default::default()
    };
    apply_and_publish_board_delta(client, &mut ctx, delta).await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "deleted": true,
                "id": hex::encode(role_id),
            }))
            .unwrap()
        );
    } else {
        println!("Deleted role {}", hex::encode(role_id));
    }
    Ok(())
}

pub async fn cmd_role_assign_or_revoke(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    role_str: &str,
    member_str: &str,
    revoke: bool,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let role_id = parse_role_id(role_str)?;
    let target_member = parse_member_id(member_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    let authority = ctx.manager_authority()?;

    if !ctx
        .state
        .roles
        .roles
        .iter()
        .any(|r| r.role.id == role_id && !r.role.deleted)
    {
        return Err(format!("Active role {role_str} not found on board"));
    }

    let next_gen = ctx
        .state
        .roles
        .assignments
        .iter()
        .filter(|a| a.assignment.role_id == role_id && a.assignment.member_id == target_member)
        .map(|a| a.assignment.generation + 1)
        .max()
        .unwrap_or(1);

    let assignment = RoleAssignment {
        role_id,
        member_id: target_member,
        generation: next_gen,
        revoked: revoke,
        signed_at: now_system_time(),
    };
    let authorized = if ctx.self_member_id == MemberId::from(&ctx.owner) {
        AuthorizedRoleAssignment::new(assignment, &ctx.self_sk)
    } else {
        AuthorizedRoleAssignment::signed_by(assignment, ctx.self_member_id, &ctx.self_sk)
            .with_optional_authority(authority)
    };

    let delta = ChatBoardStateV1Delta {
        roles: Some(RolesDelta {
            roles: Vec::new(),
            assignments: vec![authorized],
        }),
        ..Default::default()
    };
    apply_and_publish_board_delta(client, &mut ctx, delta).await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "role_id": hex::encode(role_id),
                "member_id": member_id_to_hex(&target_member),
                "revoked": revoke,
                "generation": next_gen,
            }))
            .unwrap()
        );
    } else {
        let verb = if revoke { "Revoked" } else { "Assigned" };
        println!(
            "{verb} role {} for member {} (gen={next_gen})",
            hex::encode(role_id),
            member_id_to_hex(&target_member)
        );
    }
    Ok(())
}
