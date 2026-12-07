//! Identity management and board join commands (`identity init`, `identity show`, `join`).

use crate::board::{
    ensure_stored_board, load_board_context, now_ms, publish_member_shard_entry,
    publish_profile_nickname,
};
use crate::client::FreenetClient;
use crate::store::{
    key_set_id_to_b58, load_store, member_id_to_hex, parse_invite_input, parse_key_set_id,
    save_store, store_path, CliStore, ParsedInvite,
};
use fora_core::board_state::identity_proof::{
    grind_identity_pow_sync, grind_open_join_epoch_pow_sync, OpenJoinCredentialV1,
};
use fora_core::board_state::invites::{join_message, JoinProof};
use fora_core::board_state::member::{AuthorizedMember, Member, MemberId};
use fora_core::board_state::member_shards::{
    member_shard_bucket, MemberShardEntryV1, MemberShardStateV1,
};
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1};
use serde_json::json;
use std::fs;
use std::path::Path;

pub fn cmd_identity_init(
    state_dir: &Path,
    nickname: String,
    force: bool,
    json_out: bool,
) -> Result<(), String> {
    let path = store_path(state_dir);
    if path.exists() && !force {
        let store = load_store(state_dir)?;
        return print_identity(&store, &path, false, json_out);
    }
    let store = CliStore::generate(nickname);
    let saved = save_store(state_dir, &store)?;
    print_identity(&store, &saved, true, json_out)
}

pub fn cmd_identity_show(state_dir: &Path, json_out: bool) -> Result<(), String> {
    let path = store_path(state_dir);
    let store = load_store(state_dir)?;
    print_identity(&store, &path, false, json_out)
}

fn print_identity(
    store: &CliStore,
    path: &Path,
    created: bool,
    json_out: bool,
) -> Result<(), String> {
    let member_id = member_id_to_hex(&store.identity_member_id());
    let key_set_id = key_set_id_to_b58(&store.identity_key_set_id());
    if json_out {
        let boards: Vec<_> = store
            .boards
            .iter()
            .map(|(board_id, entry)| {
                json!({
                    "board": board_id,
                    "member_id": member_id_to_hex(&entry.self_member_id()),
                    "nickname": entry.nickname,
                    "has_membership_record": entry.self_member.is_some(),
                })
            })
            .collect();
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "created": created,
                "store_path": path.display().to_string(),
                "default_nickname": store.default_nickname,
                "identity_member_id": member_id,
                "identity_key_set_id": key_set_id,
                "boards": boards,
            }))
            .unwrap()
        );
    } else {
        if created {
            println!("Generated new local Fora CLI identity (private key kept on disk only).");
        }
        println!("Store path:  {}", path.display());
        println!("Nickname:    {}", store.default_nickname);
        println!("Member ID:   {member_id}");
        println!("KeySet ID:   {key_set_id}");
        if !store.boards.is_empty() {
            println!("Joined boards ({}):", store.boards.len());
            for (board_id, entry) in &store.boards {
                println!(
                    "  - {board_id}  member={}  nick={}",
                    member_id_to_hex(&entry.self_member_id()),
                    entry.nickname
                );
            }
        }
    }
    Ok(())
}

/// Join a forum via:
/// - direct invite (`#/invite/...` or raw base58)
/// - reusable invite token (`#/join/...` or raw base58)
/// - invite loaded from a local file (`--invite-file`, avoiding shell/chat history)
/// - public open join (`--open-join --board <BOARD_ID>`)
pub async fn cmd_join(
    client: &mut FreenetClient,
    state_dir: &Path,
    invite: Option<String>,
    invite_file: Option<String>,
    open_join_board: Option<String>,
    nickname: Option<String>,
    json_out: bool,
) -> Result<(), String> {
    // Auto-initialize local identity store on first join for ergonomics.
    let mut store = if store_path(state_dir).exists() {
        load_store(state_dir)?
    } else {
        let s = CliStore::generate(
            nickname
                .clone()
                .unwrap_or_else(|| "ForaAssistant".to_string()),
        );
        save_store(state_dir, &s)?;
        s
    };

    let nick = nickname.unwrap_or_else(|| store.default_nickname.clone());

    if let Some(board_str) = open_join_board {
        return join_open(client, state_dir, &mut store, &board_str, nick, json_out).await;
    }

    let raw_invite = match (invite, invite_file) {
        (Some(v), _) => v,
        (None, Some(path)) => fs::read_to_string(&path)
            .map_err(|e| format!("Failed to read invite file {path}: {e}"))?,
        (None, None) => {
            return Err(
                "Provide an invite URL/code, --invite-file <PATH>, or --open-join <BOARD_ID>"
                    .to_string(),
            );
        }
    };

    match parse_invite_input(&raw_invite)? {
        ParsedInvite::Direct(inv) => {
            let owner = inv.board;
            let (board_key, _) = client.board_key(owner)?;
            let board_state: ChatBoardStateV1 = client
                .get_cbor(board_key)
                .await?
                .ok_or_else(|| {
                    format!(
                        "Board {} not found on local Freenet node",
                        key_set_id_to_b58(&owner)
                    )
                })?;
            let owner_keys = board_state
                .founding_owner_keys(&ChatBoardParametersV1 { owner })
                .ok();
            let member_id = inv.invitee_signing_key.member_id();

            // Locate AuthorizedMember from invite payload, board state, or member shard.
            let mut self_member = inv.invitee.clone();
            let mut invite_chain = Vec::new();
            if self_member.is_none() {
                if let Some(m) = board_state
                    .members
                    .members
                    .iter()
                    .find(|m| m.member.id() == member_id)
                {
                    self_member = Some(m.clone());
                    invite_chain = crate::board::collect_inline_chain(&board_state, owner, m);
                }
            }
            if self_member.is_none() {
                let bucket = member_shard_bucket(&member_id);
                let (shard_key, _) = client.member_shard_key(owner, bucket, 0)?;
                if let Some(shard) = client.get_cbor::<MemberShardStateV1>(shard_key).await? {
                    if let Some(entry) = shard
                        .entries
                        .iter()
                        .find(|e| e.member.member.id() == member_id)
                    {
                        self_member = Some(entry.member.clone());
                        invite_chain = entry.invite_chain.clone();
                    }
                }
            }

            let member_rec = self_member.ok_or_else(|| {
                "Direct invite did not contain AuthorizedMember and it was not found on the board or member shard yet"
                    .to_string()
            })?;

            // Ensure entry is published to member shard.
            let entry = MemberShardEntryV1 {
                member: member_rec.clone(),
                invite_chain: invite_chain.clone(),
                invite_token: None,
                ownership_transfers: board_state.ownership.transfers.clone(),
                board_config: None,
                grandfathered_proof: None,
            };
            publish_member_shard_entry(client, owner, owner_keys, entry).await?;

            ensure_stored_board(
                &mut store,
                owner,
                inv.invitee_signing_key.clone(),
                nick.clone(),
                Some(member_rec),
                invite_chain,
                None,
                Vec::new(),
            );
            save_store(state_dir, &store)?;

            let ctx = load_board_context(client, &mut store, owner).await?;
            publish_profile_nickname(client, &ctx, &nick).await?;

            print_join_result(owner, member_id, &nick, "direct_invite", ctx.role_label(), json_out);
            Ok(())
        }
        ParsedInvite::Token(link) => {
            let owner = link.board;
            let (board_key, _) = client.board_key(owner)?;
            let board_state: ChatBoardStateV1 = client
                .get_cbor(board_key)
                .await?
                .ok_or_else(|| {
                    format!(
                        "Board {} not found on local Freenet node",
                        key_set_id_to_b58(&owner)
                    )
                })?;

            let token = board_state
                .invites
                .tokens
                .iter()
                .find(|t| t.token.id == link.token_id)
                .cloned()
                .ok_or_else(|| "Invite token not found (or revoked) on this board".to_string())?;

            let self_sk = store.identity_sk.clone();
            let member_id = self_sk.member_id();
            let msg = join_message(&owner, &member_id);
            let join_proof = JoinProof::new(link.token_id, &link.token_key, &msg);

            let member = Member {
                owner_member_id: MemberId::from(&owner),
                invited_by: member_id,
                member_vk: self_sk.verifying_key(),
                join_proof: Some(join_proof),
                open_join: None,
            };
            let auth_member = AuthorizedMember::new(member, &self_sk);
            let owner_keys = board_state
                .founding_owner_keys(&ChatBoardParametersV1 { owner })
                .ok();
            let entry = MemberShardEntryV1 {
                member: auth_member.clone(),
                invite_chain: Vec::new(),
                invite_token: Some(token.clone()),
                ownership_transfers: board_state.ownership.transfers.clone(),
                board_config: None,
                grandfathered_proof: None,
            };
            publish_member_shard_entry(client, owner, owner_keys, entry).await?;

            ensure_stored_board(
                &mut store,
                owner,
                self_sk,
                nick.clone(),
                Some(auth_member),
                Vec::new(),
                Some(token),
                link.category_keys.clone(),
            );
            save_store(state_dir, &store)?;

            let ctx = load_board_context(client, &mut store, owner).await?;
            publish_profile_nickname(client, &ctx, &nick).await?;

            print_join_result(owner, member_id, &nick, "invite_token", ctx.role_label(), json_out);
            Ok(())
        }
    }
}

async fn join_open(
    client: &mut FreenetClient,
    state_dir: &Path,
    store: &mut CliStore,
    board_str: &str,
    nick: String,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let (board_key, _) = client.board_key(owner)?;
    let board_state: ChatBoardStateV1 = client
        .get_cbor(board_key)
        .await?
        .ok_or_else(|| {
            format!(
                "Board {} not found on local Freenet node",
                key_set_id_to_b58(&owner)
            )
        })?;

    let cfg = &board_state.configuration.configuration;
    if !cfg.open_join_enabled {
        return Err("Open join is not enabled on this board; use an invite link instead".to_string());
    }
    if cfg.ghostkey_only_join {
        return Err(
            "This board requires a GhostKey certificate for open join; use a direct/token invite instead"
                .to_string(),
        );
    }

    let self_sk = store.identity_sk.clone();
    let member_id = self_sk.member_id();
    let min_bits = cfg.min_identity_pow_bits;

    let (pow, epoch_pow_nonce) = if cfg.open_join_epoch > 0 {
        let epoch_nonce = cfg
            .open_join_epoch_nonce
            .ok_or_else(|| "Board open_join_epoch > 0 is missing epoch nonce".to_string())?;
        let pow_bits = min_bits.max(1);
        eprintln!(
            "Mining {pow_bits}-bit epoch-{} open-join PoW...",
            cfg.open_join_epoch
        );
        let nonce = grind_open_join_epoch_pow_sync(
            &owner,
            &member_id,
            cfg.open_join_epoch,
            &epoch_nonce,
            pow_bits,
        );
        (None, Some(nonce))
    } else if min_bits > 0 {
        eprintln!("Mining {min_bits}-bit open-join identity PoW...");
        let identity_pow = grind_identity_pow_sync(&member_id, min_bits);
        (Some(identity_pow), None)
    } else {
        (None, None)
    };

    let open_join = OpenJoinCredentialV1 {
        joined_at: now_ms(),
        pow,
        viso: None,
        ghostkey: None,
        open_join_epoch: cfg.open_join_epoch,
        open_join_epoch_nonce: cfg.open_join_epoch_nonce,
        epoch_pow_nonce,
    };
    let member = Member {
        owner_member_id: MemberId::from(&owner),
        invited_by: member_id,
        member_vk: self_sk.verifying_key(),
        join_proof: None,
        open_join: Some(open_join),
    };
    let auth_member = AuthorizedMember::new(member, &self_sk);
    let owner_keys = board_state
        .founding_owner_keys(&ChatBoardParametersV1 { owner })
        .ok();
    let entry = MemberShardEntryV1 {
        member: auth_member.clone(),
        invite_chain: Vec::new(),
        invite_token: None,
        ownership_transfers: board_state.ownership.transfers.clone(),
        board_config: Some(board_state.configuration.clone()),
        grandfathered_proof: None,
    };
    publish_member_shard_entry(client, owner, owner_keys, entry).await?;

    ensure_stored_board(
        store,
        owner,
        self_sk,
        nick.clone(),
        Some(auth_member),
        Vec::new(),
        None,
        Vec::new(),
    );
    save_store(state_dir, store)?;

    let ctx = load_board_context(client, store, owner).await?;
    publish_profile_nickname(client, &ctx, &nick).await?;

    print_join_result(owner, member_id, &nick, "open_join", ctx.role_label(), json_out);
    Ok(())
}

fn print_join_result(
    owner: fora_core::crypto::KeySetId,
    member_id: MemberId,
    nickname: &str,
    method: &str,
    role: &str,
    json_out: bool,
) {
    let board_b58 = key_set_id_to_b58(&owner);
    let mid_hex = member_id_to_hex(&member_id);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "joined": true,
                "method": method,
                "board": board_b58,
                "member_id": mid_hex,
                "nickname": nickname,
                "role": role,
            }))
            .unwrap()
        );
    } else {
        println!("Joined board {board_b58} via {method}!");
        println!("  Nickname:  {nickname}");
        println!("  Member ID: {mid_hex}");
        println!("  Role:      {role}");
        println!("Next step: in the Fora UI as Owner, open Members -> find \"{nickname}\" -> Promote (if open-join) & Make Admin.");
    }
}
