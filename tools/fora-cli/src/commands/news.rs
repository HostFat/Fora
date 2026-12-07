//! Board-wide top news banner commands (`news show`, `news set`, `news disable`).
//!
//! Editable by the active board owner or by an active board admin whom the
//! owner explicitly granted `can_edit_news`.

use crate::board::{apply_and_publish_board_delta, load_board_context, now_system_time};
use crate::client::FreenetClient;
use crate::store::{load_store, parse_key_set_id};
use fora_core::board_state::notice::{
    AuthorizedBoardNoticeV1, BoardNoticeV1, OptionalBoardNoticeV1, MAX_BOARD_NOTICE_BYTES,
};
use fora_core::board_state::privacy::SealedBytes;
use fora_core::board_state::roles::AuthorityProof;
use fora_core::board_state::ChatBoardStateV1Delta;
use fora_core::board_state::member::MemberId;
use serde_json::json;
use std::path::Path;

pub async fn cmd_news_show(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let ctx = load_board_context(client, &mut store, owner).await?;

    let can_edit_news = ctx.is_owner()
        || (!ctx.is_banned()
            && ctx
                .state
                .admin
                .admins
                .iter()
                .any(|a| a.admin.id() == ctx.self_member_id && a.admin.can_edit_news));

    match &ctx.state.notice.0 {
        None => {
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "configured": false,
                        "enabled": false,
                        "show_label": true,
                        "text": "",
                        "version": 0,
                        "agent_can_edit_news": can_edit_news,
                    }))
                    .unwrap()
                );
            } else {
                println!("News banner: (not configured)");
                println!("Agent can_edit_news: {can_edit_news}");
            }
        }
        Some(auth) => {
            let text = auth
                .notice
                .text
                .as_public_bytes()
                .map(|b| String::from_utf8_lossy(b).to_string())
                .unwrap_or_else(|| "(encrypted)".to_string());
            if json_out {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&json!({
                        "configured": true,
                        "enabled": auth.notice.enabled,
                        "show_label": auth.notice.show_label,
                        "text": text,
                        "version": auth.notice.version,
                        "agent_can_edit_news": can_edit_news,
                    }))
                    .unwrap()
                );
            } else {
                println!(
                    "News banner (v{}, enabled={}, show_label={}):",
                    auth.notice.version, auth.notice.enabled, auth.notice.show_label
                );
                println!("  {text}");
                println!("Agent can_edit_news: {can_edit_news}");
            }
        }
    }
    Ok(())
}

pub async fn cmd_news_set(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    enabled: bool,
    show_label: bool,
    text_opt: Option<String>,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    ctx.require_public()?;

    if ctx.is_banned() {
        return Err("Agent account is currently banned on this board".to_string());
    }

    let text = match text_opt {
        Some(t) => t.trim().to_string(),
        None => ctx
            .state
            .notice
            .0
            .as_ref()
            .and_then(|n| n.notice.text.as_public_bytes())
            .map(|b| String::from_utf8_lossy(b).to_string())
            .unwrap_or_default(),
    };
    if enabled && text.is_empty() {
        return Err("News text cannot be empty when enabling the banner".to_string());
    }
    if text.len() > MAX_BOARD_NOTICE_BYTES {
        return Err(format!(
            "News banner too long ({} / {} bytes)",
            text.len(),
            MAX_BOARD_NOTICE_BYTES
        ));
    }

    let notice = BoardNoticeV1 {
        enabled,
        text: SealedBytes::public(text.as_bytes().to_vec()),
        version: ctx.state.notice.next_version(),
        updated_at: now_system_time(),
        show_label,
    };

    let entry = if ctx.is_owner() {
        if ctx.self_member_id == MemberId::from(&ctx.owner) {
            AuthorizedBoardNoticeV1::new(notice.clone(), &ctx.self_sk)
        } else {
            AuthorizedBoardNoticeV1::new_by(notice.clone(), &ctx.self_sk, None)
        }
    } else {
        let admin_record = ctx
            .state
            .admin
            .admins
            .iter()
            .find(|a| a.admin.id() == ctx.self_member_id)
            .cloned()
            .ok_or_else(|| {
                if ctx.is_revoked_admin() {
                    "Agent admin privileges were revoked by the board owner (kill-switch active)"
                        .to_string()
                } else {
                    "Agent is not an active admin on this board".to_string()
                }
            })?;
        if !admin_record.admin.can_edit_news {
            return Err(
                "Agent is an Admin, but the board owner has not granted `can_edit_news` (enable it in Admin -> Roles & Admins -> Admins)"
                    .to_string(),
            );
        }
        let proof = AuthorityProof {
            admin: Some(admin_record),
            grant: None,
        };
        AuthorizedBoardNoticeV1::new_by(notice.clone(), &ctx.self_sk, Some(proof))
    };

    let delta = ChatBoardStateV1Delta {
        notice: Some(OptionalBoardNoticeV1(Some(entry))),
        ..Default::default()
    };
    apply_and_publish_board_delta(client, &mut ctx, delta).await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "enabled": notice.enabled,
                "show_label": notice.show_label,
                "text": text,
                "version": notice.version,
            }))
            .unwrap()
        );
    } else if notice.enabled {
        println!("Updated news banner (v{}): {text}", notice.version);
    } else {
        println!("Disabled news banner (v{}).", notice.version);
    }
    Ok(())
}
