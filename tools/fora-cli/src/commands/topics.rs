//! Topic listing, reading, creation, replies, and moderation flags.

use crate::board::{
    apply_and_publish_board_delta, load_board_context, now_ms, publish_topic_activity,
    BoardContext,
};
use crate::client::{to_cbor_vec, FreenetClient};
use crate::store::{
    load_store, member_id_to_hex, message_id_to_hex, parse_key_set_id, parse_message_id,
};
use fora_core::board_state::admin::AdminsV1;
use fora_core::board_state::identity_proof::grind_post_pow_sync;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::SealedBytes;
use fora_core::board_state::rate_limit::system_time_ms;
use fora_core::board_state::section_pages::{SectionPageDeltaV1, SectionPageStateV1};
use fora_core::board_state::sections::{SectionId, SectionParametersV1};
use fora_core::board_state::topics::{
    AuthorizedTopicEntryV1, AuthorizedTopicFlagV1, TopicEntryV1, TopicFlagKind, TopicFlagV1,
    TopicIndexDelta, TOPIC_PROTOCOL_VERSION,
};
use fora_core::board_state::ChatBoardStateV1Delta;
use fora_core::util::sign_struct;
use fora_topic_core::{
    decode_page_state, decode_state, encode, AuthorizedSectionSnapshotV1, AuthorizedTopicActionV1,
    AuthorizedTopicHeaderV1, AuthorizedTopicPostV1, SectionSnapshotV1, TopicActionKind,
    TopicActionV1, TopicDeltaV1, TopicGenerationV1, TopicHeaderV1, TopicPageDeltaV1, TopicParamsV1,
    TopicPostContentV1, TopicPostV1, TopicStateV1,
};
use rand::RngCore;
use serde_json::json;
use std::collections::BTreeMap;
use std::path::Path;

fn section_chain_for(ctx: &BoardContext, section_id: SectionId) -> Result<Vec<SectionId>, String> {
    let mut chain = Vec::new();
    let mut cursor = Some(section_id);
    while let Some(id) = cursor {
        let sec = ctx
            .state
            .sections
            .section(&id)
            .ok_or_else(|| format!("Section {} not found on board", message_id_to_hex(&id)))?;
        if sec.deleted {
            return Err(format!("Section {} is deleted", message_id_to_hex(&id)));
        }
        if !sec.is_group {
            chain.push(id);
        }
        cursor = sec.parent;
    }
    chain.reverse();
    if chain.is_empty() {
        return Err("Target ID is a group heading, not a section".to_string());
    }
    Ok(chain)
}

fn build_section_snapshot(
    ctx: &BoardContext,
    section_id: SectionId,
) -> Result<(Option<AuthorizedSectionSnapshotV1>, Vec<SectionId>), String> {
    let section_data = ctx
        .state
        .sections
        .section(&section_id)
        .ok_or_else(|| format!("Section {} not found on board", message_id_to_hex(&section_id)))?;
    if section_data.deleted {
        return Err(format!("Section {} is deleted", message_id_to_hex(&section_id)));
    }
    if section_data.is_group {
        return Err("Target ID is a group heading, not a section".to_string());
    }
    let chain = ctx.state.sections.chain(&section_id);
    if let Ok(authority) = ctx.admin_authority() {
        let snap = SectionSnapshotV1 {
            section: section_id,
            parent: section_data.parent,
            chain: chain.clone(),
            allowed_roles: section_data.allowed_roles.clone(),
            sealed_name: section_data.sealed_name.clone(),
            hidden: section_data.hidden,
            images_allowed: section_data.images_allowed,
            auto_moderated_topics: section_data.auto_moderated_topics,
            generation: section_data.generation,
            signed_at: system_time_ms(section_data.signed_at),
        };
        Ok((
            Some(AuthorizedSectionSnapshotV1::new(snap, &ctx.self_sk, authority)),
            chain,
        ))
    } else {
        if !section_data.allowed_roles.is_empty()
            || section_data.hidden
            || !section_data.images_allowed
            || section_data.auto_moderated_topics == Some(true)
        {
            return Err(
                "Only the board owner or an active admin can create a topic in this restricted section"
                    .to_string(),
            );
        }
        Ok((None, chain))
    }
}

fn decode_public_text(sealed: &SealedBytes) -> String {
    match sealed.as_public_bytes() {
        Some(raw) => String::from_utf8_lossy(raw).to_string(),
        None => "(encrypted)".to_string(),
    }
}

fn decode_post_body(sealed: &SealedBytes) -> String {
    let Some(raw) = sealed.as_public_bytes() else {
        return "(encrypted)".to_string();
    };
    // Try typed TopicPostContentV1 envelope first, then plain UTF-8 text.
    if let Ok(content) = fora_core::cbor_de::decode_slice::<TopicPostContentV1>(raw) {
        match content {
            TopicPostContentV1::Text(text) => return text,
            TopicPostContentV1::Poll(poll) => {
                return format!("[Poll] {}", poll.title);
            }
        }
    }
    String::from_utf8_lossy(raw).to_string()
}

pub async fn cmd_topic_list(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    section_str: Option<String>,
    page: u32,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let ctx = load_board_context(client, &mut store, owner).await?;

    let (entries, flags) = if let Some(sec_str) = section_str {
        let section_id = parse_message_id(&sec_str)?;
        let (sec_key, _) = client.section_key(owner, section_id, page)?;
        let page_state: SectionPageStateV1 = client
            .get_cbor(sec_key)
            .await?
            .ok_or_else(|| format!("Section page {page} for {sec_str} not found on node"))?;
        (page_state.entries, page_state.flags)
    } else {
        (
            ctx.state.topics.entries.clone(),
            ctx.state.topics.flags.clone(),
        )
    };

    // Latest flag values per (topic_id, kind)
    let mut flag_map: BTreeMap<(MessageId, TopicFlagKind), (u64, bool)> = BTreeMap::new();
    for f in &flags {
        let key = (f.flag.topic_id, f.flag.kind);
        match flag_map.get(&key) {
            Some((g, _)) if *g >= f.flag.generation => {}
            _ => {
                flag_map.insert(key, (f.flag.generation, f.flag.value));
            }
        }
    }

    let is_flag = |tid: MessageId, kind: TopicFlagKind| -> bool {
        flag_map.get(&(tid, kind)).is_some_and(|(_, v)| *v)
    };

    let mut rows: Vec<_> = entries
        .into_iter()
        .map(|e| {
            let tid = e.entry.topic_id;
            json!({
                "topic_id": message_id_to_hex(&tid),
                "title": decode_public_text(&e.entry.title),
                "preview": decode_public_text(&e.entry.preview),
                "author": member_id_to_hex(&e.entry.author),
                "section": e.entry.section.map(|s| message_id_to_hex(&s)),
                "created_at": e.entry.created_at,
                "pinned": is_flag(tid, TopicFlagKind::Pinned),
                "closed": is_flag(tid, TopicFlagKind::Closed),
                "hidden": is_flag(tid, TopicFlagKind::Hidden),
            })
        })
        .collect();
    rows.sort_by(|a, b| {
        b["pinned"]
            .as_bool()
            .cmp(&a["pinned"].as_bool())
            .then_with(|| b["created_at"].as_i64().cmp(&a["created_at"].as_i64()))
    });

    if json_out {
        println!("{}", serde_json::to_string_pretty(&rows).unwrap());
    } else if rows.is_empty() {
        println!("No topics found.");
    } else {
        for r in &rows {
            let mut tags = Vec::new();
            if r["pinned"].as_bool() == Some(true) {
                tags.push("PIN");
            }
            if r["closed"].as_bool() == Some(true) {
                tags.push("CLOSED");
            }
            if r["hidden"].as_bool() == Some(true) {
                tags.push("HIDDEN");
            }
            let tag_str = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(","))
            };
            println!(
                "{}  \"{}\"{}",
                r["topic_id"].as_str().unwrap_or(""),
                r["title"].as_str().unwrap_or(""),
                tag_str
            );
        }
    }
    Ok(())
}

pub async fn cmd_topic_read(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    topic_str: &str,
    part: u32,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let topic_id = parse_message_id(topic_str)?;
    let _store = load_store(state_dir)?;

    let (key, _) = client.topic_key(owner, topic_id, part)?;
    let raw = client
        .get_raw(key)
        .await?
        .ok_or_else(|| format!("Topic {topic_str} (part {part}) not found on node"))?;

    if part == 0 {
        let state = decode_state(&raw)?;
        let header = state
            .header
            .as_ref()
            .ok_or_else(|| "Topic has no header yet".to_string())?;
        let mut posts: Vec<_> = state.posts.values().collect();
        posts.sort_by_key(|p| (p.post.created_at, p.id()));

        let post_rows: Vec<_> = posts
            .iter()
            .map(|p| {
                json!({
                    "post_id": message_id_to_hex(&p.id()),
                    "author": member_id_to_hex(&p.post.author),
                    "parent": p.post.parent.map(|id| message_id_to_hex(&id)),
                    "created_at": p.post.created_at,
                    "body": decode_post_body(&p.post.content),
                })
            })
            .collect();

        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "topic_id": message_id_to_hex(&topic_id),
                    "part": 0,
                    "title": decode_public_text(&header.header.title),
                    "body": decode_public_text(&header.header.body),
                    "author": member_id_to_hex(&header.header.author),
                    "section": header.header.section.map(|s| message_id_to_hex(&s)),
                    "created_at": header.header.created_at,
                    "posts": post_rows,
                }))
                .unwrap()
            );
        } else {
            println!("=== {} ===", decode_public_text(&header.header.title));
            println!(
                "Topic:  {}  Author: {}",
                message_id_to_hex(&topic_id),
                member_id_to_hex(&header.header.author)
            );
            println!("\n{}\n", decode_public_text(&header.header.body));
            println!("--- Replies ({}) ---", post_rows.len());
            for p in &post_rows {
                println!(
                    "[{}] {}: {}",
                    p["post_id"].as_str().unwrap_or(""),
                    &p["author"].as_str().unwrap_or("")[..12],
                    p["body"].as_str().unwrap_or("")
                );
            }
        }
    } else {
        let page = decode_page_state(&raw)?;
        let mut posts: Vec<_> = page.posts.values().collect();
        posts.sort_by_key(|p| (p.post.created_at, p.id()));
        let post_rows: Vec<_> = posts
            .iter()
            .map(|p| {
                json!({
                    "post_id": message_id_to_hex(&p.id()),
                    "author": member_id_to_hex(&p.post.author),
                    "parent": p.post.parent.map(|id| message_id_to_hex(&id)),
                    "created_at": p.post.created_at,
                    "body": decode_post_body(&p.post.content),
                })
            })
            .collect();
        if json_out {
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({
                    "topic_id": message_id_to_hex(&topic_id),
                    "part": part,
                    "posts": post_rows,
                }))
                .unwrap()
            );
        } else {
            println!("--- Topic {} part {part} ({} replies) ---", message_id_to_hex(&topic_id), post_rows.len());
            for p in &post_rows {
                println!(
                    "[{}] {}: {}",
                    p["post_id"].as_str().unwrap_or(""),
                    &p["author"].as_str().unwrap_or("")[..12],
                    p["body"].as_str().unwrap_or("")
                );
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_topic_create(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    section_str: Option<String>,
    title: String,
    body: String,
    pin: bool,
    close: bool,
    auto_moderated: bool,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    ctx.require_public()?;
    if ctx.is_banned() {
        return Err("Agent account is currently banned on this board".to_string());
    }

    let title = title.trim().to_string();
    let body = body.trim().to_string();
    if title.is_empty() || body.is_empty() {
        return Err("Topic title and body cannot be empty".to_string());
    }

    let (section, section_chain, section_snapshot) = if let Some(sec_str) = section_str {
        let sid = parse_message_id(&sec_str)?;
        let (snap, chain) = build_section_snapshot(&ctx, sid)?;
        (Some(sid), chain, snap)
    } else {
        (None, Vec::new(), None)
    };
    let topic_section = if section_snapshot.is_some() {
        section
    } else {
        None
    };

    let mut topic_id_bytes = [0u8; 32];
    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut topic_id_bytes);
    rand::rngs::OsRng.fill_bytes(&mut nonce);
    let topic_id = MessageId::from_bytes(topic_id_bytes);
    let now = now_ms();

    let min_post_pow = ctx.state.configuration.configuration.min_post_pow_bits;
    let post_pow_nonce = if min_post_pow > 0 && !ctx.is_owner() && !ctx.is_admin() {
        eprintln!("Mining {min_post_pow}-bit post PoW...");
        let n = grind_post_pow_sync(
            &owner,
            &topic_id_bytes,
            &ctx.self_member_id,
            now,
            &nonce,
            min_post_pow,
        );
        Some(n)
    } else {
        None
    };

    let sealed_title = SealedBytes::public(title.as_bytes().to_vec());
    let sealed_body = SealedBytes::public(body.as_bytes().to_vec());
    let header = TopicHeaderV1 {
        topic_id: topic_id_bytes,
        author: ctx.self_member_id,
        author_key: ctx.self_sk.verifying_key(),
        section: topic_section,
        section_chain: if topic_section.is_some() {
            section_chain.clone()
        } else {
            Vec::new()
        },
        title: sealed_title.clone(),
        body: sealed_body,
        images: Vec::new(),
        auto_moderated,
        created_at: now,
        nonce,
        initial_post_pow_bits: 0,
        post_pow_nonce,
    };
    let header_hash = header.hash();
    let authorized_header = AuthorizedTopicHeaderV1::new(header, &ctx.self_sk);
    let participants = ctx
        .self_participant()?
        .map(|p| vec![p])
        .unwrap_or_default();

    let mut topic_state = TopicStateV1 {
        board_owner_keys: ctx.founding_owner_keys().ok(),
        header: Some(authorized_header),
        section: section_snapshot,
        authority: ctx.topic_authority(),
        participants,
        trust: Vec::new(),
        posts: Default::default(),
        actions: Vec::new(),
        approvals: Vec::new(),
        generation: TopicGenerationV1::new(0),
        ..Default::default()
    };

    // If `--close` requested on creation, attach Close action right away!
    if close {
        let authority = ctx.admin_authority()?;
        let close_action = AuthorizedTopicActionV1::new(
            TopicActionV1 {
                kind: TopicActionKind::Close,
                target: topic_id,
                payload: SealedBytes::public(Vec::new()),
                generation: 1,
                created_at: now,
                signer: ctx.self_member_id,
            },
            &ctx.self_sk,
            authority,
        );
        topic_state.actions.push(close_action);
    }
    topic_state.normalize();

    let topic_params = TopicParamsV1::new(owner, topic_id_bytes, 0);
    topic_state
        .verify(&topic_params)
        .map_err(|e| format!("New topic state failed local verification: {e}"))?;

    let (_topic_key, topic_container) = client.topic_key(owner, topic_id, 0)?;
    client
        .put_raw(topic_container, encode(&topic_state)?)
        .await?;

    // Build index entry
    let preview: String = body.chars().take(200).collect();
    let entry = TopicEntryV1 {
        topic_id,
        part: 0,
        protocol_version: TOPIC_PROTOCOL_VERSION,
        author: ctx.self_member_id,
        section,
        section_chain: section_chain.clone(),
        title: sealed_title,
        preview: SealedBytes::public(preview.as_bytes().to_vec()),
        header_hash,
        created_at: now,
        generation: 1,
    };
    let authorized_entry = AuthorizedTopicEntryV1::new(entry, &ctx.self_sk);

    // Build optional initial flags (pin / close)
    let mut initial_flags = Vec::new();
    if pin || close {
        let authority = ctx.admin_authority()?;
        let member_proof = ctx.self_member_proof()?;
        if pin {
            let f = TopicFlagV1 {
                topic_id,
                kind: TopicFlagKind::Pinned,
                value: true,
                destination: None,
                section: None,
                section_chain: Vec::new(),
                destination_sections: Vec::new(),
                part: None,
                scope_chain: section_chain.clone(),
                generation: 1,
                created_at: now,
            };
            initial_flags.push(AuthorizedTopicFlagV1 {
                signature: sign_struct(&f, &ctx.self_sk),
                flag: f,
                signer: Some(ctx.self_member_id),
                signer_key: Some(ctx.self_sk.verifying_key()),
                authority: authority.clone().map(Box::new),
                proof: member_proof.clone(),
            });
        }
        if close {
            let f = TopicFlagV1 {
                topic_id,
                kind: TopicFlagKind::Closed,
                value: true,
                destination: None,
                section: None,
                section_chain: Vec::new(),
                destination_sections: Vec::new(),
                part: None,
                scope_chain: section_chain.clone(),
                generation: 1,
                created_at: now,
            };
            initial_flags.push(AuthorizedTopicFlagV1 {
                signature: sign_struct(&f, &ctx.self_sk),
                flag: f,
                signer: Some(ctx.self_member_id),
                signer_key: Some(ctx.self_sk.verifying_key()),
                authority: authority.map(Box::new),
                proof: member_proof,
            });
        }
    }

    // Publish index entry to section page 0 (for sectioned boards) OR root board index!
    if let Some(sec_id) = section {
        let (sec_key, _) = client.section_key(owner, sec_id, 0)?;
        let sec_params = SectionParametersV1 {
            owner,
            section: sec_id,
            page: 0,
        };
        let mut page_state: SectionPageStateV1 = client
            .get_cbor(sec_key)
            .await?
            .ok_or_else(|| format!("Section {} page 0 not found on node", message_id_to_hex(&sec_id)))?;

        let mut authors = Vec::new();
        if let Some(m) = &ctx.self_member {
            if !page_state
                .authors
                .iter()
                .any(|a| a.member.id() == m.member.id())
            {
                authors.push(m.clone());
            }
            for anc in &ctx.invite_chain {
                if !page_state
                    .authors
                    .iter()
                    .any(|a| a.member.id() == anc.member.id())
                    && !authors.iter().any(|a| a.member.id() == anc.member.id())
                {
                    authors.push(anc.clone());
                }
            }
        }
        let mut invites = Vec::new();
        if let Some(tok) = &ctx.invite_token {
            if !page_state
                .invites
                .iter()
                .any(|t| t.token.id == tok.token.id)
            {
                invites.push(tok.clone());
            }
        }
        let mut grandfathered_proofs = BTreeMap::new();
        if let Some(gp) = &ctx.grandfathered_proof {
            grandfathered_proofs.insert(ctx.self_member_id, gp.clone());
        }
        let admin_delta = if !initial_flags.is_empty() && ctx.is_admin() {
            Some(AdminsV1 {
                admins: ctx
                    .state
                    .admin
                    .admins
                    .iter()
                    .filter(|a| a.admin.id() == ctx.self_member_id)
                    .cloned()
                    .collect(),
                revoked: Vec::new(),
            })
        } else {
            None
        };
        let is_open_join = ctx
            .self_member
            .as_ref()
            .is_some_and(|m| m.member.open_join.is_some());
        let sec_delta = SectionPageDeltaV1 {
            owner_keys: if page_state.owner_keys.is_none() {
                ctx.founding_owner_keys().ok()
            } else {
                None
            },
            authors,
            invites,
            entries: vec![authorized_entry],
            flags: initial_flags,
            admin: admin_delta,
            board_config: if is_open_join {
                Some(ctx.state.configuration.clone())
            } else {
                None
            },
            grandfathered_proofs,
            ..Default::default()
        };

        page_state
            .apply_delta(&sec_params, &sec_delta)
            .map_err(|e| format!("Section page delta failed local verification: {e}"))?;
        page_state
            .verify(&sec_params)
            .map_err(|e| format!("Section page state failed local verification: {e}"))?;

        client
            .update_delta_raw(sec_key, to_cbor_vec(&sec_delta)?)
            .await?;
    } else {
        let delta = ChatBoardStateV1Delta {
            topics: Some(TopicIndexDelta {
                entries: vec![authorized_entry],
                flags: initial_flags,
                ..Default::default()
            }),
            ..Default::default()
        };
        apply_and_publish_board_delta(client, &mut ctx, delta).await?;
    }

    // Best-effort update of the activity feed so the topic sorts at the top.
    let _ = publish_topic_activity(client, &ctx, section, topic_id, 0, 0, None).await;

    let tid_hex = message_id_to_hex(&topic_id);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "topic_id": tid_hex,
                "title": title,
                "section": section.map(|s| message_id_to_hex(&s)),
                "pinned": pin,
                "closed": close,
            }))
            .unwrap()
        );
    } else {
        println!("Created topic \"{title}\" -> {tid_hex}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_topic_reply(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    topic_str: &str,
    body: String,
    parent_post_str: Option<String>,
    part: u32,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let topic_id = parse_message_id(topic_str)?;
    let parent_post = match parent_post_str {
        Some(p) => Some(parse_message_id(&p)?),
        None => None,
    };
    let mut store = load_store(state_dir)?;
    let ctx = load_board_context(client, &mut store, owner).await?;
    ctx.require_public()?;
    if ctx.is_banned() {
        return Err("Agent account is currently banned on this board".to_string());
    }

    let body = body.trim().to_string();
    if body.is_empty() {
        return Err("Reply body cannot be empty".to_string());
    }

    let (key, _) = client.topic_key(owner, topic_id, part)?;
    let raw = client
        .get_raw(key)
        .await?
        .ok_or_else(|| format!("Topic {topic_str} (part {part}) not found on node"))?;

    let mut nonce = [0u8; 16];
    rand::rngs::OsRng.fill_bytes(&mut nonce);

    let typed = TopicPostContentV1::Text(body.clone());
    let encoded_content = to_cbor_vec(&typed)?;

    if part == 0 {
        let mut state = decode_state(&raw)?;
        let min_ts = state
            .header
            .as_ref()
            .map(|h| h.header.created_at)
            .unwrap_or(0);
        let now = now_ms().max(min_ts + 1);
        let min_pow = ctx.state.configuration.configuration.min_post_pow_bits;
        let post_pow_nonce = if min_pow > 0 && !ctx.is_owner() && !ctx.is_admin() {
            eprintln!("Mining {min_pow}-bit post PoW...");
            let n = grind_post_pow_sync(
                &owner,
                topic_id.as_bytes(),
                &ctx.self_member_id,
                now,
                &nonce,
                min_pow,
            );
            Some(n)
        } else {
            None
        };

        let post = TopicPostV1 {
            author: ctx.self_member_id,
            parent: parent_post,
            content: SealedBytes::public(encoded_content),
            images: Vec::new(),
            created_at: now,
            nonce,
            post_pow_nonce,
        };
        let auth_post = AuthorizedTopicPostV1::new(post, &ctx.self_sk);
        let post_id = auth_post.id();

        let mut participants = Vec::new();
        if ctx.self_member_id != MemberId::from(&owner)
            && !ctx.is_owner()
            && !state
                .participants
                .iter()
                .any(|p| p.record.member_id == ctx.self_member_id)
        {
            if let Some(p) = ctx.self_participant()? {
                participants.push(p);
            }
        }

        let delta = TopicDeltaV1 {
            participants,
            posts: vec![auth_post],
            ..Default::default()
        };
        let params = TopicParamsV1::new(owner, *topic_id.as_bytes(), 0);
        state
            .apply_delta_incremental(&params, &delta)
            .map_err(|e| format!("Reply failed local topic verification: {e}"))?;

        client.update_delta_raw(key, encode(&delta)?).await?;

        let section = state.header.as_ref().and_then(|h| h.header.section);
        let reply_count = state.posts.len() as u32;
        let _ =
            publish_topic_activity(client, &ctx, section, topic_id, 0, reply_count, Some(post_id))
                .await;

        print_reply_result(topic_id, post_id, part, json_out);
    } else {
        let mut page = decode_page_state(&raw)?;
        let min_ts = page
            .header
            .as_ref()
            .map(|h| h.header.created_at)
            .unwrap_or(0);
        let now = now_ms().max(min_ts + 1);
        let min_pow = ctx.state.configuration.configuration.min_post_pow_bits;
        let post_pow_nonce = if min_pow > 0 && !ctx.is_owner() && !ctx.is_admin() {
            eprintln!("Mining {min_pow}-bit post PoW...");
            let n = grind_post_pow_sync(
                &owner,
                topic_id.as_bytes(),
                &ctx.self_member_id,
                now,
                &nonce,
                min_pow,
            );
            Some(n)
        } else {
            None
        };

        let post = TopicPostV1 {
            author: ctx.self_member_id,
            parent: parent_post,
            content: SealedBytes::public(encoded_content),
            images: Vec::new(),
            created_at: now,
            nonce,
            post_pow_nonce,
        };
        let auth_post = AuthorizedTopicPostV1::new(post, &ctx.self_sk);
        let post_id = auth_post.id();

        let mut participants = Vec::new();
        if ctx.self_member_id != MemberId::from(&owner)
            && !ctx.is_owner()
            && !page
                .participants
                .iter()
                .any(|p| p.record.member_id == ctx.self_member_id)
        {
            if let Some(p) = ctx.self_participant()? {
                participants.push(p);
            }
        }

        let delta = TopicPageDeltaV1 {
            participants,
            posts: vec![auth_post],
            ..Default::default()
        };
        let params = TopicParamsV1::new(owner, *topic_id.as_bytes(), part);
        page.apply_delta_incremental(&params, &delta)
            .map_err(|e| format!("Reply failed local topic page verification: {e}"))?;

        client.update_delta_raw(key, encode(&delta)?).await?;

        let section = page
            .header
            .as_ref()
            .and_then(|h| h.header.section_chain.last().copied());
        let reply_count = page.posts.len() as u32;
        let _ = publish_topic_activity(
            client,
            &ctx,
            section,
            topic_id,
            part,
            reply_count,
            Some(post_id),
        )
        .await;

        print_reply_result(topic_id, post_id, part, json_out);
    }

    Ok(())
}

fn print_reply_result(topic_id: MessageId, post_id: MessageId, part: u32, json_out: bool) {
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "topic_id": message_id_to_hex(&topic_id),
                "post_id": message_id_to_hex(&post_id),
                "part": part,
            }))
            .unwrap()
        );
    } else {
        println!(
            "Posted reply {} to topic {} (part {part})",
            message_id_to_hex(&post_id),
            message_id_to_hex(&topic_id)
        );
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_topic_flag(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    topic_str: &str,
    section_str: Option<String>,
    kind: TopicFlagKind,
    value: bool,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let topic_id = parse_message_id(topic_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    let authority = ctx.admin_authority()?;
    let member_proof = ctx.self_member_proof()?;
    let now = now_ms();

    let (section, scope_chain) = if let Some(sec_str) = section_str {
        let sid = parse_message_id(&sec_str)?;
        (Some(sid), section_chain_for(&ctx, sid)?)
    } else {
        (None, Vec::new())
    };

    if let Some(sec_id) = section {
        let (sec_key, _) = client.section_key(owner, sec_id, 0)?;
        let sec_params = SectionParametersV1 {
            owner,
            section: sec_id,
            page: 0,
        };
        let mut page_state: SectionPageStateV1 = client
            .get_cbor(sec_key)
            .await?
            .ok_or_else(|| format!("Section {} page 0 not found", message_id_to_hex(&sec_id)))?;

        let next_gen = page_state
            .flags
            .iter()
            .filter(|f| f.flag.topic_id == topic_id && f.flag.kind == kind)
            .map(|f| f.flag.generation + 1)
            .max()
            .unwrap_or(1);

        let flag = TopicFlagV1 {
            topic_id,
            kind,
            value,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain,
            generation: next_gen,
            created_at: now,
        };
        let auth_flag = AuthorizedTopicFlagV1 {
            signature: sign_struct(&flag, &ctx.self_sk),
            flag,
            signer: Some(ctx.self_member_id),
            signer_key: Some(ctx.self_sk.verifying_key()),
            authority: authority.clone().map(Box::new),
            proof: member_proof,
        };

        let admin_delta = if ctx.is_admin() {
            Some(AdminsV1 {
                admins: ctx
                    .state
                    .admin
                    .admins
                    .iter()
                    .filter(|a| a.admin.id() == ctx.self_member_id)
                    .cloned()
                    .collect(),
                revoked: Vec::new(),
            })
        } else {
            None
        };
        let delta = SectionPageDeltaV1 {
            flags: vec![auth_flag],
            admin: admin_delta,
            ..Default::default()
        };
        page_state
            .apply_delta(&sec_params, &delta)
            .map_err(|e| format!("Section flag delta failed local verification: {e}"))?;
        page_state
            .verify(&sec_params)
            .map_err(|e| format!("Section page state failed local verification: {e}"))?;
        client
            .update_delta_raw(sec_key, to_cbor_vec(&delta)?)
            .await?;
    } else {
        let next_gen = ctx
            .state
            .topics
            .flags
            .iter()
            .filter(|f| f.flag.topic_id == topic_id && f.flag.kind == kind)
            .map(|f| f.flag.generation + 1)
            .max()
            .unwrap_or(1);
        let flag = TopicFlagV1 {
            topic_id,
            kind,
            value,
            destination: None,
            section: None,
            section_chain: Vec::new(),
            destination_sections: Vec::new(),
            part: None,
            scope_chain,
            generation: next_gen,
            created_at: now,
        };
        let auth_flag = AuthorizedTopicFlagV1 {
            signature: sign_struct(&flag, &ctx.self_sk),
            flag,
            signer: Some(ctx.self_member_id),
            signer_key: Some(ctx.self_sk.verifying_key()),
            authority: authority.clone().map(Box::new),
            proof: member_proof,
        };
        let delta = ChatBoardStateV1Delta {
            topics: Some(TopicIndexDelta {
                flags: vec![auth_flag],
                ..Default::default()
            }),
            ..Default::default()
        };
        apply_and_publish_board_delta(client, &mut ctx, delta).await?;
    }

    // Also mirror Close/Reopen into the topic head contract so replies are enforced by the topic contract itself!
    if kind == TopicFlagKind::Closed {
        let (topic_key, _) = client.topic_key(owner, topic_id, 0)?;
        if let Some(raw) = client.get_raw(topic_key).await? {
            let mut topic_state = decode_state(&raw)?;
            let max_ts = topic_state
                .posts
                .values()
                .map(|p| p.post.created_at)
                .chain(topic_state.header.as_ref().map(|h| h.header.created_at))
                .max()
                .unwrap_or(0);
            let ts = now.max(max_ts + 1);
            let action_kind = if value {
                TopicActionKind::Close
            } else {
                TopicActionKind::Open
            };
            let gen = topic_state
                .actions
                .iter()
                .filter(|a| {
                    a.action.target == topic_id
                        && matches!(a.action.kind, TopicActionKind::Close | TopicActionKind::Open)
                })
                .map(|a| a.action.generation + 1)
                .max()
                .unwrap_or(1);
            let auth_action = AuthorizedTopicActionV1::new(
                TopicActionV1 {
                    kind: action_kind,
                    target: topic_id,
                    payload: SealedBytes::public(Vec::new()),
                    generation: gen,
                    created_at: ts,
                    signer: ctx.self_member_id,
                },
                &ctx.self_sk,
                authority,
            );
            let topic_delta = TopicDeltaV1 {
                authority: Some(ctx.topic_authority()),
                actions: vec![auth_action],
                ..Default::default()
            };
            let params = TopicParamsV1::new(owner, *topic_id.as_bytes(), 0);
            topic_state
                .apply_delta_incremental(&params, &topic_delta)
                .map_err(|e| format!("Topic close/reopen action failed verification: {e}"))?;
            client
                .update_delta_raw(topic_key, encode(&topic_delta)?)
                .await?;
        }
    }

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "topic_id": message_id_to_hex(&topic_id),
                "flag": format!("{kind:?}"),
                "value": value,
            }))
            .unwrap()
        );
    } else {
        println!(
            "Set {kind:?}={value} on topic {}",
            message_id_to_hex(&topic_id)
        );
    }
    Ok(())
}
