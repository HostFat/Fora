//! Group and section management commands (`group create`, `section list/create/update/delete`).

use crate::board::{apply_and_publish_board_delta, load_board_context, now_ms, now_system_time};
use crate::client::{to_cbor_vec, FreenetClient};
use crate::store::{
    load_store, message_id_to_hex, parse_key_set_id, parse_message_id, parse_role_id,
};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::pages::{
    AuthorizedTopicPageListV1, TopicPageListV1, DEFAULT_TOPIC_PAGE_SIZE,
};
use fora_core::board_state::roles::RoleId;
use fora_core::board_state::section_pages::{
    AuthorizedSectionPageHeaderV1, SectionPageHeaderV1, SectionPageStateV1,
};
use fora_core::board_state::sections::{
    AuthorizedSectionV1, SectionParametersV1, SectionV1, SectionsDelta,
};
use fora_core::board_state::ChatBoardStateV1Delta;
use rand::RngCore;
use serde_json::json;
use std::path::Path;

pub async fn cmd_section_list(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let ctx = load_board_context(client, &mut store, owner).await?;

    let mut active: Vec<_> = ctx
        .state
        .sections
        .sections
        .iter()
        .filter(|s| !s.section.deleted)
        .collect();
    active.sort_by_key(|s| (s.section.sort_order, s.section.id));

    if json_out {
        let items: Vec<_> = active
            .iter()
            .map(|s| {
                let sec = &s.section;
                json!({
                    "id": message_id_to_hex(&sec.id),
                    "is_group": sec.is_group,
                    "name": sec.name,
                    "description": sec.description,
                    "parent": sec.parent.map(|p| message_id_to_hex(&p)),
                    "icon": sec.icon,
                    "color": sec.color,
                    "sort_order": sec.sort_order,
                    "images_allowed": sec.images_allowed,
                    "auto_moderated_topics": sec.auto_moderated_topics,
                    "allowed_roles": sec.allowed_roles.iter().map(hex::encode).collect::<Vec<_>>(),
                    "generation": sec.generation,
                })
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&items).unwrap());
    } else if active.is_empty() {
        println!("No groups or sections yet.");
    } else {
        for s in active {
            let sec = &s.section;
            let kind = if sec.is_group { "GROUP  " } else { "SECTION" };
            let parent_str = sec
                .parent
                .map(|p| format!("  parent={}", message_id_to_hex(&p)))
                .unwrap_or_default();
            println!(
                "{kind}  {}  \"{}\"  (order={}){}",
                message_id_to_hex(&sec.id),
                sec.name,
                sec.sort_order,
                parent_str
            );
            if let Some(desc) = &sec.description {
                println!("         desc: {desc}");
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_section_create(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    is_group: bool,
    name: String,
    parent_str: Option<String>,
    description: Option<String>,
    icon: Option<String>,
    color: String,
    allowed_roles_str: Vec<String>,
    images_allowed: bool,
    auto_moderated: Option<bool>,
    sort_order_override: Option<i32>,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    ctx.require_public()?;
    let authority = ctx.admin_authority()?;

    let name = name.trim().to_string();
    if name.is_empty() {
        return Err("Section/group name cannot be empty".to_string());
    }

    let parent = match parent_str {
        Some(p) => {
            let pid = parse_message_id(&p)?;
            if ctx.state.sections.section(&pid).is_none() {
                return Err(format!("Parent section/group {p} does not exist on this board"));
            }
            Some(pid)
        }
        None => None,
    };

    let mut allowed_roles: Vec<RoleId> = Vec::new();
    for r in allowed_roles_str {
        allowed_roles.push(parse_role_id(&r)?);
    }
    allowed_roles.sort();
    allowed_roles.dedup();

    let mut id_bytes = [0u8; 32];
    rand::rngs::OsRng.fill_bytes(&mut id_bytes);
    let id = MessageId::from_bytes(id_bytes);

    let sort_order = sort_order_override.unwrap_or_else(|| {
        ctx.state
            .sections
            .sections
            .iter()
            .filter(|s| !s.section.deleted && s.section.is_group == is_group && s.section.parent == parent)
            .map(|s| s.section.sort_order + 1)
            .max()
            .unwrap_or(0)
    });

    let child_contract = if is_group {
        None
    } else {
        let (sec_key, sec_container) = client.section_key(owner, id, 0)?;
        Some((sec_key, sec_container))
    };

    let now = now_system_time();
    let section = SectionV1 {
        id,
        parent,
        name: name.clone(),
        description: description.and_then(|d| {
            let t = d.trim().to_string();
            if t.is_empty() { None } else { Some(t) }
        }),
        icon: icon.as_deref().and_then(fora_core::board_state::content::normalize_icon),
        color,
        allowed_roles: allowed_roles.clone(),
        sealed_name: None,
        hidden: false,
        is_group,
        images_allowed,
        auto_moderated_topics: auto_moderated,
        sort_order,
        generation: 1,
        deleted: false,
        contract: child_contract.as_ref().map(|(k, _)| *k.id()),
        signed_at: now,
    };
    let authorized = AuthorizedSectionV1::new(section, &ctx.self_sk, authority.clone());

    // For real sections (not group headings), initialize and PUT page 0 manifest contract first!
    if let Some((_sec_key, sec_container)) = child_contract {
        let mut section_chain = vec![id];
        let mut cur = parent;
        while let Some(pid) = cur {
            if let Some(psec) = ctx.state.sections.section(&pid) {
                if !psec.is_group {
                    section_chain.push(pid);
                }
                cur = psec.parent;
            } else {
                break;
            }
        }
        section_chain.reverse();

        let header = AuthorizedSectionPageHeaderV1::new_with_authority(
            SectionPageHeaderV1 {
                board: owner,
                section: id,
                section_chain,
                page: 0,
                page_size: DEFAULT_TOPIC_PAGE_SIZE,
                allowed_roles,
                created_at: now_ms(),
            },
            &ctx.self_sk,
            authority.clone(),
        );
        let topic_pages = AuthorizedTopicPageListV1::new_with_authority(
            id,
            Vec::new(),
            DEFAULT_TOPIC_PAGE_SIZE,
            &ctx.self_sk,
            authority.clone(),
            now_ms(),
        );
        let mut page_state = SectionPageStateV1 {
            owner_keys: ctx.founding_owner_keys().ok(),
            header: Some(header),
            topic_pages: TopicPageListV1(Some(topic_pages)),
            ..Default::default()
        };
        if authority.is_some() {
            page_state.admin = ctx.state.admin.clone();
        }
        if !ctx.state.ownership.transfers.is_empty() {
            page_state.ownership = ctx.state.ownership.clone();
            page_state.admin = ctx.state.admin.clone();
        }
        page_state.sort();

        let sec_params = SectionParametersV1 {
            owner,
            section: id,
            page: 0,
        };
        page_state
            .verify(&sec_params)
            .map_err(|e| format!("Initial section page 0 verification failed: {e}"))?;

        client
            .put_raw(sec_container, to_cbor_vec(&page_state)?)
            .await?;
    }

    let delta = ChatBoardStateV1Delta {
        sections: Some(SectionsDelta {
            sections: vec![authorized],
        }),
        ..Default::default()
    };
    apply_and_publish_board_delta(client, &mut ctx, delta).await?;

    let id_hex = message_id_to_hex(&id);
    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "id": id_hex,
                "is_group": is_group,
                "name": name,
                "parent": parent.map(|p| message_id_to_hex(&p)),
                "sort_order": sort_order,
            }))
            .unwrap()
        );
    } else {
        let kind = if is_group { "group" } else { "section" };
        println!("Created {kind} \"{name}\" -> {id_hex}");
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn cmd_section_update(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    section_str: &str,
    name: Option<String>,
    description: Option<String>,
    icon: Option<String>,
    color: Option<String>,
    sort_order: Option<i32>,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let section_id = parse_message_id(section_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    ctx.require_public()?;
    let authority = ctx.admin_authority()?;

    let existing = ctx
        .state
        .sections
        .section(&section_id)
        .ok_or_else(|| format!("Section {section_str} not found on board"))?
        .clone();

    let mut next = existing;
    if let Some(n) = name {
        let t = n.trim().to_string();
        if t.is_empty() {
            return Err("Section name cannot be empty".to_string());
        }
        next.name = t;
    }
    if let Some(d) = description {
        let t = d.trim().to_string();
        next.description = if t.is_empty() { None } else { Some(t) };
    }
    if let Some(i) = icon {
        next.icon = fora_core::board_state::content::normalize_icon(&i);
    }
    if let Some(c) = color {
        next.color = c;
    }
    if let Some(order) = sort_order {
        next.sort_order = order;
    }
    next.generation = next.generation.saturating_add(1);
    next.signed_at = now_system_time();

    let authorized = AuthorizedSectionV1::new(next.clone(), &ctx.self_sk, authority);
    let delta = ChatBoardStateV1Delta {
        sections: Some(SectionsDelta {
            sections: vec![authorized],
        }),
        ..Default::default()
    };
    apply_and_publish_board_delta(client, &mut ctx, delta).await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "id": message_id_to_hex(&section_id),
                "name": next.name,
                "generation": next.generation,
            }))
            .unwrap()
        );
    } else {
        println!(
            "Updated section {} (\"{}\", gen={})",
            message_id_to_hex(&section_id),
            next.name,
            next.generation
        );
    }
    Ok(())
}

pub async fn cmd_section_delete(
    client: &mut FreenetClient,
    state_dir: &Path,
    board_str: &str,
    section_str: &str,
    json_out: bool,
) -> Result<(), String> {
    let owner = parse_key_set_id(board_str)?;
    let section_id = parse_message_id(section_str)?;
    let mut store = load_store(state_dir)?;
    let mut ctx = load_board_context(client, &mut store, owner).await?;
    let authority = ctx.admin_authority()?;

    let existing = ctx
        .state
        .sections
        .section(&section_id)
        .ok_or_else(|| format!("Section {section_str} not found on board"))?
        .clone();

    let mut deleted = existing;
    deleted.deleted = true;
    deleted.generation = deleted.generation.saturating_add(1);
    deleted.signed_at = now_system_time();

    let authorized = AuthorizedSectionV1::new(deleted, &ctx.self_sk, authority);
    let delta = ChatBoardStateV1Delta {
        sections: Some(SectionsDelta {
            sections: vec![authorized],
        }),
        ..Default::default()
    };
    apply_and_publish_board_delta(client, &mut ctx, delta).await?;

    if json_out {
        println!(
            "{}",
            serde_json::to_string_pretty(&json!({
                "deleted": true,
                "id": message_id_to_hex(&section_id),
            }))
            .unwrap()
        );
    } else {
        println!("Deleted section {}", message_id_to_hex(&section_id));
    }
    Ok(())
}
