//! Section management, topic move/merge/split, reporting, and authority propagation.

use fora_core::sort::CompactSort;
use super::*;

pub(super) fn section_snapshot_from_board(
    board: &BoardData,
    section_id: MessageId,
) -> Result<SectionSnapshotV1, String> {
    let section = board
        .board_state
        .sections
        .section(&section_id)
        .ok_or("the section does not exist")?;
    Ok(SectionSnapshotV1 {
        section: section_id,
        parent: section.parent,
        chain: board.board_state.sections.chain(&section_id),
        allowed_roles: section.allowed_roles.clone(),
        sealed_name: section.sealed_name.clone(),
        hidden: section.hidden,
        images_allowed: section.images_allowed,
        auto_moderated_topics: section.auto_moderated_topics,
        generation: section.generation,
        signed_at: system_time_ms(section.signed_at),
    })
}

/// Move a topic to another section. The owner signs a Move action carrying the
/// new section snapshot on `part == 0` and a board `Section` flag for the index.
pub async fn move_topic(
    owner: KeySetId,
    topic_id: MessageId,
    _part: u32,
    section_id: MessageId,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    if !board.is_current_owner() {
        return Err("only the board owner can move a topic for now".to_string());
    }
    let conversation = conversation_for_peek(owner, topic_id, 0)?;
    let head = conversation
        .state
        .as_head()
        .ok_or("topic head is not loaded")?;
    let header = head
        .header
        .as_ref()
        .ok_or("the topic is still loading")?;
    let snapshot = section_snapshot_from_board(&board, section_id)?;
    let owner_key = board.owner_key();
    let authorized_snapshot = AuthorizedSectionSnapshotV1::new(snapshot.clone(), owner_key, None);
    let payload = SealedBytes::public(encode(&authorized_snapshot)?);
    let now = system_time_ms(get_current_system_time()).max(header.header.created_at);
    let signer = MemberId::from(&owner_key.verifying_key());
    let generation = head
        .latest_action(header.header.id(), TopicActionKind::Move)
        .map(|entry| entry.action.generation + 1)
        .unwrap_or(1);
    let action = fora_topic_core::TopicActionV1 {
        kind: TopicActionKind::Move,
        target: header.header.id(),
        payload,
        generation,
        created_at: now,
        signer,
        replaces_images: false,
    };
    let authorized = fora_topic_core::AuthorizedTopicActionV1::new(action, owner_key, None);
    publish_topic_delta(
        *conversation.key.id(),
        TopicDeltaV1 {
            actions: vec![authorized],
            ..Default::default()
        },
    )
    .await?;

    let index = crate::components::app::section_contract::merged_index_peek(
        owner,
        &board.board_state.topics,
    );
    let base = index.entry(&topic_id).ok_or("the topic is not indexed")?;
    let current_generation = index
        .flag(&topic_id, TopicFlagKind::Section)
        .map(|flag| flag.generation)
        .unwrap_or(0);
    let flag = TopicFlagV1 {
        topic_id,
        kind: TopicFlagKind::Section,
        value: true,
        destination: None,
        section: Some(section_id),
        section_chain: snapshot.chain,
        destination_sections: board
            .board_state
            .sections
            .chain_only(&section_id)
            .sections,
        part: None,
        scope_chain: base.entry.section_chain.clone(),
        generation: current_generation + 1,
        created_at: now,
    };
    let authorized_flag = AuthorizedTopicFlagV1 {
        signature: fora_core::util::sign_struct(&flag, owner_key),
        flag,
        signer: Some(signer),
        signer_key: Some(owner_key.verifying_key()),
        authority: None,
        proof: None,
    };
    let board_delta = ChatBoardStateV1Delta {
        topics: Some(TopicIndexDelta {
            flags: vec![authorized_flag],
            ..Default::default()
        }),
        ..Default::default()
    };
    apply_topic_board_delta(owner, topic_id, board_delta).await
}

/// Merge a topic into another one as a link. Replies stay in the source
/// contract; the Merge action is recorded on `part == 0` and the index marks
/// the source as merged.
pub async fn merge_topic(
    owner: KeySetId,
    topic_id: MessageId,
    _part: u32,
    destination: MessageId,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    if !board.is_current_owner() {
        return Err("only the board owner can merge topics for now".to_string());
    }
    if topic_id == destination {
        return Err("a topic cannot merge into itself".to_string());
    }
    let index = crate::components::app::section_contract::merged_index_peek(
        owner,
        &board.board_state.topics,
    );
    if index.entry(&destination).is_none() {
        return Err("the destination topic is not indexed".to_string());
    }
    let source_section = index.section_of(&topic_id).0;
    let destination_section = index.section_of(&destination).0;
    let dest_on_page0 = source_section
        .and_then(|section| {
            crate::components::app::section_contract::section_page_index_peek(owner, section, 0)
        })
        .is_some_and(|manifest| manifest.entry(&destination).is_some());
    let (flag_section, flag_section_chain) =
        if source_section != destination_section || !dest_on_page0 {
            let section = destination_section
                .ok_or("a cross-section merge needs a destination section")?;
            let chain = board.board_state.sections.chain(&section);
            (Some(section), chain)
        } else {
            (None, Vec::new())
        };
    let conversation = conversation_for_peek(owner, topic_id, 0)?;
    let head = conversation
        .state
        .as_head()
        .ok_or("topic head is not loaded")?;
    let header = head
        .header
        .as_ref()
        .ok_or("the topic is still loading")?;
    let now = system_time_ms(get_current_system_time()).max(header.header.created_at);
    let owner_key = board.owner_key();
    let signer = MemberId::from(&owner_key.verifying_key());
    let generation = head
        .latest_action(header.header.id(), TopicActionKind::Merge)
        .map(|entry| entry.action.generation + 1)
        .unwrap_or(1);
    let action = fora_topic_core::TopicActionV1 {
        kind: TopicActionKind::Merge,
        target: header.header.id(),
        payload: SealedBytes::public(destination.as_bytes().to_vec()),
        generation,
        created_at: now,
        signer,
        replaces_images: false,
    };
    let authorized = fora_topic_core::AuthorizedTopicActionV1::new(action, owner_key, None);
    publish_topic_delta(
        *conversation.key.id(),
        TopicDeltaV1 {
            actions: vec![authorized],
            ..Default::default()
        },
    )
    .await?;

    let base = index.entry(&topic_id).ok_or("the topic is not indexed")?;
    let current_generation = index
        .flag(&topic_id, TopicFlagKind::Merged)
        .map(|flag| flag.generation)
        .unwrap_or(0);
    let flag = TopicFlagV1 {
        topic_id,
        kind: TopicFlagKind::Merged,
        value: true,
        destination: Some(destination),
        section: flag_section,
        section_chain: flag_section_chain,
        destination_sections: flag_section
            .map(|section| {
                board
                    .board_state
                    .sections
                    .chain_only(&section)
                    .sections
            })
            .unwrap_or_default(),
        part: None,
        scope_chain: base.entry.section_chain.clone(),
        generation: current_generation + 1,
        created_at: now,
    };
    let authorized_flag = AuthorizedTopicFlagV1 {
        signature: fora_core::util::sign_struct(&flag, owner_key),
        flag,
        signer: Some(signer),
        signer_key: Some(owner_key.verifying_key()),
        authority: None,
        proof: None,
    };
    let board_delta = ChatBoardStateV1Delta {
        topics: Some(TopicIndexDelta {
            flags: vec![authorized_flag],
            ..Default::default()
        }),
        ..Default::default()
    };
    apply_topic_board_delta(owner, topic_id, board_delta).await
}

/// Split one text reply into a new topic and mark the original reply as moved.
pub async fn split_reply(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    reply_id: MessageId,
    title: String,
    section: Option<MessageId>,
) -> Result<MessageId, String> {
    let board = board_for_peek(owner)?;
    if !board.is_current_owner() {
        return Err("only the board owner can split a reply for now".to_string());
    }
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    let post = conversation
        .state
        .posts()
        .get(&reply_id)
        .ok_or("the reply is not in this topic")?;
    let body = match read_post_content(&board, &post.post.content) {
        Some(TopicPostContentV1::Text(text)) => text,
        Some(TopicPostContentV1::Poll(_)) => {
            return Err("splitting a poll is not supported yet".to_string());
        }
        None => return Err("the reply content could not be read".to_string()),
    };
    let new_topic = create_topic(owner, title, body, section).await?;
    let now = system_time_ms(get_current_system_time()).max(post.post.created_at);
    let owner_key = board.owner_key();
    let signer = MemberId::from(&owner_key.verifying_key());
    let generation = conversation
        .state
        .latest_action(reply_id, TopicActionKind::Split)
        .map(|entry| entry.action.generation + 1)
        .unwrap_or(1);
    let action = fora_topic_core::TopicActionV1 {
        kind: TopicActionKind::Split,
        target: reply_id,
        payload: SealedBytes::public(new_topic.as_bytes().to_vec()),
        generation,
        created_at: now,
        signer,
        replaces_images: false,
    };
    let mut authorized = fora_topic_core::AuthorizedTopicActionV1::new(action, owner_key, None);
    if matches!(&conversation.state, TopicPartState::Page(_)) {
        authorized = authorized.with_signer_key(owner_key.verifying_key());
    }
    publish_part_action(&conversation, authorized).await?;
    Ok(new_topic)
}


/// Report a topic or one of its posts. Reports live in the per-board
/// moderation contract, so the moderation queue sees them without rewriting
/// the section page.
pub async fn report_post(
    owner: KeySetId,
    topic_id: MessageId,
    post_id: Option<MessageId>,
    reason: ReportReason,
    body: String,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    let mut index = crate::components::app::section_contract::merged_index_peek(
        owner,
        &board.board_state.topics,
    );
    crate::components::app::moderation_contract::apply_to_index_peek(
        owner,
        &board.board_state,
        &mut index,
    );
    if index.entry(&topic_id).is_none() {
        return Err("the topic is not indexed".to_string());
    }
    let body = body.trim().to_string();
    if body.len() > 2_000 {
        return Err("the report is too long".to_string());
    }
    let reporter = MemberId::from(&board.self_sk.verifying_key());
    let now = system_time_ms(get_current_system_time());
    let mut recent_reports: Vec<i64> = index
        .reports
        .iter()
        .filter(|entry| entry.report.reporter == reporter)
        .map(|entry| entry.report.created_at)
        .collect();
    recent_reports.push(now);
    if exceeds_window(
        &recent_reports,
        REPORT_RATE_WINDOW_MS,
        MAX_REPORTS_PER_WINDOW,
    ) {
        return Err("too many reports sent in the last hour; wait before sending another".to_string());
    }
    let generation = index
        .reports
        .iter()
        .filter(|entry| {
            entry.report.topic_id == topic_id
                && entry.report.post_id == post_id
                && entry.report.reporter == reporter
        })
        .map(|entry| entry.report.generation + 1)
        .max()
        .unwrap_or(1);
    let section = index.section_of(&topic_id).0;
    let signer_vk = board.self_sk.verifying_key();
    let proof =
        crate::components::app::member_contract::build_member_proof(owner, &signer_vk).map(Box::new);
    let report = TopicReportV1 {
        topic_id,
        post_id,
        reporter,
        reason,
        body: seal_text(&board, &body)?,
        created_at: now,
        generation,
    };
    let authorized = AuthorizedTopicReportV1 {
        signature: fora_core::util::sign_struct(&report, &board.self_sk),
        report,
        signer_key: Some(signer_vk),
        proof,
    };
    crate::components::app::moderation_contract::record_report(owner, section, authorized).await
}


pub async fn resolve_report(
    owner: KeySetId,
    topic_id: MessageId,
    post_id: Option<MessageId>,
    reporter: MemberId,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    let mut index = crate::components::app::section_contract::merged_index_peek(
        owner,
        &board.board_state.topics,
    );
    crate::components::app::moderation_contract::apply_to_index_peek(
        owner,
        &board.board_state,
        &mut index,
    );
    let report = index
        .reports
        .iter()
        .find(|entry| {
            entry.report.topic_id == topic_id
                && entry.report.post_id == post_id
                && entry.report.reporter == reporter
        })
        .ok_or("the report does not exist")?;
    let _ = report;
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let owner_id = board.current_owner_id();
    let (topic_section, chain) = index.section_of(&topic_id);
    let section = topic_section;
    let (signer_sk, signer, authority) = if self_id != owner_id
        && board.can_moderate(&chain)
    {
        (
            board.self_sk.clone(),
            self_id,
            admin_authority_proof(&board.board_state, &self_id).or_else(|| {
                moderation_authority_proof(
                    &board.board_state,
                    &self_id,
                    ModerationPower::Delete,
                    &chain,
                )
            }),
        )
    } else if board.is_current_owner() {
        (board.owner_key().clone(), owner_id, None)
    } else {
        return Err("only a moderator can resolve a report".to_string());
    };
    let ownership_transfers =
        crate::components::app::member_contract::ownership_proof_for(&board);
    let generation = index
        .report_resolutions
        .iter()
        .filter(|entry| {
            entry.resolution.topic_id == topic_id
                && entry.resolution.post_id == post_id
                && entry.resolution.reporter == reporter
        })
        .map(|entry| entry.resolution.generation + 1)
        .max()
        .unwrap_or(1);
    let resolution = TopicReportResolutionV1 {
        topic_id,
        post_id,
        reporter,
        resolved_by: signer,
        created_at: system_time_ms(get_current_system_time()),
        generation,
    };
    let authorized = AuthorizedTopicReportResolutionV1 {
        signature: fora_core::util::sign_struct(&resolution, &signer_sk),
        resolution,
        signer_key: Some(signer_sk.verifying_key()),
        authority: authority.clone().map(Box::new),
        ownership_transfers,
    };
    crate::components::app::moderation_contract::record_resolution(owner, section, authorized)
        .await
}

pub fn report_body(board: &BoardData, report: &TopicReportV1) -> String {
    read_text(board, &report.body).unwrap_or_default()
}

/// Fields the current section record already stores. A group is a heading:
/// it has no topic contract. A section still gets the child contract.
#[derive(Clone, Debug)]
pub struct NewSection {
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: String,
    pub parent: Option<MessageId>,
    pub is_group: bool,
    pub allowed_roles: Vec<fora_core::board_state::roles::RoleId>,
    pub hidden: bool,
    pub images_allowed: bool,
    pub auto_moderated_topics: Option<bool>,
}

/// Editable fields for an existing section or group.
#[derive(Clone, Debug)]
pub struct SectionUpdate {
    pub id: MessageId,
    pub name: String,
    pub description: Option<String>,
    pub icon: Option<String>,
    pub color: String,
    pub parent: Option<MessageId>,
    pub allowed_roles: Option<Vec<fora_core::board_state::roles::RoleId>>,
    pub hidden: Option<bool>,
    pub images_allowed: Option<bool>,
    pub auto_moderated_topics: Option<Option<bool>>,
}

/// Resolve the signing key and optional admin proof for section operations.
fn section_signer(
    board: &BoardData,
) -> Result<(&fora_core::crypto::ForaSigningKey, Option<AuthorityProof>), String> {
    if board.is_current_owner() {
        return Ok((board.owner_key(), None));
    }
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let active_admin = board
        .board_state
        .admin
        .admins
        .iter()
        .find(|entry| {
            entry.admin.id() == self_id
                && !board.board_state.admin.revoked.iter().any(|rev| {
                    rev.id() == self_id && rev.revocation.generation >= entry.admin.generation
                })
        })
        .cloned();
    if let Some(admin) = active_admin {
        return Ok((
            &board.self_sk,
            Some(AuthorityProof {
                admin: Some(admin),
                grant: None,
            }),
        ));
    }
    Err("only the board owner or an admin can manage sections".to_string())
}

/// Compute the next `sort_order` for a newly appended sibling section or group.
fn next_sibling_sort_order(
    board: &BoardData,
    is_group: bool,
    parent: Option<MessageId>,
) -> i32 {
    board
        .board_state
        .sections
        .sections
        .iter()
        .filter(|entry| {
            !entry.section.deleted
                && entry.section.is_group == is_group
                && entry.section.parent == parent
        })
        .map(|entry| entry.section.sort_order)
        .max()
        .map(|max_order| max_order.max(0).saturating_add(100))
        .unwrap_or(100)
}

/// Ensure a group is expanded locally after a section is created inside or moved into it.
fn expand_group_locally(owner: KeySetId, group_id: MessageId) {
    BOARDS.with_mut(|boards| {
        if let Some(board) = boards.map.get_mut(&owner) {
            board.collapsed_groups.retain(|id| *id != group_id);
        }
    });
}

/// Sentinel value stored in `SectionV1.color` when a section displays no colored accent bar.
/// Older clients treat `background-color: none;` as invalid CSS (transparent) instead of
/// falling back to indigo, preserving backwards compatibility without any WASM change.
pub const SECTION_COLOR_NONE: &str = "none";

/// Normalize a user-supplied section color string to either `"none"` or lowercase `#rrggbb`.
/// Accepts `"none"` (case-insensitive), `#rrggbb`, `rrggbb`, `#rgb`, or `rgb`.
pub fn normalize_section_color(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case(SECTION_COLOR_NONE) {
        return Some(SECTION_COLOR_NONE.to_string());
    }
    let hex = trimmed.strip_prefix('#').unwrap_or(trimmed);
    if hex.len() == 6 && hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        return Some(format!("#{}", hex.to_ascii_lowercase()));
    }
    if hex.len() == 3 && hex.chars().all(|ch| ch.is_ascii_hexdigit()) {
        let mut expanded = String::with_capacity(7);
        expanded.push('#');
        for ch in hex.chars() {
            let lower = ch.to_ascii_lowercase();
            expanded.push(lower);
            expanded.push(lower);
        }
        return Some(expanded);
    }
    None
}

/// Return a strictly validated `#rrggbb` color for rendering a section accent bar,
/// or `None` when the section has no accent bar (`"none"`, empty, or invalid).
pub fn section_accent_hex(raw: &str) -> Option<String> {
    match normalize_section_color(raw) {
        Some(val) if val != SECTION_COLOR_NONE => Some(val),
        _ => None,
    }
}

/// Create a group or a section using the fields `SectionV1` already signs.
pub async fn create_section_with_options(
    owner: KeySetId,
    draft: NewSection,
) -> Result<MessageId, String> {
    let board = board_for_peek(owner)?;
    let (signer_sk, authority) = section_signer(&board)?;
    let name = draft.name.trim().to_string();
    if name.is_empty() {
        return Err("the section needs a name".to_string());
    }
    if name.chars().count() > fora_core::board_state::sections::MAX_SECTION_NAME {
        return Err("the section name is too long".to_string());
    }
    let description = draft.description.and_then(|value| {
        let trimmed = value.trim().to_string();
        if trimmed.is_empty() { None } else { Some(trimmed) }
    });
    if description
        .as_ref()
        .is_some_and(|value| value.chars().count() > fora_core::board_state::sections::MAX_SECTION_DESCRIPTION)
    {
        return Err("the section description is too long".to_string());
    }
    let icon = draft
        .icon
        .as_deref()
        .and_then(fora_core::board_state::content::normalize_icon);
    let color = {
        let trimmed = draft.color.trim();
        if trimmed.is_empty() {
            SECTION_COLOR_NONE.to_string()
        } else {
            normalize_section_color(trimmed)
                .ok_or_else(|| "choose a valid hex color (#rrggbb) or none".to_string())?
        }
    };
    let is_group = draft.is_group;
    let parent = if is_group { None } else { draft.parent };
    if let Some(parent_id) = parent {
        if board.board_state.sections.section(&parent_id).is_none() {
            return Err("the parent section does not exist".to_string());
        }
    }
    let allowed_roles = if is_group {
        Vec::new()
    } else {
        draft.allowed_roles
    };
    let hidden = !is_group && draft.hidden;
    let images_allowed = if is_group { true } else { draft.images_allowed };
    let auto_moderated_topics = if is_group {
        None
    } else {
        draft.auto_moderated_topics
    };
    let mut id_bytes = [0u8; 32];
    OsRng.fill_bytes(&mut id_bytes);
    let id = MessageId::from_bytes(id_bytes);
    // Groups are headings. They do not own a topic contract.
    let child_key: Option<ContractKey> = if is_group {
        None
    } else {
        Some(crate::components::app::section_contract::section_key(owner, id))
    };
    let now = get_current_system_time();
    let seal_name = board.is_private() || hidden;
    let (public_name, sealed_name, public_description, public_icon) = if seal_name {
        let (secret, version) = board
            .get_secret()
            .ok_or("the board secret is not available")?;
        let (ciphertext, nonce) =
            encrypt_with_symmetric_key(secret, name.as_bytes(), version);
        (
            "Section".to_string(),
            Some(SealedBytes::private(
                ciphertext,
                nonce,
                version,
                name.len() as u32,
            )),
            None,
            None,
        )
    } else {
        (name, None, description, icon)
    };
    let sort_order = next_sibling_sort_order(&board, is_group, parent);
    let section = SectionV1 {
        id,
        parent,
        name: public_name,
        description: public_description,
        icon: public_icon,
        color,
        allowed_roles,
        sealed_name,
        hidden,
        is_group,
        images_allowed,
        auto_moderated_topics,
        sort_order,
        generation: 1,
        deleted: false,
        contract: child_key.map(|key| *key.id()),
        signed_at: now,
    };
    let authorized = AuthorizedSectionV1::new(section, signer_sk, authority.clone());
    if child_key.is_some() {
        let page_size = crate::components::app::section_contract::current_topic_page_size();
        let topic_pages = Some(
            fora_core::board_state::pages::AuthorizedTopicPageListV1::new_with_authority(
                id,
                Vec::new(),
                page_size,
                signer_sk,
                authority.clone(),
                system_time_ms(now),
            ),
        );
        crate::components::app::section_contract::create_section_board(
            owner,
            &authorized,
            &board.board_state,
            topic_pages,
            signer_sk,
            authority,
        )
        .await?;
    }
    let delta = ChatBoardStateV1Delta {
        sections: Some(SectionsDelta {
            sections: vec![authorized],
        }),
        ..Default::default()
    };
    apply_board_delta(owner, delta)?;
    if let Some(parent_id) = parent {
        expand_group_locally(owner, parent_id);
    }
    Ok(id)
}

/// Update an existing section or group (incrementing its generation).
pub async fn update_section(
    owner: KeySetId,
    update: SectionUpdate,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    let (signer_sk, authority) = section_signer(&board)?;
    let existing = board
        .board_state
        .sections
        .section(&update.id)
        .ok_or("the section does not exist")?
        .clone();
    let name = update.name.trim().to_string();
    if name.is_empty() {
        return Err("the section needs a name".to_string());
    }
    if name.chars().count() > fora_core::board_state::sections::MAX_SECTION_NAME {
        return Err("the section name is too long".to_string());
    }
    let description = update.description.and_then(|value| {
        let trimmed = value.trim().to_string();
        if trimmed.is_empty() { None } else { Some(trimmed) }
    });
    if description
        .as_ref()
        .is_some_and(|value| value.chars().count() > fora_core::board_state::sections::MAX_SECTION_DESCRIPTION)
    {
        return Err("the section description is too long".to_string());
    }
    let icon = update
        .icon
        .as_deref()
        .and_then(fora_core::board_state::content::normalize_icon);
    let color = {
        let trimmed = update.color.trim();
        if trimmed.is_empty() {
            existing.color.clone()
        } else {
            normalize_section_color(trimmed)
                .ok_or_else(|| "choose a valid hex color (#rrggbb) or none".to_string())?
        }
    };
    let parent = if existing.is_group {
        None
    } else {
        if let Some(parent_id) = update.parent {
            if parent_id == existing.id {
                return Err("a section cannot be its own parent".to_string());
            }
            if board.board_state.sections.section(&parent_id).is_none() {
                return Err("the parent section does not exist".to_string());
            }
            // Prevent cycles: parent cannot be a descendant of this section.
            let parent_chain = board.board_state.sections.chain(&parent_id);
            if parent_chain.contains(&existing.id) {
                return Err("a section cannot be moved inside its own descendant".to_string());
            }
        }
        update.parent
    };
    let allowed_roles = if existing.is_group {
        Vec::new()
    } else {
        update.allowed_roles.unwrap_or(existing.allowed_roles)
    };
    let hidden = if existing.is_group {
        false
    } else {
        update.hidden.unwrap_or(existing.hidden)
    };
    let images_allowed = if existing.is_group {
        true
    } else {
        update.images_allowed.unwrap_or(existing.images_allowed)
    };
    let auto_moderated_topics = if existing.is_group {
        None
    } else {
        update
            .auto_moderated_topics
            .unwrap_or(existing.auto_moderated_topics)
    };
    let now = get_current_system_time();
    let seal_name = board.is_private() || hidden;
    let (public_name, sealed_name, public_description, public_icon) = if seal_name {
        let (secret, version) = board
            .get_secret()
            .ok_or("the board secret is not available")?;
        let (ciphertext, nonce) =
            encrypt_with_symmetric_key(secret, name.as_bytes(), version);
        (
            "Section".to_string(),
            Some(SealedBytes::private(
                ciphertext,
                nonce,
                version,
                name.len() as u32,
            )),
            None,
            None,
        )
    } else {
        (name, None, description, icon)
    };
    let sort_order = if parent != existing.parent {
        next_sibling_sort_order(&board, existing.is_group, parent)
    } else {
        existing.sort_order
    };
    let next = SectionV1 {
        id: existing.id,
        parent,
        name: public_name,
        description: public_description,
        icon: public_icon,
        color,
        allowed_roles,
        sealed_name,
        hidden,
        is_group: existing.is_group,
        images_allowed,
        auto_moderated_topics,
        sort_order,
        generation: existing.generation + 1,
        deleted: false,
        contract: existing.contract,
        signed_at: now,
    };
    let authorized = AuthorizedSectionV1::new(next, signer_sk, authority);
    let delta = ChatBoardStateV1Delta {
        sections: Some(SectionsDelta {
            sections: vec![authorized],
        }),
        ..Default::default()
    };
    apply_board_delta(owner, delta)?;
    if let Some(parent_id) = parent {
        expand_group_locally(owner, parent_id);
    }
    Ok(())
}

/// Apply a single accent color (or `"none"` to remove accent lines) to every active
/// non-group section on the forum in one atomic `SectionsDelta`.
/// Returns the number of sections updated.
pub async fn apply_color_to_all_sections(
    owner: KeySetId,
    raw_color: &str,
) -> Result<usize, String> {
    let target_color = normalize_section_color(raw_color)
        .ok_or_else(|| "choose a valid hex color (#rrggbb) or none".to_string())?;
    let board = board_for_peek(owner)?;
    let (signer_sk, authority) = section_signer(&board)?;
    let now = get_current_system_time();
    let mut updates = Vec::new();
    for entry in &board.board_state.sections.sections {
        let existing = &entry.section;
        if existing.deleted || existing.is_group {
            continue;
        }
        if normalize_section_color(&existing.color).as_deref() == Some(target_color.as_str()) {
            continue;
        }
        let mut next = existing.clone();
        next.color = target_color.clone();
        next.generation = existing.generation + 1;
        next.signed_at = now;
        updates.push(AuthorizedSectionV1::new(next, signer_sk, authority.clone()));
    }
    let count = updates.len();
    if count == 0 {
        return Ok(0);
    }
    let delta = ChatBoardStateV1Delta {
        sections: Some(SectionsDelta { sections: updates }),
        ..Default::default()
    };
    apply_board_delta(owner, delta)?;
    Ok(count)
}

/// Soft-delete a section or group (`deleted = true`, generation incremented).
/// When deleting a group, child sections that pointed to it are detached to root.
pub async fn delete_section(owner: KeySetId, section_id: MessageId) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    let (signer_sk, authority) = section_signer(&board)?;
    let existing = board
        .board_state
        .sections
        .section(&section_id)
        .ok_or("the section does not exist")?
        .clone();
    let now = get_current_system_time();
    let mut updates = Vec::new();
    let deleted = SectionV1 {
        deleted: true,
        generation: existing.generation + 1,
        signed_at: now,
        ..existing.clone()
    };
    updates.push(AuthorizedSectionV1::new(deleted, signer_sk, authority.clone()));

    // Reparent direct children to this section's parent (or root) so they are not orphaned.
    for entry in &board.board_state.sections.sections {
        if !entry.section.deleted && entry.section.parent == Some(section_id) {
            let mut reparented = entry.section.clone();
            reparented.parent = existing.parent;
            reparented.generation += 1;
            reparented.signed_at = now;
            updates.push(AuthorizedSectionV1::new(
                reparented,
                signer_sk,
                authority.clone(),
            ));
        }
    }
    let delta = ChatBoardStateV1Delta {
        sections: Some(SectionsDelta { sections: updates }),
        ..Default::default()
    };
    apply_board_delta(owner, delta)
}

/// Batch-update `parent` and `sort_order` for one or more sections/groups in a
/// single signed `SectionsDelta`. Only items whose `parent` or `sort_order`
/// actually changed have their generation incremented and signed.
pub async fn reorder_sections(
    owner: KeySetId,
    updates: Vec<(MessageId, Option<MessageId>, i32)>,
) -> Result<(), String> {
    if updates.is_empty() {
        return Ok(());
    }
    let board = board_for_peek(owner)?;
    let (signer_sk, authority) = section_signer(&board)?;
    let now = get_current_system_time();
    let mut signed_updates = Vec::new();
    let mut expand_parents = Vec::new();
    for (section_id, new_parent, new_sort_order) in updates {
        let existing = board
            .board_state
            .sections
            .section(&section_id)
            .ok_or("the section does not exist")?
            .clone();
        let effective_parent = if existing.is_group {
            None
        } else {
            if let Some(parent_id) = new_parent {
                if parent_id == existing.id {
                    return Err("a section cannot be its own parent".to_string());
                }
                if board.board_state.sections.section(&parent_id).is_none() {
                    return Err("the parent section does not exist".to_string());
                }
                let parent_chain = board.board_state.sections.chain(&parent_id);
                if parent_chain.contains(&existing.id) {
                    return Err("a section cannot be moved inside its own descendant".to_string());
                }
            }
            new_parent
        };
        if existing.parent == effective_parent && existing.sort_order == new_sort_order {
            continue;
        }
        if let Some(pid) = effective_parent {
            if existing.parent != effective_parent {
                expand_parents.push(pid);
            }
        }
        let next = SectionV1 {
            parent: effective_parent,
            sort_order: new_sort_order,
            generation: existing.generation + 1,
            signed_at: now,
            ..existing
        };
        signed_updates.push(AuthorizedSectionV1::new(next, signer_sk, authority.clone()));
    }
    if signed_updates.is_empty() {
        return Ok(());
    }
    let delta = ChatBoardStateV1Delta {
        sections: Some(SectionsDelta {
            sections: signed_updates,
        }),
        ..Default::default()
    };
    apply_board_delta(owner, delta)?;
    for pid in expand_parents {
        expand_group_locally(owner, pid);
    }
    Ok(())
}


pub(super) fn authority_from_board(
    board: &BoardData,
    is_owner: bool,
    member_ids: &HashSet<MemberId>,
) -> Result<fora_topic_core::TopicAuthorityV1, String> {
    let now = system_time_ms(get_current_system_time());
    let policy = TopicPolicyV1 {
        read_only: board.board_state.configuration.configuration.read_only,
        approval_required: board
            .board_state
            .configuration
            .configuration
            .approval_required,
        rate_window_ms: board
            .board_state
            .configuration
            .configuration
            .rate_window_ms,
        max_posts_per_window: board
            .board_state
            .configuration
            .configuration
            .max_posts_per_window,
        images_allowed: true,
        auto_moderated_topics: board
            .board_state
            .configuration
            .configuration
            .auto_moderated_topics,
        reactions_enabled: board
            .board_state
            .configuration
            .configuration
            .reactions_enabled,
        max_post_size: board
            .board_state
            .configuration
            .configuration
            .max_message_size,
        generation: (board
            .board_state
            .configuration
            .configuration
            .configuration_version as u64)
            .max(1),
        updated_at: now,
        min_post_pow_bits: board
            .board_state
            .configuration
            .configuration
            .min_post_pow_bits,
        ghostkey_bypasses_post_pow: board
            .board_state
            .configuration
            .configuration
            .ghostkey_bypasses_post_pow,
        ghostkey_bypass_min_usd: board
            .board_state
            .configuration
            .configuration
            .ghostkey_bypass_min_usd
            .unwrap_or(0),
        board_owner: Some(board.owner_vk),
        topic_id: None,
        edit_history_policy: board
            .board_state
            .configuration
            .configuration
            .edit_history_policy,
    };
    let (policy, source_configuration) = if is_owner {
        (
            Some(AuthorizedTopicPolicyV1::new(policy, board.owner_key())),
            None,
        )
    } else {
        (None, Some(board.board_state.configuration.clone()))
    };
    let mut merged_board_state = board.board_state.clone();
    let mut merged_members = std::mem::take(&mut merged_board_state.members);
    crate::components::app::member_contract::apply_to_members(
        board.owner_vk,
        &merged_board_state,
        &mut merged_members,
    );
    merged_board_state.members = merged_members;
    let tree = fora_topic_core::AuthorityTreeV1::from_board(&merged_board_state);
    let content_hash = tree.content_hash();
    let digest = tree.root(0).digest;
    let signed_root = board
        .board_state
        .authority_root
        .0
        .clone()
        .filter(|root| {
            root.root.digest == digest && root.root.content_hash == content_hash
        })
        .or_else(|| {
            board.is_current_owner().then(|| {
                let mut root =
                    tree.root(system_time_ms(get_current_system_time()));
                root.content_hash = content_hash;
                fora_topic_core::AuthorizedAuthorityRootV1::new_for_board(
                    root,
                    &board.owner_vk,
                    board.owner_key(),
                )
            })
        });
    // A ban also needs the banner's key to verify its signature. When the
    // banner is not the owner or an admin, include that member's proof too.
    let owner_id = MemberId::from(&board.owner_vk);
    let admin_ids: HashSet<MemberId> = board
        .board_state
        .admin
        .admins
        .iter()
        .map(|admin| admin.admin.member_id)
        .collect();
    let mut ids: HashSet<MemberId> = member_ids.iter().copied().collect();
    loop {
        let mut added = false;
        for ban in &board.board_state.bans.0 {
            if ids.contains(&ban.ban.banned_user)
                && ban.banned_by != owner_id
                && !admin_ids.contains(&ban.banned_by)
                && ids.insert(ban.banned_by)
            {
                added = true;
            }
        }
        for suspension in &board.board_state.suspensions.suspensions {
            if ids.contains(&suspension.suspension.target) {
                if let Some(signer) = suspension.signer {
                    if signer != owner_id
                        && !admin_ids.contains(&signer)
                        && ids.insert(signer)
                    {
                        added = true;
                    }
                }
            }
        }
        if !added {
            break;
        }
    }
    let (root, member_proofs, roles, bans, ban_revocations, suspensions) =
        if let Some(root) = signed_root {
            let proofs = tree.proofs_for(ids.iter());
            // Compact role definitions: include only roles referenced by member
            // proofs, invite tokens of referenced members, active moderation/
            // access-management roles, or any section ACL on the board so large
            // boards with dozens of cosmetic roles do not bloat every topic.
            let mut needed_roles: HashSet<fora_core::board_state::roles::RoleId> = HashSet::new();
            for proof in &proofs {
                for r in &proof.status.roles {
                    needed_roles.insert(r.role.id);
                }
                for a in &proof.status.assignments {
                    needed_roles.insert(a.assignment.role_id);
                }
            }
            for id in &ids {
                if let Some(member) = merged_board_state
                    .members
                    .members
                    .iter()
                    .find(|m| m.member.id() == *id)
                {
                    if let Some(join_proof) = &member.member.join_proof {
                        if let Some(token) = board
                            .board_state
                            .invites
                            .tokens
                            .iter()
                            .find(|t| t.token.id == join_proof.token_id)
                        {
                            needed_roles.insert(token.token.role_id);
                        }
                    }
                }
            }
            for section in &board.board_state.sections.sections {
                if !section.section.deleted {
                    needed_roles.extend(section.section.allowed_roles.iter().copied());
                }
            }
            let compact_roles = board
                .board_state
                .roles
                .roles
                .iter()
                .filter(|entry| {
                    needed_roles.contains(&entry.role.id)
                        || entry.role.can_delete_posts
                        || entry.role.can_manage_access
                        || entry.role.can_pin_posts
                        || entry.role.can_move_posts
                        || board
                            .board_state
                            .invites
                            .tokens
                            .iter()
                            .any(|t| !t.token.deleted && t.token.role_id == entry.role.id)
                })
                .cloned()
                .collect();
            (
                Some(root),
                proofs,
                fora_core::board_state::roles::RolesV1 {
                    roles: compact_roles,
                    assignments: Vec::new(),
                },
                Default::default(),
                Default::default(),
                Default::default(),
            )
        } else {
            // No owner-signed root is available yet (legacy board or a member
            // that has not received it). Keep the full lists; the contract
            // still verifies every record.
            (
                None,
                Vec::new(),
                board.board_state.roles.clone(),
                board.board_state.bans.clone(),
                board.board_state.ban_revocations.clone(),
                board.board_state.suspensions.clone(),
            )
        };
    Ok(fora_topic_core::TopicAuthorityV1 {
        ownership: board.board_state.ownership.clone(),
        admins: board.board_state.admin.clone(),
        roles,
        bans,
        ban_revocations,
        suspensions,
        policy,
        source_configuration,
        edit_purge_witness: None,
        root,
        member_proofs,
    })
}

/// Hash of the board authority fields that a topic mirrors. Used to trigger a
/// propagation pass only when bans, roles, admins, ownership or the policy
/// actually changed.
pub fn authority_hash(board: &BoardData) -> i64 {
    let state = &board.board_state;
    let bytes = match encode(&(
        &state.ownership,
        &state.admin,
        &state.roles,
        &state.bans,
        &state.ban_revocations,
        &state.suspensions,
        &state.configuration,
    )) {
        Ok(bytes) => bytes,
        Err(_) => return 0,
    };
    freenet_scaffold::util::fast_hash(&bytes).0
}

pub static PROPAGATED_AUTHORITY: GlobalSignal<HashMap<KeySetId, i64>> =
    Global::new(HashMap::new);

/// Returns true when this client has not propagated this authority snapshot
/// yet. The marker is local, so each client does its own pass.
pub fn mark_authority_seen(owner: KeySetId, hash: i64) -> bool {
    let mut seen = PROPAGATED_AUTHORITY.write();
    match seen.get(&owner) {
        Some(previous) if *previous == hash => false,
        _ => {
            seen.insert(owner, hash);
            true
        }
    }
}

/// Send the current board authority to one topic when it differs from the
/// topic's merged authority.
/// Guard against retroactively poisoning an existing topic/page whose
/// `participants` list already contains an older open-join member who does not
/// satisfy a newer `source_configuration` (e.g. after the forum raised
/// `min_identity_pow_bits` from 16 to 18 without grandfathering).
///
/// Leaving `source_configuration = None` keeps existing participants verifiable
/// against their own `certificate.board_config`, while new participants carry
/// the latest `board_config` in their own certificate.
pub(super) fn sanitize_authority_for_existing_participants(
    owner: KeySetId,
    existing_participants: &[AuthorizedParticipantV1],
    authority: &mut TopicAuthorityV1,
) {
    let Some(ref src_cfg) = authority.source_configuration else {
        return;
    };
    let incompatible = existing_participants.iter().any(|p| {
        let m = &p.record.certificate.member;
        if !crate::util::open_join::is_self_open_join_member(m) {
            return false;
        }
        let Some(ref oj) = m.member.open_join else {
            return false;
        };
        oj.verify_open_join_admission(
            &owner,
            &p.record.member_id,
            &src_cfg.configuration,
            p.record.certificate.grandfathered_proof.as_ref(),
        )
        .is_err()
    });
    if incompatible {
        authority.source_configuration = None;
    }
}

pub async fn sync_topic_authority(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> Result<bool, String> {
    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, topic_id, part);
        Ok(false)
    }
    #[cfg(not(feature = "no-sync"))]
    {
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    if !conversation.state.is_loaded() {
        return Ok(false);
    }
    // Sealed extra pages have stripped authority and never need authority syncs.
    if let TopicPartState::Page(page) = &conversation.state {
        if page.is_sealed() {
            return Ok(false);
        }
    }
    let mut member_ids = HashSet::new();
    match &conversation.state {
        TopicPartState::Head(head) => {
            if let Some(header) = &head.header {
                member_ids.insert(header.header.author);
            }
        }
        TopicPartState::Page(page) => {
            if let Some(header) = &page.header {
                member_ids.insert(header.header.creator);
            }
        }
    }
    for participant in conversation.state.participants() {
        member_ids.insert(participant.record.member_id);
    }
    for action in conversation.state.all_actions() {
        member_ids.insert(action.action.signer);
    }
    for approval in conversation.state.approvals() {
        member_ids.insert(approval.approval.signed_by);
    }
    for trust in conversation.state.trust() {
        member_ids.insert(trust.trust.signed_by);
    }
    let mut generated =
        authority_from_board(&board, board.is_current_owner(), &member_ids)?;
    sanitize_authority_for_existing_participants(
        owner,
        conversation.state.participants(),
        &mut generated,
    );
    let current_authority = conversation.state.authority();
    if current_authority.merged_with(&generated) == *current_authority {
        return Ok(false);
    }
    match &conversation.state {
        TopicPartState::Head(_) => {
            publish_topic_delta(
                *conversation.key.id(),
                TopicDeltaV1 {
                    authority: Some(generated),
                    ..Default::default()
                },
            )
            .await?;
        }
        TopicPartState::Page(_) => {
            publish_topic_page_delta(
                *conversation.key.id(),
                TopicPageDeltaV1 {
                    authority: Some(generated),
                    ..Default::default()
                },
            )
            .await?;
        }
    }
    Ok(true)
    }
}

/// Maximum number of already-loaded cached topic contracts proactively synced
/// when board authority changes. Unloaded topics sync authority lazily when
/// opened (`TopicView`) so bans and role changes stay O(1) instead of fanning
/// out O(N) GET/UPDATEs across the entire board index.
const MAX_PROACTIVE_AUTHORITY_SYNC_TOPICS: usize = 16;

/// Push bans, suspensions, roles, admins, ownership and the policy to the
/// bounded set of unsealed topic parts already cached in memory for `owner`.
/// Topics not currently loaded in `TOPIC_CACHE` sync authority lazily when
/// opened in `TopicView`, avoiding an O(topics) network storm on every ban or
/// role change.
pub async fn propagate_authority(owner: KeySetId) -> Result<(), String> {
    let _board = board_for_peek(owner)?;
    let mut cached_targets: Vec<(i64, MessageId, u32)> = TOPIC_CACHE
        .peek()
        .values()
        .filter(|conversation| {
            conversation.params.board_owner == owner
                && conversation.state.is_loaded()
                && !conversation.state.is_sealed()
        })
        .map(|conversation| {
            (
                conversation.last_used,
                MessageId::from_bytes(conversation.params.topic_id),
                conversation.params.part,
            )
        })
        .collect();
    cached_targets.compact_sort_by_key(|(last_used, _, _)| std::cmp::Reverse(*last_used));
    cached_targets.truncate(MAX_PROACTIVE_AUTHORITY_SYNC_TOPICS);
    for (_, topic_id, part) in cached_targets {
        if let Err(error) = sync_topic_authority(owner, topic_id, part).await {
            dioxus::logger::tracing::warn!(
                "authority sync failed for cached topic {} part {}: {}",
                topic_id,
                part,
                error
            );
        }
    }
    Ok(())
}

/// Human-readable section name, decrypting the sealed name on private boards.
pub fn section_name(board: &BoardData, section: &MessageId) -> Option<String> {
    let value = board.board_state.sections.section(section)?;
    if let Some(sealed) = &value.sealed_name {
        read_text(board, sealed)
    } else {
        Some(value.name.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalize_section_color_handles_none_full_and_short_hex_and_rejects_css_injection() {
        assert_eq!(normalize_section_color("none").as_deref(), Some("none"));
        assert_eq!(normalize_section_color("  NONE ").as_deref(), Some("none"));
        assert_eq!(
            normalize_section_color("#5C6AC4").as_deref(),
            Some("#5c6ac4")
        );
        assert_eq!(
            normalize_section_color("5c6ac4").as_deref(),
            Some("#5c6ac4")
        );
        assert_eq!(normalize_section_color("#AbC").as_deref(), Some("#aabbcc"));
        assert_eq!(normalize_section_color("0f8").as_deref(), Some("#00ff88"));
        assert_eq!(normalize_section_color(""), None);
        assert_eq!(normalize_section_color("red"), None);
        assert_eq!(normalize_section_color("#5c6ac4; background:url(x)"), None);
        assert_eq!(section_accent_hex("none"), None);
        assert_eq!(section_accent_hex(""), None);
        assert_eq!(section_accent_hex("#abc").as_deref(), Some("#aabbcc"));
    }
}
