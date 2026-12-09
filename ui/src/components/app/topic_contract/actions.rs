//! Topic post content codecs, reactions, polls, edits, and post approvals.

use fora_core::sort::CompactSort;
use super::*;

pub(super) fn encode_content(
    board: &BoardData,
    content: &TopicPostContentV1,
) -> Result<SealedBytes, String> {
    let bytes = encode(content)?;
    seal_action_payload(board, &bytes)
}

pub(super) fn decode_content(board: &BoardData, sealed: &SealedBytes) -> Option<TopicPostContentV1> {
    let bytes = open_action_payload(board, sealed)?;
    fora_core::cbor_de::decode_slice::<TopicPostContentV1>(bytes.as_slice()).ok()
}

/// Decode typed post content, falling back to a plain-text reply written before
/// the typed envelope existed.
pub fn read_post_content(
    board: &BoardData,
    sealed: &SealedBytes,
) -> Option<TopicPostContentV1> {
    if let Some(content) = decode_content(board, sealed) {
        return Some(content);
    }
    read_text(board, sealed).map(TopicPostContentV1::Text)
}

/// Latest reaction per member and emoji for one post or the topic header.
pub fn reactions_for(
    board: &BoardData,
    state: &TopicPartState,
    target: MessageId,
) -> BTreeMap<String, Vec<MemberId>> {
    let mut latest: BTreeMap<(MemberId, String), (u64, bool)> = BTreeMap::new();
    for entry in state.all_actions().into_iter().filter(|entry| {
        entry.action.target == target
            && matches!(
                entry.action.kind,
                TopicActionKind::React | TopicActionKind::Unreact
            )
    }) {
        let Some(bytes) = open_action_payload(board, &entry.action.payload) else {
            continue;
        };
        let Ok(emoji) = String::from_utf8(bytes) else {
            continue;
        };
        let key = (entry.action.signer, emoji);
        let value = (entry.action.generation, entry.action.kind == TopicActionKind::React);
        match latest.get(&key) {
            Some((generation, _)) if *generation >= value.0 => {}
            _ => {
                latest.insert(key, value);
            }
        }
    }
    let mut out: BTreeMap<String, Vec<MemberId>> = BTreeMap::new();
    for ((member, emoji), (_, active)) in latest {
        if active {
            out.entry(emoji).or_default().push(member);
        }
    }
    for members in out.values_mut() {
        members.sort();
    }
    out
}

pub async fn toggle_reaction(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    target: MessageId,
    emoji: String,
    add: bool,
) -> Result<(), String> {
    let cancel = std::rc::Rc::new(std::cell::Cell::new(false));
    crate::util::open_join::ensure_self_open_join_meets_policy(owner, cancel, |_| {}).await?;
    let board = board_for_peek(owner)?;
    let target_part = if target == topic_id { 0 } else { part };
    let conversation = conversation_for_peek(owner, topic_id, target_part)?;
    if emoji.is_empty() || emoji.len() > 32 {
        return Err("the reaction is not valid".to_string());
    }
    let signer = MemberId::from(&board.self_sk.verifying_key());
    let target_created_at = match &conversation.state {
        TopicPartState::Head(head) if target == topic_id => {
            head.header.as_ref().map(|h| h.header.created_at).unwrap_or(0)
        }
        _ => conversation
            .state
            .posts()
            .get(&target)
            .map(|p| p.post.created_at)
            .unwrap_or(0),
    };
    let now = system_time_ms(get_current_system_time()).max(target_created_at);
    let generation = conversation
        .state
        .all_actions()
        .into_iter()
        .filter(|entry| {
            entry.action.target == target
                && entry.action.signer == signer
                && matches!(
                    entry.action.kind,
                    TopicActionKind::React | TopicActionKind::Unreact
                )
        })
        .map(|entry| entry.action.generation + 1)
        .max()
        .unwrap_or(1);
    let action = fora_topic_core::TopicActionV1 {
        kind: if add {
            TopicActionKind::React
        } else {
            TopicActionKind::Unreact
        },
        target,
        payload: seal_action_payload(&board, emoji.as_bytes())?,
        generation,
        created_at: now,
        signer,
        replaces_images: false,
    };
    let authorized =
        fora_topic_core::AuthorizedTopicActionV1::new(action, &board.self_sk, None);
    let mut participants = Vec::new();
    if signer != board.current_owner_id()
        && signer != MemberId::from(&owner)
        && !conversation
            .state
            .participants()
            .iter()
            .any(|p| p.record.member_id == signer)
    {
        if let Some(cert) = participant_for(&board, signer) {
            participants.push(cert);
        }
    }
    match &conversation.state {
        TopicPartState::Head(_) => {
            publish_topic_delta(
                *conversation.key.id(),
                TopicDeltaV1 {
                    participants,
                    actions: vec![authorized],
                    ..Default::default()
                },
            )
            .await
        }
        TopicPartState::Page(page) => {
            if page.is_sealed() {
                return Err(
                    "this topic page is sealed and no longer accepts reactions".to_string()
                );
            }
            publish_topic_page_delta(
                *conversation.key.id(),
                TopicPageDeltaV1 {
                    participants,
                    actions: vec![authorized],
                    ..Default::default()
                },
            )
            .await
        }
    }
}

/// Counts per option, using the latest vote per member.
pub fn poll_votes(
    board: &BoardData,
    state: &TopicPartState,
    poll_id: MessageId,
) -> Vec<Vec<MemberId>> {
    let Some(content) = effective_post_content(board, state, poll_id) else {
        return Vec::new();
    };
    let Some(TopicPostContentV1::Poll(poll)) = read_post_content(board, &content) else {
        return Vec::new();
    };
    let mut latest: BTreeMap<MemberId, (u64, PollVoteV1)> = BTreeMap::new();
    for entry in state.all_actions().into_iter().filter(|entry| {
        entry.action.target == poll_id && entry.action.kind == TopicActionKind::Vote
    }) {
        let Some(bytes) = open_action_payload(board, &entry.action.payload) else {
            continue;
        };
        let Ok(vote) = fora_core::cbor_de::decode_slice::<PollVoteV1>(bytes.as_slice()) else {
            continue;
        };
        if vote.poll != poll_id || vote.validate_for(&poll).is_err() {
            continue;
        }
        let signer = entry.action.signer;
        let generation = entry.action.generation;
        match latest.get(&signer) {
            Some((known, _)) if *known >= generation => {}
            _ => {
                latest.insert(signer, (generation, vote));
            }
        }
    }
    let mut counts = vec![Vec::new(); poll.options.len()];
    for (member, (_, vote)) in latest {
        for index in vote.options {
            if let Some(slot) = counts.get_mut(index as usize) {
                slot.push(member);
            }
        }
    }
    for slot in counts.iter_mut() {
        slot.sort();
    }
    counts
}

pub async fn vote(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    poll_id: MessageId,
    options: Vec<u16>,
) -> Result<(), String> {
    let cancel = std::rc::Rc::new(std::cell::Cell::new(false));
    crate::util::open_join::ensure_self_open_join_meets_policy(owner, cancel, |_| {}).await?;
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    let content = effective_post_content(&board, &conversation.state, poll_id)
        .ok_or("the poll is not in this topic")?;
    let Some(TopicPostContentV1::Poll(poll)) = read_post_content(&board, &content) else {
        return Err("the target is not a poll".to_string());
    };
    let poll_created_at = conversation
        .state
        .posts()
        .get(&poll_id)
        .map(|p| p.post.created_at)
        .unwrap_or(0);
    let now = system_time_ms(get_current_system_time()).max(poll_created_at);
    if poll.closes_at.is_some_and(|closes| closes <= now) {
        return Err("the poll is closed".to_string());
    }
    let signer = MemberId::from(&board.self_sk.verifying_key());
    let generation = conversation
        .state
        .all_actions()
        .into_iter()
        .filter(|entry| {
            entry.action.target == poll_id
                && entry.action.kind == TopicActionKind::Vote
                && entry.action.signer == signer
        })
        .map(|entry| entry.action.generation + 1)
        .max()
        .unwrap_or(1);
    let vote = PollVoteV1 {
        poll: poll_id,
        options,
        generation,
        created_at: now,
    };
    vote.validate_for(&poll)?;
    let payload = seal_action_payload(&board, &encode(&vote)?)?;
    let action = fora_topic_core::TopicActionV1 {
        kind: TopicActionKind::Vote,
        target: poll_id,
        payload,
        generation,
        created_at: now,
        signer,
        replaces_images: false,
    };
    let authorized =
        fora_topic_core::AuthorizedTopicActionV1::new(action, &board.self_sk, None);
    let mut participants = Vec::new();
    if signer != board.current_owner_id()
        && signer != MemberId::from(&owner)
        && !conversation
            .state
            .participants()
            .iter()
            .any(|p| p.record.member_id == signer)
    {
        if let Some(cert) = participant_for(&board, signer) {
            participants.push(cert);
        }
    }
    match &conversation.state {
        TopicPartState::Head(_) => {
            publish_topic_delta(
                *conversation.key.id(),
                TopicDeltaV1 {
                    participants,
                    actions: vec![authorized],
                    ..Default::default()
                },
            )
            .await
        }
        TopicPartState::Page(page) => {
            if page.is_sealed() {
                return Err("this topic page is sealed and no longer accepts votes".to_string());
            }
            publish_topic_page_delta(
                *conversation.key.id(),
                TopicPageDeltaV1 {
                    participants,
                    actions: vec![authorized],
                    ..Default::default()
                },
            )
            .await
        }
    }
}

pub(super) fn open_action_payload(board: &BoardData, payload: &SealedBytes) -> Option<Vec<u8>> {
    match payload {
        SealedBytes::Public { value } => Some(value.clone()),
        SealedBytes::Private {
            ciphertext,
            nonce,
            secret_version,
            ..
        } => {
            let secret = board.get_secret_for_version(*secret_version)?;
            decrypt_with_symmetric_key(secret, ciphertext, nonce, *secret_version).ok()
        }
    }
}

pub(super) fn seal_action_payload(board: &BoardData, bytes: &[u8]) -> Result<SealedBytes, String> {
    if board.is_private() {
        let (secret, version) = board
            .get_secret()
            .ok_or("the board secret is not available")?;
        let (ciphertext, nonce) = encrypt_with_symmetric_key(secret, bytes, version);
        Ok(SealedBytes::private(
            ciphertext,
            nonce,
            version,
            bytes.len() as u32,
        ))
    } else {
        Ok(SealedBytes::public(bytes.to_vec()))
    }
}

pub fn effective_topic_content(
    board: &BoardData,
    state: &TopicStateV1,
) -> Option<(SealedBytes, SealedBytes)> {
    let header = state.header.as_ref()?;
    let target = header.header.id();
    let fallback = (header.header.title.clone(), header.header.body.clone());
    let Some(action) = state.latest_action(target, TopicActionKind::Edit) else {
        return Some(fallback);
    };
    let Some(bytes) = open_action_payload(board, &action.action.payload) else {
        return Some(fallback);
    };
    let Ok(edit) = fora_core::cbor_de::decode_slice::<TopicEditV1>(bytes.as_slice()) else {
        return Some(fallback);
    };
    Some((edit.title, edit.body))
}

pub fn is_topic_edited(state: &TopicStateV1) -> bool {
    state
        .header
        .as_ref()
        .is_some_and(|header| state.latest_action(header.header.id(), TopicActionKind::Edit).is_some())
}

pub fn is_post_edited(state: &TopicPartState, post_id: MessageId) -> bool {
    state.latest_action(post_id, TopicActionKind::Edit).is_some()
        || state.latest_action(post_id, TopicActionKind::EditPoll).is_some()
}

/// Effective attached images for a topic header, honoring the latest `Edit`
/// action that explicitly replaced `images: Some(...)`.
pub fn effective_topic_images(
    board: &BoardData,
    state: &TopicStateV1,
) -> Vec<fora_core::board_state::images::ImageRef> {
    let Some(header) = state.header.as_ref() else {
        return Vec::new();
    };
    let target = header.header.id();
    let mut edits: Vec<_> = state
        .actions
        .iter()
        .filter(|entry| entry.action.target == target && entry.action.kind == TopicActionKind::Edit)
        .collect();
    edits.compact_sort_by_key(|entry| (entry.action.generation, entry.action.created_at));
    for entry in edits.into_iter().rev() {
        let Some(bytes) = open_action_payload(board, &entry.action.payload) else {
            continue;
        };
        if let Ok(edit) = fora_core::cbor_de::decode_slice::<TopicEditV1>(bytes.as_slice()) {
            if let Some(images) = edit.images {
                return images;
            }
        }
    }
    header.header.images.clone()
}

/// Effective attached images for a reply, honoring the latest `Edit` action
/// that explicitly replaced `images: Some(...)`.
pub fn effective_post_images(
    board: &BoardData,
    state: &TopicPartState,
    post_id: MessageId,
) -> Vec<fora_core::board_state::images::ImageRef> {
    let Some(post) = state.posts().get(&post_id) else {
        return Vec::new();
    };
    let mut edits: Vec<_> = state
        .all_actions()
        .into_iter()
        .filter(|entry| entry.action.target == post_id && entry.action.kind == TopicActionKind::Edit)
        .collect();
    edits.compact_sort_by_key(|entry| (entry.action.generation, entry.action.created_at));
    for entry in edits.into_iter().rev() {
        let Some(bytes) = open_action_payload(board, &entry.action.payload) else {
            continue;
        };
        if let Ok(edit) = fora_core::cbor_de::decode_slice::<PostEditV1>(bytes.as_slice()) {
            if let Some(images) = edit.images {
                return images;
            }
        }
    }
    post.post.images.clone()
}

/// Chronological versions of a topic header `(timestamp_ms, title, body)`,
/// starting with the original header (when not purged on-network) followed by
/// each Edit action.
pub fn topic_versions(board: &BoardData, state: &TopicStateV1) -> Vec<(i64, String, String)> {
    let Some(header) = state.header.as_ref() else {
        return Vec::new();
    };
    let target = header.header.id();
    let mut versions = Vec::new();
    if !header.edit_history_erased {
        let orig_title = read_text(board, &header.header.title).unwrap_or_default();
        let orig_body = read_text(board, &header.header.body).unwrap_or_default();
        versions.push((header.header.created_at, orig_title, orig_body));
    }
    let mut edits: Vec<_> = state
        .actions
        .iter()
        .filter(|entry| entry.action.target == target && entry.action.kind == TopicActionKind::Edit)
        .collect();
    edits.compact_sort_by_key(|entry| (entry.action.generation, entry.action.created_at));
    for entry in edits {
        let Some(bytes) = open_action_payload(board, &entry.action.payload) else {
            continue;
        };
        let Ok(edit) = fora_core::cbor_de::decode_slice::<TopicEditV1>(bytes.as_slice()) else {
            continue;
        };
        let title = read_text(board, &edit.title).unwrap_or_default();
        let body = read_text(board, &edit.body).unwrap_or_default();
        versions.push((entry.action.created_at, title, body));
    }
    versions
}

/// Chronological text versions of a reply `(timestamp_ms, body)`, starting
/// with the original post (when not purged on-network) followed by each Edit action.
pub fn post_versions(
    board: &BoardData,
    state: &TopicPartState,
    post_id: MessageId,
) -> Vec<(i64, String)> {
    let Some(post) = state.posts().get(&post_id) else {
        return Vec::new();
    };
    let mut versions = Vec::new();
    if !post.is_edit_history_erased() {
        match read_post_content(board, &post.post.content) {
            Some(TopicPostContentV1::Text(text)) => versions.push((post.post.created_at, text)),
            Some(TopicPostContentV1::Poll(_)) => return Vec::new(),
            None => {}
        }
    }
    let mut edits: Vec<_> = state
        .all_actions()
        .into_iter()
        .filter(|entry| entry.action.target == post_id && entry.action.kind == TopicActionKind::Edit)
        .collect();
    edits.compact_sort_by_key(|entry| (entry.action.generation, entry.action.created_at));
    for entry in edits {
        let Some(bytes) = open_action_payload(board, &entry.action.payload) else {
            continue;
        };
        let Ok(edit) = fora_core::cbor_de::decode_slice::<PostEditV1>(bytes.as_slice()) else {
            continue;
        };
        if let Some(TopicPostContentV1::Text(text)) = read_post_content(board, &edit.content) {
            versions.push((entry.action.created_at, text));
        }
    }
    versions
}

/// Returns true if any loaded part of `topic_id` on `owner` still holds
/// unpurged edit history (overwritten original text or > 1 Edit action for any
/// non-purged header/post).
pub fn topic_has_unpurged_edit_history(owner: KeySetId, topic_id: MessageId) -> bool {
    let tid = *topic_id.as_bytes();
    let topics = TOPIC_CACHE.read();
    for conv in topics
        .values()
        .filter(|c| c.params.board_owner == owner && c.params.topic_id == tid)
    {
        match &conv.state {
            TopicPartState::Head(head) => {
                if let Some(header) = &head.header {
                    let hid = header.header.id();
                    if !head.is_purged(hid) {
                        let edit_count = head
                            .actions
                            .iter()
                            .filter(|a| {
                                a.action.target == hid && a.action.kind == TopicActionKind::Edit
                            })
                            .count();
                        if edit_count > 1 || (edit_count == 1 && !header.edit_history_erased) {
                            return true;
                        }
                    }
                }
                for (pid, post) in &head.posts {
                    if head.is_purged(*pid) {
                        continue;
                    }
                    let edit_count = head
                        .actions
                        .iter()
                        .filter(|a| {
                            a.action.target == *pid && a.action.kind == TopicActionKind::Edit
                        })
                        .count();
                    if edit_count > 1 || (edit_count == 1 && !post.is_edit_history_erased()) {
                        return true;
                    }
                }
            }
            TopicPartState::Page(page) => {
                for (pid, post) in &page.posts {
                    if page.is_purged(*pid) {
                        continue;
                    }
                    let non_empty_edits = page
                        .all_actions()
                        .filter(|a| {
                            a.action.target == *pid
                                && a.action.kind == TopicActionKind::Edit
                                && a.action.payload != SealedBytes::public(Vec::new())
                        })
                        .count();
                    if non_empty_edits > 1
                        || (non_empty_edits == 1 && !post.is_edit_history_erased())
                    {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn authority_carrying_board_config(
    board: &BoardData,
    conversation: &TopicConversation,
) -> Option<TopicAuthorityV1> {
    if board.board_state.configuration.configuration.edit_history_policy
        == fora_core::board_state::configuration::EditHistoryPolicy::PurgedOnNetwork
    {
        let mut auth = TopicAuthorityV1 {
            source_configuration: Some(board.board_state.configuration.clone()),
            ..Default::default()
        };
        moderation::sanitize_authority_for_existing_participants(
            board.owner_vk,
            conversation.state.participants(),
            &mut auth,
        );
        auth.source_configuration.is_some().then_some(auth)
    } else {
        None
    }
}

/// Propagate the board's `PurgedOnNetwork` configuration to every loaded part
/// of `topic_id`, causing `topic-contract` to immediately purge superseded edit
/// history on Freenet for older topics.
pub async fn purge_topic_edit_history(owner: KeySetId, topic_id: MessageId) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    if board.board_state.configuration.configuration.edit_history_policy
        != fora_core::board_state::configuration::EditHistoryPolicy::PurgedOnNetwork
    {
        return Err("Edit history purging is not enabled for this forum".to_string());
    }
    let tid = *topic_id.as_bytes();
    let parts: Vec<TopicConversation> = TOPIC_CACHE
        .peek()
        .values()
        .filter(|c| c.params.board_owner == owner && c.params.topic_id == tid)
        .cloned()
        .collect();
    if parts.is_empty() {
        return Err("Topic is still loading".to_string());
    }
    let authority = TopicAuthorityV1 {
        source_configuration: Some(board.board_state.configuration.clone()),
        ..Default::default()
    };
    let mut updated = 0usize;
    for conv in parts {
        if !conv.state.is_loaded() {
            continue;
        }
        let mut part_auth = authority.clone();
        moderation::sanitize_authority_for_existing_participants(
            owner,
            conv.state.participants(),
            &mut part_auth,
        );
        if part_auth.source_configuration.is_none() {
            continue;
        }
        publish_part_authority(&conv, part_auth).await?;
        updated += 1;
    }
    if updated == 0 {
        return Err("Topic is still loading".to_string());
    }
    Ok(())
}

pub fn effective_post_content(
    board: &BoardData,
    state: &TopicPartState,
    post_id: MessageId,
) -> Option<SealedBytes> {
    let post = state.posts().get(&post_id)?;
    let edit_action = state.latest_action(post_id, TopicActionKind::Edit);
    let poll_action = state.latest_action(post_id, TopicActionKind::EditPoll);
    let action = match (edit_action, poll_action) {
        (Some(a), Some(b)) => {
            if (b.action.created_at, b.action.generation)
                >= (a.action.created_at, a.action.generation)
            {
                Some(b)
            } else {
                Some(a)
            }
        }
        (Some(a), None) => Some(a),
        (None, Some(b)) => Some(b),
        (None, None) => None,
    };
    let Some(action) = action else {
        return Some(post.post.content.clone());
    };
    let Some(bytes) = open_action_payload(board, &action.action.payload) else {
        return Some(post.post.content.clone());
    };
    match fora_core::cbor_de::decode_slice::<PostEditV1>(bytes.as_slice()) {
        Ok(edit) => Some(edit.content),
        Err(_) => Some(post.post.content.clone()),
    }
}

/// Edit the topic title, body, and optionally attached images. Topic-level edits
/// always target `part == 0` (the topic head). Only the topic author updates the
/// board index entry.
pub async fn edit_topic(
    owner: KeySetId,
    topic_id: MessageId,
    _part: u32,
    title: String,
    body: String,
    images: Option<Vec<fora_core::board_state::images::ImageRef>>,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, 0)?;
    let head = conversation
        .state
        .as_head()
        .ok_or("topic head is not loaded")?;
    let header = head
        .header
        .as_ref()
        .ok_or("the topic is still loading")?;
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    if header.header.author != self_id {
        return Err("only the topic author can edit its title here".to_string());
    }
    if title.trim().is_empty() {
        return Err("the topic needs a title".to_string());
    }
    let now = system_time_ms(get_current_system_time()).max(header.header.created_at);
    let replaces_images = images.is_some();
    let edit = TopicEditV1 {
        title: seal_text(&board, &title)?,
        body: seal_text(&board, &body)?,
        images,
    };
    let payload = seal_action_payload(&board, &encode(&edit)?)?;
    let generation = head
        .latest_action(header.header.id(), TopicActionKind::Edit)
        .map(|entry| entry.action.generation + 1)
        .unwrap_or(1);
    let action = fora_topic_core::TopicActionV1 {
        kind: TopicActionKind::Edit,
        target: header.header.id(),
        payload,
        generation,
        created_at: now,
        signer: self_id,
        replaces_images,
    };
    let authorized =
        fora_topic_core::AuthorizedTopicActionV1::new(action, &board.self_sk, None);
    let authority = authority_carrying_board_config(&board, &conversation);
    publish_topic_delta(
        *conversation.key.id(),
        TopicDeltaV1 {
            authority,
            actions: vec![authorized],
            ..Default::default()
        },
    )
    .await?;

    let index = crate::components::app::section_contract::merged_index_peek(
        owner,
        &board.board_state.topics,
    );
    if let Some(entry) = index.entry(&topic_id) {
        let mut next = entry.entry.clone();
        next.title = seal_text(&board, &title)?;
        let preview: String = body.chars().take(200).collect();
        next.preview = seal_text(&board, &preview)?;
        next.generation += 1;
        let authorized_entry = AuthorizedTopicEntryV1::new(next, &board.self_sk);
        let board_delta = ChatBoardStateV1Delta {
            topics: Some(TopicIndexDelta {
                entries: vec![authorized_entry],
                ..Default::default()
            }),
            ..Default::default()
        };
        apply_topic_board_delta(owner, topic_id, board_delta).await?;
    }
    Ok(())
}

/// Edit one reply (text and optionally attached images). The author or the board owner may edit it.
pub async fn edit_post(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    post_id: MessageId,
    text: String,
    images: Option<Vec<fora_core::board_state::images::ImageRef>>,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    let post = conversation
        .state
        .posts()
        .get(&post_id)
        .ok_or("the reply is not in this topic")?;
    let effective_imgs_after = images
        .as_ref()
        .cloned()
        .unwrap_or_else(|| effective_post_images(&board, &conversation.state, post_id));
    if text.trim().is_empty() && effective_imgs_after.is_empty() {
        return Err("a reply cannot be empty (keep text or at least one image)".to_string());
    }
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let signer_sk = if post.post.author == self_id {
        board.self_sk.clone()
    } else if board.is_current_owner() {
        board.owner_key().clone()
    } else {
        return Err("only the author or the owner can edit this reply".to_string());
    };
    let signer = MemberId::from(&signer_sk.verifying_key());
    let now = system_time_ms(get_current_system_time()).max(post.post.created_at);
    let replaces_images = images.is_some();
    let edit = PostEditV1 {
        content: seal_text(&board, &text)?,
        images,
    };
    let payload = seal_action_payload(&board, &encode(&edit)?)?;
    let generation = conversation
        .state
        .latest_action(post_id, TopicActionKind::Edit)
        .map(|entry| entry.action.generation.saturating_add(1))
        .unwrap_or(1);
    let action = fora_topic_core::TopicActionV1 {
        kind: TopicActionKind::Edit,
        target: post_id,
        payload,
        generation,
        created_at: now,
        signer,
        replaces_images,
    };
    let mut authorized =
        fora_topic_core::AuthorizedTopicActionV1::new(action, &signer_sk, None);
    if matches!(&conversation.state, TopicPartState::Page(_)) {
        authorized = authorized.with_signer_key(signer_sk.verifying_key());
    }
    let authority = authority_carrying_board_config(&board, &conversation);
    publish_part_action_with_authority(&conversation, authorized, authority).await
}

/// Edit one poll reply using `TopicActionKind::EditPoll`. The author or the
/// board owner may edit it.
pub async fn edit_poll(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    post_id: MessageId,
    mut poll: PollContentV1,
) -> Result<(), String> {
    poll.title = poll.title.trim().to_string();
    poll.options = poll
        .options
        .into_iter()
        .map(|opt| opt.trim().to_string())
        .filter(|opt| !opt.is_empty())
        .collect();
    if poll.title.is_empty() {
        return Err("the poll needs a question".to_string());
    }
    if poll.options.len() < 2 {
        return Err("a poll needs at least two options".to_string());
    }
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    let post = conversation
        .state
        .posts()
        .get(&post_id)
        .ok_or("the poll is not in this topic")?;
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let signer_sk = if post.post.author == self_id {
        board.self_sk.clone()
    } else if board.is_current_owner() {
        board.owner_key().clone()
    } else {
        return Err("only the author or the owner can edit this poll".to_string());
    };
    let signer = MemberId::from(&signer_sk.verifying_key());
    let now = system_time_ms(get_current_system_time()).max(post.post.created_at);
    let edit = PostEditV1 {
        content: encode_content(&board, &TopicPostContentV1::Poll(poll))?,
        images: None,
    };
    let payload = seal_action_payload(&board, &encode(&edit)?)?;
    let generation = conversation
        .state
        .latest_action(post_id, TopicActionKind::EditPoll)
        .map(|entry| entry.action.generation.saturating_add(1))
        .unwrap_or(1);
    let action = fora_topic_core::TopicActionV1 {
        kind: TopicActionKind::EditPoll,
        target: post_id,
        payload,
        generation,
        created_at: now,
        signer,
        replaces_images: false,
    };
    let mut authorized =
        fora_topic_core::AuthorizedTopicActionV1::new(action, &signer_sk, None);
    if matches!(&conversation.state, TopicPartState::Page(_)) {
        authorized = authorized.with_signer_key(signer_sk.verifying_key());
    }
    publish_part_action(&conversation, authorized).await
}



/// Approve or reject one pending reply. The owner/moderator signs the approval
/// and, when approving, also trusts the author so later replies are visible
/// immediately.
pub async fn approve_post(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    post_id: MessageId,
    approved: bool,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    if !conversation.state.is_loaded() {
        return Err("the topic is still loading".to_string());
    }
    let chain = conversation.state.section_chain();
    let scope = conversation.state.section_id();
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let owner_id = board.current_owner_id();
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
        return Err("only a moderator can approve replies".to_string());
    };
    let post = conversation
        .state
        .posts()
        .get(&post_id)
        .ok_or("the reply is not in this topic")?;
    let now = system_time_ms(get_current_system_time());
    let generation = conversation
        .state
        .approvals()
        .iter()
        .filter(|entry| entry.approval.target == post_id)
        .map(|entry| entry.approval.generation.saturating_add(1))
        .max()
        .unwrap_or(1);
    let approval = TopicApprovalV1 {
        target: post_id,
        approved,
        generation,
        scope,
        signed_by: signer,
        created_at: now,
    };
    let authorized =
        AuthorizedTopicApprovalV1::new(approval, &signer_sk, authority.clone());
    let trust_record = if approved {
        let author = post.post.author;
        let trust_generation = conversation
            .state
            .trust()
            .iter()
            .filter(|entry| entry.trust.member_id == author)
            .map(|entry| entry.trust.generation.saturating_add(1))
            .max()
            .unwrap_or(1);
        let trust = TrustV1 {
            member_id: author,
            trusted: true,
            generation: trust_generation,
            signed_by: signer,
            created_at: now,
        };
        Some(AuthorizedTrustV1::new(trust, &signer_sk, authority.clone()))
    } else {
        None
    };
    match &conversation.state {
        TopicPartState::Head(_) => {
            publish_topic_delta(
                *conversation.key.id(),
                TopicDeltaV1 {
                    approvals: vec![authorized],
                    trust: trust_record.into_iter().collect(),
                    ..Default::default()
                },
            )
            .await?;
        }
        TopicPartState::Page(_) => {
            publish_topic_page_delta(
                *conversation.key.id(),
                TopicPageDeltaV1 {
                    approvals: vec![authorized],
                    trust: trust_record.into_iter().collect(),
                    ..Default::default()
                },
            )
            .await?;
        }
    }

    if let Some(current) = crate::components::app::activity_contract::latest_activity_for_peek(
        owner,
        &board.board_state.topics,
        &topic_id,
    ) {
        let activity = TopicActivityV1 {
            topic_id,
            part,
            last_activity: current.last_activity,
            last_post_id: current.last_post_id,
            reply_count: current.reply_count,
            pending_approvals: current.pending_approvals.saturating_sub(1),
            generation: current.generation.saturating_add(1),
        };
        let authorized_activity = AuthorizedTopicActivityV1 {
            signature: fora_core::util::sign_struct(&activity, &signer_sk),
            activity,
            signer: Some(signer),
            signer_key: Some(signer_sk.verifying_key()),
        };
        let section = scope.or_else(|| section_for_topic_peek(owner, topic_id).map(|(s, _)| s));
        if let Err(error) = crate::components::app::activity_contract::record_activity(
            owner,
            section,
            topic_id,
            part,
            authorized_activity,
        )
        .await
        {
            dioxus::logger::tracing::warn!(
                "approval sent but the pending count was not updated: {}",
                error
            );
        }
    }
    Ok(())
}

/// Update the dynamic per-topic reply Proof-of-Work requirement on an
/// auto-moderated topic (can raise or lower freely; effective reply PoW is
/// `max(board_min_post_pow, topic_post_pow)`).
pub async fn set_topic_post_pow(
    owner: KeySetId,
    topic_id: MessageId,
    pow_bits: u8,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, 0)?;
    let head = conversation
        .state
        .as_head()
        .ok_or("topic head is not loaded")?;
    let header = head
        .header
        .as_ref()
        .ok_or("the topic is still loading")?;
    if !header.header.auto_moderated {
        return Err("Only auto-moderated topics support per-topic posting PoW.".to_string());
    }
    let clamped = pow_bits.min(fora_core::board_state::identity_proof::MAX_POST_POW_BITS);
    let chain = conversation.state.section_chain();
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let owner_id = board.current_owner_id();
    let (signer_sk, signer, authority) = if self_id == header.header.author {
        (board.self_sk.clone(), self_id, None)
    } else if board.is_current_owner() {
        (board.owner_key().clone(), owner_id, None)
    } else if !board.is_suspended_now()
        && (board.is_active_admin()
            || board.board_state.roles.has_moderation_power(
                &self_id,
                ModerationPower::Close,
                &chain,
            ))
    {
        (
            board.self_sk.clone(),
            self_id,
            admin_authority_proof(&board.board_state, &self_id).or_else(|| {
                moderation_authority_proof(
                    &board.board_state,
                    &self_id,
                    ModerationPower::Close,
                    &chain,
                )
            }),
        )
    } else {
        return Err(
            "Only the topic author or a moderator can change this topic's posting PoW."
                .to_string(),
        );
    };
    let target = header.header.id();
    let now = system_time_ms(get_current_system_time()).max(header.header.created_at);
    let generation = head
        .actions
        .iter()
        .filter(|entry| {
            entry.action.target == target && entry.action.kind == TopicActionKind::SetPostPow
        })
        .map(|entry| entry.action.generation.saturating_add(1))
        .max()
        .unwrap_or(1);
    let update = fora_topic_core::TopicPowUpdateV1 { pow_bits: clamped };
    let payload = SealedBytes::public(encode(&update)?);
    let action = fora_topic_core::TopicActionV1 {
        kind: TopicActionKind::SetPostPow,
        target,
        payload,
        generation,
        created_at: now,
        signer,
        replaces_images: false,
    };
    let authorized =
        fora_topic_core::AuthorizedTopicActionV1::new(action, &signer_sk, authority);
    let mut participants = Vec::new();
    if signer != owner_id
        && signer != MemberId::from(&owner)
        && !head
            .participants
            .iter()
            .any(|p| p.record.member_id == signer)
    {
        if let Some(cert) = participant_for(&board, signer) {
            participants.push(cert);
        }
    }
    publish_topic_delta(
        *conversation.key.id(),
        TopicDeltaV1 {
            participants,
            actions: vec![authorized],
            ..Default::default()
        },
    )
    .await
}
