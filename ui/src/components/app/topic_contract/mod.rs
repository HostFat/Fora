//! Client for the `fora-topic` contract.
//!
//! Creates a topic contract, loads it on demand, publishes replies as deltas
//! and keeps the board index in sync. The UI for index boards sits on top of
//! this module.


#[cfg(target_arch = "wasm32")]
use fora_core::sort::CompactSort;
mod actions;
mod moderation;

use actions::encode_content;
pub use actions::{
    approve_post, edit_poll, edit_post, edit_topic, effective_post_content, effective_post_images,
    effective_topic_content, effective_topic_images, is_post_edited, is_topic_edited, poll_votes,
    post_versions, purge_topic_edit_history, reactions_for, read_post_content, set_topic_post_pow,
    toggle_reaction, topic_has_unpurged_edit_history, topic_versions, vote,
};
use moderation::{authority_from_board};
pub use moderation::{
    apply_color_to_all_sections, authority_hash, create_section_with_options, delete_section,
    mark_authority_seen, merge_topic, move_topic, normalize_section_color, propagate_authority,
    reorder_sections, report_body, report_post, resolve_report, section_accent_hex, section_name,
    split_reply, sync_topic_authority, update_section, NewSection, SectionUpdate,
    SECTION_COLOR_NONE,
};
use crate::board_data::BoardData;
use crate::components::app::{mark_needs_sync, mark_needs_sync_later, BOARDS};
use crate::constants::{contract_key_for, load_contract_code, WasmAsset};
use crate::util::ecies::{decrypt_with_symmetric_key, encrypt_with_symmetric_key};
use crate::util::{get_current_system_time, to_cbor_vec};
use dioxus::prelude::*;
use fora_core::crypto::KeySetId;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use freenet_scaffold::ComposableState;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::ClientRequest;
use freenet_stdlib::client_api::{ContractRequest, ContractResponse};
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion, Parameters,
    UpdateData, WrappedContract, WrappedState,
};
use fora_core::board_state::content::{
    PollContentV1, PollResultsVisibility, PollVoteV1,
};
use fora_core::board_state::member::{AuthorizedMember, MemberId};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::SealedBytes;
use fora_core::board_state::rate_limit::{
    exceeds_window, system_time_ms, MAX_REPORTS_PER_WINDOW, MAX_TOPICS_PER_WINDOW,
    REPORT_RATE_WINDOW_MS, TOPIC_RATE_WINDOW_MS,
};
use fora_core::board_state::reports::ReportReason;
use fora_core::board_state::roles::{
    admin_authority_proof, moderation_authority_proof, AuthorityProof, ModerationPower,
};
use fora_core::board_state::sections::{
    AuthorizedSectionV1, SectionV1, SectionsDelta,
};
use fora_core::board_state::topics::{
    AuthorizedTopicActivityV1, AuthorizedTopicEntryV1, AuthorizedTopicFlagV1,
    AuthorizedTopicReportV1, TopicActivityV1, TopicEntryV1, TopicFlagKind,
    AuthorizedTopicReportResolutionV1, TopicFlagV1, TopicIndexDelta,
    TopicReportResolutionV1, TopicReportV1,
};
use fora_core::board_state::{BoardModeV1, ChatBoardParametersV1, ChatBoardStateV1Delta};
use fora_topic_core::{
    decode_delta, decode_page_delta, decode_page_state, decode_state, encode,
    AuthorizedParticipantV1, AuthorizedSectionSnapshotV1,
    AuthorizedTopicApprovalV1, AuthorizedTopicHeaderV1, AuthorizedTopicPageHeaderV1,
    AuthorizedTopicPageSealV1, AuthorizedTopicPolicyV1, AuthorizedTopicPostV1, AuthorizedTrustV1,
    ParticipantCertificateV1, ParticipantRecordV1, PostEditV1, SectionSnapshotV1,
    TopicActionKind, TopicApprovalV1, TopicAuthorityV1, TopicDeltaV1, TopicEditV1,
    TopicHeaderV1, TopicPageDeltaV1, TopicPageHeaderV1, TopicPageStateV1, TopicParamsV1,
    TopicPolicyV1, TopicPostContentV1, TopicStateV1, TrustV1, DEFAULT_TOPIC_PAGE_SIZE,
    MAX_TOPIC_PAGE_BYTES,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::{BTreeMap, HashMap, HashSet};

/// Cached state of one topic contract (`part == 0` head or `part > 0` compact
/// append-only post page).
#[derive(Clone, Debug)]
pub enum TopicPartState {
    Head(Box<TopicStateV1>),
    Page(Box<TopicPageStateV1>),
}

impl TopicPartState {
    pub fn empty_for_part(part: u32) -> Self {
        if part == 0 {
            Self::Head(Box::default())
        } else {
            Self::Page(Box::default())
        }
    }

    pub fn as_head(&self) -> Option<&TopicStateV1> {
        match self {
            Self::Head(state) => Some(state.as_ref()),
            Self::Page(_) => None,
        }
    }

    pub fn as_page(&self) -> Option<&TopicPageStateV1> {
        match self {
            Self::Page(page) => Some(page.as_ref()),
            Self::Head(_) => None,
        }
    }

    pub fn is_loaded(&self) -> bool {
        match self {
            Self::Head(state) => state.header.is_some(),
            Self::Page(page) => page.header.is_some(),
        }
    }

    pub fn is_sealed(&self) -> bool {
        match self {
            Self::Head(state) => state.is_posts_sealed(),
            Self::Page(page) => page.is_sealed(),
        }
    }

    pub fn is_closed_part(&self) -> bool {
        match self {
            Self::Head(state) => state.is_closed_part(),
            Self::Page(page) => page.is_closed_part(),
        }
    }

    pub fn posts(&self) -> &BTreeMap<MessageId, AuthorizedTopicPostV1> {
        match self {
            Self::Head(state) => &state.posts,
            Self::Page(page) => &page.posts,
        }
    }

    pub fn participants(&self) -> &[AuthorizedParticipantV1] {
        match self {
            Self::Head(state) => &state.participants,
            Self::Page(page) => &page.participants,
        }
    }

    pub fn approvals(&self) -> &[AuthorizedTopicApprovalV1] {
        match self {
            Self::Head(state) => &state.approvals,
            Self::Page(page) => &page.approvals,
        }
    }

    pub fn trust(&self) -> &[AuthorizedTrustV1] {
        match self {
            Self::Head(state) => &state.trust,
            Self::Page(page) => &page.trust,
        }
    }

    pub fn authority(&self) -> &TopicAuthorityV1 {
        match self {
            Self::Head(state) => &state.authority,
            Self::Page(page) => &page.authority,
        }
    }

    pub fn all_actions(&self) -> Vec<&fora_topic_core::AuthorizedTopicActionV1> {
        match self {
            Self::Head(state) => state.actions.iter().collect(),
            Self::Page(page) => page.all_actions().collect(),
        }
    }

    pub fn latest_action(
        &self,
        target: MessageId,
        kind: TopicActionKind,
    ) -> Option<&fora_topic_core::AuthorizedTopicActionV1> {
        match self {
            Self::Head(state) => state.latest_action(target, kind),
            Self::Page(page) => page.latest_action(target, kind),
        }
    }

    pub fn is_deleted(&self, target: MessageId) -> bool {
        match self {
            Self::Head(state) => state.is_deleted(target),
            Self::Page(page) => page.is_deleted(target),
        }
    }

    pub fn is_split(&self, post_id: MessageId) -> bool {
        match self {
            Self::Head(state) => state.is_split(post_id),
            Self::Page(page) => page.is_split(post_id),
        }
    }

    pub fn is_trusted(&self, member: MemberId) -> bool {
        match self {
            Self::Head(state) => state.is_trusted(member),
            Self::Page(page) => page.is_trusted(member),
        }
    }

    pub fn is_banned_member(&self, member: MemberId, at_ms: i64) -> bool {
        match self {
            Self::Head(state) => state.is_banned_member(member, at_ms),
            Self::Page(page) => page.is_banned_member(member, at_ms),
        }
    }

    pub fn is_suspended_member(&self, member: MemberId, at_ms: i64) -> bool {
        match self {
            Self::Head(state) => state.is_suspended_member(member, at_ms),
            Self::Page(page) => page.is_suspended_member(member, at_ms),
        }
    }

    pub fn post_is_visible(&self, post: &AuthorizedTopicPostV1, head_trusted: bool) -> bool {
        match self {
            Self::Head(state) => head_trusted && !state.is_deleted(post.id()) || state.post_is_visible(post),
            Self::Page(page) => page.post_is_visible(post, head_trusted),
        }
    }

    pub fn section_chain(&self) -> Vec<MessageId> {
        match self {
            Self::Head(state) => state
                .effective_section()
                .map(|section| section.chain)
                .unwrap_or_default(),
            Self::Page(page) => page
                .header
                .as_ref()
                .map(|h| h.header.section_chain.clone())
                .unwrap_or_default(),
        }
    }

    pub fn section_id(&self) -> Option<MessageId> {
        match self {
            Self::Head(state) => state
                .effective_section()
                .map(|section| section.section)
                .or_else(|| state.header.as_ref().and_then(|h| h.header.section)),
            Self::Page(page) => page
                .header
                .as_ref()
                .and_then(|h| h.header.section_chain.last().copied()),
        }
    }
}

#[derive(Clone)]
pub struct TopicConversation {
    pub key: ContractKey,
    pub params: TopicParamsV1,
    pub state: TopicPartState,
    pub synced: bool,
    /// Last time this topic was opened, used to bound the client cache.
    pub last_used: i64,
}

pub static TOPIC_CACHE: GlobalSignal<HashMap<ContractInstanceId, TopicConversation>> =
    Global::new(HashMap::new);

/// Topic contract instance IDs for which the Freenet node returned `NotFound`.
/// Cleared as soon as a `GetResponse`/`PutResponse`/`Update*` arrives or the user clicks Retry.
pub static TOPIC_NOT_FOUND: GlobalSignal<std::collections::HashSet<ContractInstanceId>> =
    Global::new(std::collections::HashSet::new);

/// Clear cached `NotFound`, fetch cooldown, and exhausted legacy probe state so
/// a manual Retry re-fetches the topic cleanly from Freenet.
pub fn reset_topic_retry_state(contract_id: ContractInstanceId) {
    TOPIC_NOT_FOUND.write().remove(&contract_id);
    TOPIC_LAST_FETCH
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&contract_id);
    crate::components::app::contract_migration::clear_exhausted_probe(
        crate::components::app::contract_migration::ContractKind::Topic,
        contract_id,
    );
}

/// Per-topic last-fetch timestamps to prevent redundant GET requests while an
/// unsynced topic fetch/re-subscription is already in flight.
static TOPIC_LAST_FETCH: std::sync::LazyLock<Mutex<HashMap<ContractInstanceId, i64>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));
const TOPIC_UNSYNCED_FETCH_COOLDOWN_MS: i64 = 5_000;

/// Reset cached sync/subscription flags on all topics after a WebSocket
/// disconnect so the next load/view re-subscribes without discarding cached UI
/// state.
pub fn reset_sync_state_on_disconnect() {
    TOPIC_CACHE.with_mut(|topics| {
        for conversation in topics.values_mut() {
            conversation.synced = false;
        }
    });
    TOPIC_LAST_FETCH
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clear();
}

/// Re-subscribe cached active topics whose `synced` flag was cleared on
/// disconnect so live replies and updates resume immediately after reconnect.
#[cfg(not(target_arch = "wasm32"))]
pub fn resubscribe_active_topics() {}

/// Re-subscribe cached active topics whose `synced` flag was cleared on
/// disconnect so live replies and updates resume immediately after reconnect.
#[cfg(target_arch = "wasm32")]
pub fn resubscribe_active_topics() {
    #[cfg(not(feature = "no-sync"))]
    {
        let active_owner = crate::components::app::CURRENT_BOARD.peek().owner_key;
        let mut to_resubscribe: Vec<(ContractInstanceId, i64)> = TOPIC_CACHE
            .peek()
            .iter()
            .filter(|(_, conv)| {
                !conv.synced
                    && active_owner.is_none_or(|owner| conv.params.board_owner == owner)
            })
            .map(|(id, conv)| (*id, conv.last_used))
            .collect();
        to_resubscribe.compact_sort_by_key(|(_, last_used)| std::cmp::Reverse(*last_used));
        let ids: Vec<ContractInstanceId> =
            to_resubscribe.into_iter().map(|(id, _)| id).collect();
        let has_pending_deltas = !PENDING_TOPIC_DELTAS
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .is_empty();
        if ids.is_empty() && !has_pending_deltas {
            return;
        }
        crate::util::safe_spawn_local(async move {
            retry_pending_topic_deltas().await;
            crate::components::app::outbox::retry_due_outbox(true).await;
            for contract_id in ids {
                let still_unsynced = TOPIC_CACHE
                    .peek()
                    .get(&contract_id)
                    .is_some_and(|conv| !conv.synced);
                if !still_unsynced {
                    continue;
                }
                let now = system_time_ms(get_current_system_time());
                let recently_fetched = {
                    let mut fetches = TOPIC_LAST_FETCH
                        .lock()
                        .unwrap_or_else(|e| e.into_inner());
                    if let Some(&last) = fetches.get(&contract_id) {
                        if now.saturating_sub(last) < TOPIC_UNSYNCED_FETCH_COOLDOWN_MS {
                            true
                        } else {
                            fetches.insert(contract_id, now);
                            false
                        }
                    } else {
                        fetches.insert(contract_id, now);
                        false
                    }
                };
                if recently_fetched {
                    continue;
                }
                if send_contract_request(ContractRequest::Get {
                    key: contract_id,
                    return_contract_code: true,
                    subscribe: true,
                    blocking_subscribe: false,
                })
                .await
                .is_err()
                {
                    TOPIC_LAST_FETCH
                        .lock()
                        .unwrap_or_else(|e| e.into_inner())
                        .remove(&contract_id);
                }
            }
        });
    }
}

/// Keep the state of recently opened topics and their pages. The node
/// subscription is not cancelled here; the client only drops the cached state.
const MAX_CACHED_TOPICS: usize = 48;

fn touch_topic(contract_id: ContractInstanceId) {
    let now = system_time_ms(get_current_system_time());
    let needs_touch = TOPIC_CACHE
        .peek()
        .get(&contract_id)
        .is_some_and(|conversation| now.saturating_sub(conversation.last_used) >= 30_000);
    if !needs_touch {
        return;
    }
    TOPIC_CACHE.with_mut(|topics| {
        if let Some(conversation) = topics.get_mut(&contract_id) {
            conversation.last_used = now;
        }
    });
}

fn evict_topics(protect: ContractInstanceId) {
    let mut evicted = Vec::new();
    TOPIC_CACHE.with_mut(|topics| {
        while topics.len() > MAX_CACHED_TOPICS {
            let victim = topics
                .iter()
                .filter(|(id, conversation)| **id != protect && conversation.synced)
                .min_by_key(|(_, conversation)| conversation.last_used)
                .map(|(id, _)| *id);
            match victim {
                Some(id) => {
                    topics.remove(&id);
                    evicted.push(id);
                    crate::components::app::notify_contract_evicted("topic", id);
                }
                None => break,
            }
        }
    });
    if !evicted.is_empty() {
        let mut fetches = TOPIC_LAST_FETCH
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        for id in evicted {
            fetches.remove(&id);
        }
    }
}

/// Multi-version topic contract asset registry. Keeping this dispatch table
/// allows future topic protocol versions (v2+) to coexist alongside existing v1
/// topic contracts without re-keying historical discussions.
pub fn topic_asset_for_version(protocol_version: u16) -> Option<WasmAsset> {
    match protocol_version {
        1 => Some(WasmAsset::TopicContract),
        _ => None,
    }
}

pub fn topic_key_for_version(
    protocol_version: u16,
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> Option<ContractKey> {
    let asset = topic_asset_for_version(protocol_version)?;
    let mut params = TopicParamsV1::new(owner, *topic_id.as_bytes(), part);
    params.protocol_version = protocol_version;
    let parameters = Parameters::from(to_cbor_vec(&params));
    Some(contract_key_for(asset, parameters))
}

pub fn topic_key_for(owner: KeySetId, topic_id: MessageId, part: u32) -> ContractKey {
    topic_key_for_version(1, owner, topic_id, part).expect("topic protocol v1 code hash is known")
}

pub fn is_known_topic(key: &ContractInstanceId) -> bool {
    TOPIC_CACHE.peek().contains_key(key)
}

pub fn is_topic_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => is_known_topic(key.id()),
        ContractResponse::NotFound { instance_id } => is_known_topic(instance_id),
        _ => false,
    }
}

pub fn topic_state(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> Option<TopicPartState> {
    let key = topic_key_for(owner, topic_id, part);
    TOPIC_CACHE
        .read()
        .get(key.id())
        .map(|conversation| conversation.state.clone())
}

/// Non-reactive peek of a cached topic part state.
pub fn topic_state_peek(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> Option<TopicPartState> {
    let key = topic_key_for(owner, topic_id, part);
    TOPIC_CACHE
        .peek()
        .get(key.id())
        .map(|conversation| conversation.state.clone())
}

/// Convenience accessor for the topic head (`part == 0`).
pub fn topic_head(owner: KeySetId, topic_id: MessageId) -> Option<TopicStateV1> {
    topic_state(owner, topic_id, 0).and_then(|state| match state {
        TopicPartState::Head(head) => Some(*head),
        TopicPartState::Page(_) => None,
    })
}

fn topic_head_peek(owner: KeySetId, topic_id: MessageId) -> Option<TopicStateV1> {
    let key = topic_key_for(owner, topic_id, 0);
    TOPIC_CACHE
        .peek()
        .get(key.id())
        .and_then(|conversation| match &conversation.state {
            TopicPartState::Head(head) => Some(head.as_ref().clone()),
            TopicPartState::Page(_) => None,
        })
}

/// Latest non-deleted, non-split reply `(author, created_at, post_id)` across
/// all loaded parts of a topic in `TOPIC_CACHE`, if any.
/// Used to refine last-post attribution when a topic is already cached locally
/// (for example when a moderator signed a pending-approval activity update).
pub fn latest_loaded_reply_info(
    owner: KeySetId,
    topic_id: MessageId,
) -> Option<(MemberId, i64, MessageId)> {
    let tid = *topic_id.as_bytes();
    let cache = TOPIC_CACHE.read();
    let mut latest: Option<(MemberId, i64, MessageId)> = None;
    for conv in cache.values() {
        if conv.params.board_owner != owner || conv.params.topic_id != tid {
            continue;
        }
        for post in conv.state.posts().values() {
            let pid = post.id();
            if conv.state.is_deleted(pid) || conv.state.is_split(pid) {
                continue;
            }
            let ts = post.post.created_at;
            let replace = latest.as_ref().is_none_or(|(_, cur_ts, cur_pid)| {
                ts > *cur_ts || (ts == *cur_ts && pid.as_bytes() > cur_pid.as_bytes())
            });
            if replace {
                latest = Some((post.post.author, ts, pid));
            }
        }
    }
    latest
}

/// Resolve `(last_author, last_at, last_post_id, has_replies)` for a topic row
/// or section summary card without modifying any contract schema.
///
/// Priority:
/// 1. A cached reply in `TOPIC_CACHE` that is at least as fresh as `activity`
///    (or matches `activity.last_post_id`) always wins so moderator-signed
///    approval updates never mask the real reply author.
/// 2. Otherwise, when `activity` records at least one reply, use `activity.signer`
///    and `activity.last_activity` (immediately available on-chain without opening
///    the topic).
/// 3. Fallback (0 replies or outside the recent activity window): OP author and
///    topic creation timestamp.
pub fn resolve_topic_last_post(
    op_author: MemberId,
    created_at: i64,
    activity: Option<&AuthorizedTopicActivityV1>,
    cached_reply: Option<(MemberId, i64, MessageId)>,
) -> (MemberId, i64, Option<MessageId>, bool) {
    let act_replies = activity.map(|a| a.activity.reply_count).unwrap_or(0);
    let act_ts = activity.map(|a| a.activity.last_activity).unwrap_or(created_at);
    let act_post_id = activity.and_then(|a| a.activity.last_post_id);
    let act_signer = activity.and_then(|a| a.signer);

    if let Some((reply_author, reply_ts, reply_id)) = cached_reply {
        if act_replies == 0 || reply_ts >= act_ts || act_post_id == Some(reply_id) {
            return (reply_author, reply_ts.max(act_ts), Some(reply_id), true);
        }
    }

    if act_replies > 0 {
        return (
            act_signer.unwrap_or(op_author),
            act_ts.max(created_at),
            act_post_id,
            true,
        );
    }

    (op_author, act_ts.max(created_at), act_post_id, false)
}

/// Latest post (or topic creation) timestamp across all loaded parts of a topic.
/// Reading `TOPIC_CACHE` makes callers reactive to newly arrived replies too.
pub fn latest_loaded_post_at(owner: KeySetId, topic_id: MessageId) -> Option<i64> {
    let tid = *topic_id.as_bytes();
    let cache = TOPIC_CACHE.read();
    let mut latest: Option<i64> = None;
    for conv in cache.values() {
        if conv.params.board_owner != owner || conv.params.topic_id != tid {
            continue;
        }
        if let TopicPartState::Head(ref head) = conv.state {
            if let Some(ts) = head.header.as_ref().map(|h| h.header.created_at) {
                if ts > 0 {
                    latest = Some(latest.map_or(ts, |v| v.max(ts)));
                }
            }
        }
        for post in conv.state.posts().values() {
            let ts = post.post.created_at;
            latest = Some(latest.map_or(ts, |v| v.max(ts)));
        }
    }
    latest
}

/// Total reply count across all loaded parts of a topic.
pub fn loaded_reply_count(owner: KeySetId, topic_id: MessageId) -> u32 {
    let tid = *topic_id.as_bytes();
    let cache = TOPIC_CACHE.read();
    let mut total: usize = 0;
    for conv in cache.values() {
        if conv.params.board_owner != owner || conv.params.topic_id != tid {
            continue;
        }
        total = total.saturating_add(conv.state.posts().len());
    }
    total.min(u32::MAX as usize) as u32
}

/// Non-reactive total reply count across all loaded parts of a topic.
fn loaded_reply_count_peek(owner: KeySetId, topic_id: MessageId) -> u32 {
    let tid = *topic_id.as_bytes();
    let cache = TOPIC_CACHE.peek();
    let mut total: usize = 0;
    for conv in cache.values() {
        if conv.params.board_owner != owner || conv.params.topic_id != tid {
            continue;
        }
        total = total.saturating_add(conv.state.posts().len());
    }
    total.min(u32::MAX as usize) as u32
}

/// True when any loaded part of `topic_id` contains a reply authored by
/// `member_id` or a post body that mentions `member_id` / `nickname`.
pub fn topic_involves_or_mentions_member(
    board: &BoardData,
    topic_id: MessageId,
    member_id: MemberId,
    nickname: &str,
) -> bool {
    if dioxus::core::Runtime::try_current().is_none() && !cfg!(target_arch = "wasm32") {
        return false;
    }
    let tid = *topic_id.as_bytes();
    let cache = TOPIC_CACHE.read();
    for conv in cache.values() {
        if conv.params.board_owner != board.owner_vk || conv.params.topic_id != tid {
            continue;
        }
        if let TopicPartState::Head(ref head) = conv.state {
            if let Some(ref hdr) = head.header {
                if hdr.header.author == member_id {
                    return true;
                }
                if let Some(body) = read_text(board, &hdr.header.body) {
                    if crate::util::mentions::mentions_member(&body, member_id, nickname) {
                        return true;
                    }
                }
            }
        }
        for post in conv.state.posts().values() {
            if post.post.author == member_id {
                return true;
            }
            if let Some(fora_topic_core::TopicPostContentV1::Text(body)) =
                read_post_content(board, &post.post.content)
            {
                if crate::util::mentions::mentions_member(&body, member_id, nickname) {
                    return true;
                }
            }
        }
    }
    false
}

/// Non-reactive check for whether `member_id` has authored any non-deleted
/// reply (or the OP) in any currently loaded part of `topic_id`.
pub fn has_loaded_post_by(owner: KeySetId, topic_id: MessageId, member_id: MemberId) -> bool {
    let tid = *topic_id.as_bytes();
    let cache = TOPIC_CACHE.peek();
    for conv in cache.values() {
        if conv.params.board_owner != owner || conv.params.topic_id != tid {
            continue;
        }
        if let TopicPartState::Head(ref head) = conv.state {
            if head
                .header
                .as_ref()
                .is_some_and(|h| h.header.author == member_id)
            {
                return true;
            }
        }
        for post in conv.state.posts().values() {
            let pid = post.id();
            if !conv.state.is_deleted(pid) && post.post.author == member_id {
                return true;
            }
        }
    }
    false
}

/// Mark a topic as read and participated locally, persist to the delegate, and
/// schedule a debounced Vault sync after this user publishes a new topic or
/// reply, so self-authored posts never appear unread on any device and
/// "Mentions & replies" stays accurate after reloads.
fn mark_own_topic_activity_read(owner: KeySetId, topic_id: MessageId, at: i64) {
    let loaded_replies = loaded_reply_count_peek(owner, topic_id);
    let mut changed = false;
    let mut sync_vault = false;
    BOARDS.with_mut(|boards| {
        if let Some(board) = boards.map.get_mut(&owner) {
            let index_replies = board
                .board_state
                .topics
                .activity_for(&topic_id)
                .map(|a| a.activity.reply_count)
                .unwrap_or(0);
            let replies = loaded_replies.max(index_replies);
            if at > board.topic_last_read(&topic_id)
                || board.topic_last_read_replies(&topic_id).is_none_or(|r| replies > r)
            {
                board.mark_topic_read_with_replies(topic_id, at, replies);
                changed = true;
            }
            if board.mark_topic_participated(topic_id) {
                changed = true;
            }
            sync_vault = !board.spectator;
        }
    });
    if changed {
        crate::util::safe_spawn_local(async {
            let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
        });
        if sync_vault {
            crate::components::app::vault_contract::schedule_vault_publish_lazy();
        }
    }
}

/// Seed a pre-built topic head into `TOPIC_CACHE` for the static `example-data` build.
#[cfg(all(feature = "example-data", target_arch = "wasm32"))]
pub fn seed_topic_head(owner: KeySetId, topic_id: MessageId, state: TopicStateV1) {
    let key = topic_key_for(owner, topic_id, 0);
    let contract_id = *key.id();
    TOPIC_CACHE.with_mut(|topics| {
        topics.insert(
            contract_id,
            TopicConversation {
                key,
                params: TopicParamsV1::new(owner, *topic_id.as_bytes(), 0),
                state: TopicPartState::Head(Box::new(state)),
                synced: true,
                last_used: system_time_ms(get_current_system_time()),
            },
        );
    });
}

/// Derive the current `ContractInstanceId` for a topic part.
pub fn topic_instance_id(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> ContractInstanceId {
    *topic_key_for(owner, topic_id, part).id()
}

/// True when the topic part is already synced in the local in-memory cache.
pub fn is_topic_synced(owner: KeySetId, topic_id: MessageId, part: u32) -> bool {
    let contract_id = topic_instance_id(owner, topic_id, part);
    TOPIC_CACHE
        .peek()
        .get(&contract_id)
        .map(|conversation| conversation.synced && conversation.state.is_loaded())
        .unwrap_or(false)
}

/// Ensure a topic part is in the cache and fetch its state. Safe to call on
/// every render; a loaded state is not fetched again.
pub async fn load_topic(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> Result<ContractInstanceId, String> {
    let key = topic_key_for(owner, topic_id, part);
    let contract_id = *key.id();
    let already_synced = TOPIC_CACHE
        .peek()
        .get(&contract_id)
        .map(|conversation| conversation.synced && conversation.state.is_loaded())
        .unwrap_or(false);
    if !already_synced {
        let now = system_time_ms(get_current_system_time());
        let recently_fetched = {
            let mut fetches = TOPIC_LAST_FETCH
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(&last) = fetches.get(&contract_id) {
                if now.saturating_sub(last) < TOPIC_UNSYNCED_FETCH_COOLDOWN_MS {
                    true
                } else {
                    fetches.insert(contract_id, now);
                    false
                }
            } else {
                fetches.insert(contract_id, now);
                false
            }
        };
        TOPIC_CACHE.with_mut(|topics| {
            topics.entry(contract_id).or_insert_with(|| TopicConversation {
                key,
                params: TopicParamsV1::new(owner, *topic_id.as_bytes(), part),
                state: TopicPartState::empty_for_part(part),
                synced: false,
                last_used: now,
            });
        });
        evict_topics(contract_id);
        if !recently_fetched {
            let res = send_contract_request(ContractRequest::Get {
                key: contract_id,
                return_contract_code: true,
                subscribe: true,
                blocking_subscribe: false,
            })
            .await
            .map_err(|error| format!("topic get {contract_id:?} part {part}: {error}"));
            if res.is_err() {
                TOPIC_LAST_FETCH
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(&contract_id);
            }
            res?;
        }
    }
    touch_topic(contract_id);
    Ok(contract_id)
}

pub async fn fetch_topic(contract_id: ContractInstanceId) -> Result<(), String> {
    send_contract_request(ContractRequest::Get {
        key: contract_id,
        return_contract_code: false,
        subscribe: false,
        blocking_subscribe: false,
    })
    .await
}

/// Start the next append-only post page (`part + 1`) of a long topic.
///
/// The new contract uses compact `TopicPageStateV1` (small signed
/// `TopicPageHeaderV1`, minimal authority/participants for the creator only,
/// no duplicated 64 KiB body or historical participants). The previous page is
/// closed to new posts and, when the current identity is the board owner,
/// sealed with `AuthorizedTopicPageSealV1` so future verifications run in O(1)
/// and old extra pages strip all duplicated authority records.
pub async fn continue_topic(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> Result<u32, String> {
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    if !conversation.state.is_loaded() {
        return Err("the topic is still loading".to_string());
    }
    if conversation.state.is_closed_part() {
        return Err("the topic part is already closed".to_string());
    }
    let next_part = part + 1;
    if next_part > fora_topic_core::MAX_PARTS {
        return Err("the topic reached the maximum number of parts".to_string());
    }
    let now = system_time_ms(get_current_system_time());
    let is_owner = board.is_current_owner();
    let signer_sk = if is_owner {
        board.owner_key().clone()
    } else {
        board.self_sk.clone()
    };
    let creator = MemberId::from(&signer_sk.verifying_key());

    let (
        header_hash,
        previous_hash,
        topic_author,
        auto_moderated,
        section_chain,
        allowed_roles,
        images_allowed,
        prev_previous_hash,
        carried_post_pow_bits,
        head_created_at,
        head_proof,
    ) = match &conversation.state {
        TopicPartState::Head(head) => {
            let header = head
                .header
                .as_ref()
                .ok_or("the topic is still loading")?;
            let section = head.effective_section();
            let chain = section
                .as_ref()
                .map(|s| s.chain.clone())
                .unwrap_or_else(|| header.header.section_chain.clone());
            let allowed_roles = section
                .as_ref()
                .map(|s| s.allowed_roles.clone())
                .unwrap_or_default();
            let images_allowed = section
                .as_ref()
                .map(|s| s.images_allowed)
                .unwrap_or(true);
            let (_, topic_pow, _) = head.current_post_pow();
            let proof = if is_owner {
                None
            } else {
                let target_id = header.header.id();
                let move_action = head.latest_action(target_id, TopicActionKind::Move).cloned();
                let section_snapshot = if move_action.is_none() {
                    head.section.clone()
                } else {
                    None
                };
                let post_pow_action = if header.header.auto_moderated {
                    head.actions
                        .iter()
                        .filter(|a| {
                            a.action.target == target_id
                                && a.action.kind == TopicActionKind::SetPostPow
                        })
                        .max_by(|a, b| {
                            a.action
                                .created_at
                                .cmp(&b.action.created_at)
                                .then_with(|| a.action.generation.cmp(&b.action.generation))
                                .then_with(|| a.id().cmp(&b.id()))
                        })
                        .cloned()
                } else {
                    None
                };
                let topic_author_participant = if header.header.author != board.current_owner_id()
                    && header.header.author != MemberId::from(&owner)
                    && header.header.author != creator
                {
                    head.participants
                        .iter()
                        .find(|p| p.record.member_id == header.header.author)
                        .cloned()
                        .or_else(|| participant_for(&board, header.header.author))
                } else {
                    None
                };
                Some(Box::new(fora_topic_core::TopicPageHeadProofV1 {
                    topic_header: header.clone(),
                    topic_author_participant,
                    section_snapshot,
                    move_action,
                    post_pow_action,
                }))
            };
            (
                header.hash(),
                head.state_hash()?,
                header.header.author,
                header.header.auto_moderated,
                chain,
                allowed_roles,
                images_allowed,
                head.generation.previous_hash,
                topic_pow,
                header.header.created_at,
                proof,
            )
        }
        TopicPartState::Page(page) => {
            let page_header = page
                .header
                .as_ref()
                .ok_or("the topic page is still loading")?;
            // If the head (`part == 0`) is loaded, refresh section rules and
            // dynamic topic PoW in case the topic was moved or its PoW changed.
            let loaded_head = topic_head_peek(owner, topic_id);
            let (chain, allowed_roles, images_allowed) = loaded_head
                .as_ref()
                .and_then(|head| head.effective_section())
                .map(|section| (section.chain, section.allowed_roles, section.images_allowed))
                .unwrap_or_else(|| {
                    (
                        page_header.header.section_chain.clone(),
                        page_header.header.allowed_roles.clone(),
                        page_header.header.images_allowed,
                    )
                });
            let carried_pow = loaded_head
                .as_ref()
                .map(|head| head.current_post_pow().1)
                .unwrap_or(page_header.header.initial_post_pow_bits);
            let proof = if is_owner {
                None
            } else if let Some(head) = loaded_head.as_ref() {
                head.header.as_ref().map(|header| {
                    let target_id = header.header.id();
                    let move_action = head.latest_action(target_id, TopicActionKind::Move).cloned();
                    let section_snapshot = if move_action.is_none() {
                        head.section.clone()
                    } else {
                        None
                    };
                    let post_pow_action = if header.header.auto_moderated {
                        head.actions
                            .iter()
                            .filter(|a| {
                                a.action.target == target_id
                                    && a.action.kind == TopicActionKind::SetPostPow
                            })
                            .max_by(|a, b| {
                                a.action
                                    .created_at
                                    .cmp(&b.action.created_at)
                                    .then_with(|| a.action.generation.cmp(&b.action.generation))
                                    .then_with(|| a.id().cmp(&b.id()))
                            })
                            .cloned()
                    } else {
                        None
                    };
                    let topic_author_participant = if header.header.author
                        != board.current_owner_id()
                        && header.header.author != MemberId::from(&owner)
                        && header.header.author != creator
                    {
                        head.participants
                            .iter()
                            .find(|p| p.record.member_id == header.header.author)
                            .cloned()
                            .or_else(|| participant_for(&board, header.header.author))
                    } else {
                        None
                    };
                    Box::new(fora_topic_core::TopicPageHeadProofV1 {
                        topic_header: header.clone(),
                        topic_author_participant,
                        section_snapshot,
                        move_action,
                        post_pow_action,
                    })
                })
            } else {
                page.head_proof.clone()
            };
            let min_ts = loaded_head
                .as_ref()
                .and_then(|h| h.header.as_ref().map(|hdr| hdr.header.created_at))
                .unwrap_or(page_header.header.created_at);
            (
                page_header.header.header_hash,
                page.state_hash()?,
                page_header.header.topic_author,
                page_header.header.auto_moderated,
                chain,
                allowed_roles,
                images_allowed,
                page.generation.previous_hash,
                carried_pow,
                min_ts,
                proof,
            )
        }
    };

    let page_created_at = now.max(head_created_at);
    let page_header = TopicPageHeaderV1 {
        topic_id: *topic_id.as_bytes(),
        part: next_part,
        header_hash,
        previous_hash,
        topic_author,
        auto_moderated,
        section_chain: section_chain.clone(),
        allowed_roles,
        images_allowed,
        max_posts: DEFAULT_TOPIC_PAGE_SIZE as u32,
        creator,
        created_at: page_created_at,
        initial_post_pow_bits: if auto_moderated {
            carried_post_pow_bits
        } else {
            0
        },
    };
    let mut participants = Vec::new();
    let mut member_ids = HashSet::new();
    if creator != board.current_owner_id() && creator != MemberId::from(&owner) {
        let cert = participant_for(&board, creator)
            .ok_or("the active identity is not a member of this board")?;
        participants.push(cert);
        member_ids.insert(creator);
    }
    let authority = authority_from_board(&board, is_owner, &member_ids)?;
    let mut auth_header = AuthorizedTopicPageHeaderV1::new(page_header, &signer_sk);
    if !is_owner {
        if let Some(admin_proof) = admin_authority_proof(&board.board_state, &creator) {
            auth_header = auth_header.with_authority(admin_proof);
        }
    }
    let next_page = TopicPageStateV1 {
        version: fora_topic_core::PROTOCOL_VERSION,
        board_owner_keys: board.owner_verifying_keys(),
        header: Some(auth_header),
        head_proof,
        authority,
        participants,
        trust: Vec::new(),
        posts: BTreeMap::new(),
        actions: Vec::new(),
        approvals: Vec::new(),
        generation: fora_topic_core::TopicGenerationV1 {
            part: next_part,
            closed_at: None,
            next_part: None,
            previous_hash: Some(previous_hash),
            close_proof: None,
        },
        seal: None,
        post_seal_actions: Vec::new(),
    };
    let next_params = TopicParamsV1::new(owner, *topic_id.as_bytes(), next_part);
    next_page
        .verify(&next_params)
        .map_err(|error| format!("the new topic page does not verify: {error}"))?;
    let key = topic_key_for(owner, topic_id, next_part);
    let contract_id = *key.id();
    let code = load_contract_code(WasmAsset::TopicContract).await?;
    TOPIC_CACHE.with_mut(|topics| {
        topics.insert(
            contract_id,
            TopicConversation {
                key,
                params: next_params.clone(),
                state: TopicPartState::Page(Box::new(next_page.clone())),
                synced: false,
                last_used: now,
            },
        );
    });
    evict_topics(contract_id);
    let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        Parameters::from(to_cbor_vec(&next_params)),
    )));
    if let Err(error) = send_contract_request(ContractRequest::Put {
        contract,
        state: WrappedState::new(to_cbor_vec(&next_page)),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    })
    .await
    {
        TOPIC_CACHE.with_mut(|topics| {
            topics.remove(&contract_id);
        });
        return Err(error);
    }
    if let Err(error) = wait_topic_synced(contract_id).await {
        TOPIC_CACHE.with_mut(|topics| {
            topics.remove(&contract_id);
        });
        return Err(format!(
            "continuation part {next_part} was not accepted by the node: {error}"
        ));
    }

    let admin_seal_proof = if is_owner {
        None
    } else {
        board
            .board_state
            .admin
            .admins
            .iter()
            .find(|entry| {
                entry.admin.id() == creator
                    && !board.board_state.admin.revoked.iter().any(|rev| {
                        rev.id() == creator && rev.revocation.generation >= entry.admin.generation
                    })
            })
            .cloned()
            .map(|admin| AuthorityProof {
                admin: Some(admin),
                grant: None,
            })
    };
    let can_seal = is_owner || admin_seal_proof.is_some();
    let close_participants = if !can_seal
        && creator != board.current_owner_id()
        && creator != MemberId::from(&owner)
        && !conversation
            .state
            .participants()
            .iter()
            .any(|p| p.record.member_id == creator)
    {
        participant_for(&board, creator).into_iter().collect()
    } else {
        Vec::new()
    };
    match &conversation.state {
        TopicPartState::Head(head) => {
            let posts_seal = if can_seal {
                head.build_posts_seal(&conversation.params, now)
                    .ok()
                    .map(|seal| {
                        AuthorizedTopicPageSealV1::new(seal, &signer_sk, admin_seal_proof.clone())
                    })
            } else {
                None
            };
            let closed = if posts_seal.is_some() {
                fora_topic_core::TopicGenerationV1 {
                    part,
                    closed_at: Some(now),
                    next_part: Some(next_part),
                    previous_hash: prev_previous_hash,
                    close_proof: None,
                }
            } else {
                let proof = fora_topic_core::AuthorizedTopicCloseV1::new(
                    fora_topic_core::TopicCloseV1 {
                        topic_id: *topic_id.as_bytes(),
                        part,
                        next_part,
                        signer: creator,
                    },
                    &signer_sk,
                );
                fora_topic_core::TopicGenerationV1 {
                    part,
                    closed_at: Some(head.deterministic_closed_at()),
                    next_part: Some(next_part),
                    previous_hash: prev_previous_hash,
                    close_proof: Some(proof),
                }
            };
            publish_topic_delta(
                *conversation.key.id(),
                TopicDeltaV1 {
                    participants: close_participants,
                    generation: Some(closed),
                    posts_seal,
                    ..Default::default()
                },
            )
            .await?;
        }
        TopicPartState::Page(page) => {
            let seal = if can_seal {
                page.build_seal(&conversation.params, now)
                    .ok()
                    .map(|seal| AuthorizedTopicPageSealV1::new(seal, &signer_sk, admin_seal_proof))
            } else {
                None
            };
            let closed = if seal.is_some() {
                fora_topic_core::TopicGenerationV1 {
                    part,
                    closed_at: Some(now),
                    next_part: Some(next_part),
                    previous_hash: prev_previous_hash,
                    close_proof: None,
                }
            } else {
                let proof = fora_topic_core::AuthorizedTopicCloseV1::new(
                    fora_topic_core::TopicCloseV1 {
                        topic_id: *topic_id.as_bytes(),
                        part,
                        next_part,
                        signer: creator,
                    },
                    &signer_sk,
                );
                fora_topic_core::TopicGenerationV1 {
                    part,
                    closed_at: Some(page.deterministic_closed_at()),
                    next_part: Some(next_part),
                    previous_hash: prev_previous_hash,
                    close_proof: Some(proof),
                }
            };
            publish_topic_page_delta(
                *conversation.key.id(),
                TopicPageDeltaV1 {
                    participants: close_participants,
                    generation: Some(closed),
                    seal,
                    ..Default::default()
                },
            )
            .await?;
        }
    }

    let index = crate::components::app::section_contract::merged_index_peek(
        owner,
        &board.board_state.topics,
    );
    let current_generation = index
        .flag(&topic_id, TopicFlagKind::Part)
        .map(|flag| flag.generation)
        .unwrap_or(0);
    let flag = TopicFlagV1 {
        topic_id,
        kind: TopicFlagKind::Part,
        value: true,
        destination: None,
        section: None,
        section_chain: Vec::new(),
        destination_sections: Vec::new(),
        part: Some(next_part),
        scope_chain: section_chain,
        generation: current_generation + 1,
        created_at: now,
    };
    let part_proof = if signer_sk.key_set_id() == owner {
        None
    } else {
        crate::components::app::member_contract::build_member_proof(owner, &signer_sk.verifying_key())
            .map(Box::new)
    };
    let authorized_flag = AuthorizedTopicFlagV1 {
        signature: fora_core::util::sign_struct(&flag, &signer_sk),
        flag,
        signer: Some(creator),
        signer_key: Some(signer_sk.verifying_key()),
        authority: None,
        proof: part_proof,
    };
    let board_delta = ChatBoardStateV1Delta {
        topics: Some(TopicIndexDelta {
            flags: vec![authorized_flag],
            ..Default::default()
        }),
        ..Default::default()
    };
    apply_topic_board_delta(owner, topic_id, board_delta).await?;
    Ok(next_part)
}

/// Check whether the given member on `board` has a verified GhostKey proof on
/// their membership record meeting at least `min_usd` (used for board-configured
/// posting PoW exemptions, matching `topic-core`'s `participant_has_valid_ghostkey_cached`).
fn member_has_valid_ghostkey(board: &BoardData, member_id: MemberId, min_usd: u32) -> bool {
    let shard_entry =
        crate::components::app::member_contract::find_member_entry(board.owner_vk, member_id);
    let member = board
        .board_state
        .members
        .members
        .iter()
        .find(|m| m.member.id() == member_id)
        .map(|m| &m.member)
        .or_else(|| shard_entry.as_ref().map(|e| &e.member.member))
        .or_else(|| {
            board
                .self_authorized_member
                .as_ref()
                .filter(|m| m.member.id() == member_id)
                .map(|m| &m.member)
        });
    let Some(m) = member else {
        return false;
    };
    m.open_join
        .as_ref()
        .and_then(|oj| oj.ghostkey.as_ref())
        .is_some_and(|gk| gk.verify(&m.id()).is_ok_and(|v| v.amount_usd >= min_usd))
}

/// Minimum posting PoW bits required for the active user to create a new topic
/// in `section` on `owner`'s board (returns `0` if exempt or disabled).
pub fn required_topic_creation_pow(owner: KeySetId, section: Option<MessageId>) -> u8 {
    let Ok(board) = board_for(owner) else {
        return 0;
    };
    let cfg = &board.board_state.configuration.configuration;
    let board_pow = cfg
        .min_post_pow_bits
        .min(fora_core::board_state::identity_proof::MAX_POST_POW_BITS);
    if board_pow == 0 {
        return 0;
    }
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let chain = section
        .map(|sec_id| board.board_state.sections.chain(&sec_id))
        .unwrap_or_default();
    if board.is_current_owner() || board.can_moderate(&chain) {
        return 0;
    }
    let min_usd = cfg.ghostkey_bypass_min_usd.unwrap_or(1).max(1);
    if cfg.ghostkey_bypasses_post_pow && member_has_valid_ghostkey(&board, self_id, min_usd) {
        return 0;
    }
    board_pow
}

/// Active `(board_min_pow, topic_override_pow, effective_pow)` for a topic part.
pub fn topic_post_pow_info(owner: KeySetId, topic_id: MessageId, part: u32) -> (u8, u8, u8) {
    let board_cfg_pow = board_for(owner)
        .map(|b| {
            b.board_state
                .configuration
                .configuration
                .min_post_pow_bits
                .min(fora_core::board_state::identity_proof::MAX_POST_POW_BITS)
        })
        .unwrap_or(0);
    if part == 0 {
        if let Some(head) = topic_head(owner, topic_id) {
            let (policy_pow, topic_pow, _) = head.current_post_pow();
            let board_pow = policy_pow.max(board_cfg_pow);
            return (board_pow, topic_pow, board_pow.max(topic_pow));
        }
    } else if let Some(TopicPartState::Page(page)) = topic_state(owner, topic_id, part) {
        let policy_pow = page
            .authority
            .policy()
            .min_post_pow_bits
            .min(fora_core::board_state::identity_proof::MAX_POST_POW_BITS);
        let board_pow = policy_pow.max(board_cfg_pow);
        let topic_pow = page
            .header
            .as_ref()
            .filter(|h| h.header.auto_moderated)
            .map(|h| {
                h.header
                    .initial_post_pow_bits
                    .min(fora_core::board_state::identity_proof::MAX_POST_POW_BITS)
            })
            .unwrap_or(0);
        return (board_pow, topic_pow, board_pow.max(topic_pow));
    }
    (board_cfg_pow, 0, board_cfg_pow)
}

/// Minimum posting PoW bits required for the active user to post a reply in
/// `(owner, topic_id, part)` (accounts for owner/admin/mod, GhostKey, and OP exemptions).
pub fn required_reply_pow(owner: KeySetId, topic_id: MessageId, part: u32) -> u8 {
    let Ok(board) = board_for(owner) else {
        return 0;
    };
    let (board_pow, _topic_pow, effective_pow) = topic_post_pow_info(owner, topic_id, part);
    if effective_pow == 0 {
        return 0;
    }
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let conversation = conversation_for(owner, topic_id, part).ok();
    let chain = conversation
        .as_ref()
        .map(|c| c.state.section_chain())
        .unwrap_or_default();
    if board.is_current_owner() || board.can_moderate(&chain) {
        return 0;
    }
    let loaded_conv = conversation.as_ref().filter(|c| c.state.is_loaded());
    let policy_gk_bypass = loaded_conv
        .map(|c| c.state.authority().policy().ghostkey_bypasses_post_pow)
        .unwrap_or(board.board_state.configuration.configuration.ghostkey_bypasses_post_pow);
    let min_usd = loaded_conv
        .map(|c| c.state.authority().effective_ghostkey_bypass_min_usd())
        .unwrap_or_else(|| {
            board
                .board_state
                .configuration
                .configuration
                .ghostkey_bypass_min_usd
                .unwrap_or(1)
                .max(1)
        });
    if policy_gk_bypass && member_has_valid_ghostkey(&board, self_id, min_usd) {
        return 0;
    }
    let topic_author = topic_head(owner, topic_id)
        .and_then(|h| h.header.map(|hdr| hdr.header.author))
        .or_else(|| {
            conversation
                .as_ref()
                .and_then(|c| c.state.as_page())
                .and_then(|p| p.header.as_ref().map(|h| h.header.topic_author))
        });
    if topic_author == Some(self_id) {
        // OP is exempt from their own extra per-topic PoW, but still obeys board_pow.
        return board_pow;
    }
    effective_pow
}

/// Create a topic contract owned by the current board owner and add its entry
/// to the board index.
pub async fn create_topic(
    owner: KeySetId,
    title: String,
    body: String,
    section: Option<MessageId>,
) -> Result<MessageId, String> {
    create_topic_with_options(owner, title, body, section, false, Vec::new()).await
}

/// Create a topic contract with explicit options (e.g. `auto_moderated`, `images`).
pub async fn create_topic_with_options(
    owner: KeySetId,
    title: String,
    body: String,
    section: Option<MessageId>,
    auto_moderated: bool,
    images: Vec<fora_core::board_state::images::ImageRef>,
) -> Result<MessageId, String> {
    let cancel = std::rc::Rc::new(std::cell::Cell::new(false));
    create_topic_with_pow(
        owner,
        title,
        body,
        section,
        auto_moderated,
        0,
        images,
        cancel,
        |_| {},
    )
    .await
}

/// Create a topic contract with optional initial auto-moderated reply PoW and
/// live progress callback when board-level topic creation PoW is required.
#[allow(clippy::too_many_arguments)]
pub async fn create_topic_with_pow<F>(
    owner: KeySetId,
    title: String,
    body: String,
    section: Option<MessageId>,
    auto_moderated: bool,
    initial_post_pow_bits: u8,
    images: Vec<fora_core::board_state::images::ImageRef>,
    cancel: std::rc::Rc<std::cell::Cell<bool>>,
    mut on_progress: F,
) -> Result<MessageId, String>
where
    F: FnMut(crate::util::pow_miner::PowProgress),
{
    let section_id = section.ok_or("choose a section for the topic")?;
    crate::util::open_join::ensure_self_open_join_meets_policy(
        owner,
        cancel.clone(),
        &mut on_progress,
    )
    .await?;
    crate::components::app::section_contract::ensure_section_loaded(owner, section_id).await?;
    let published_images = images.clone();
    let prepared = prepare_topic(
        owner,
        &title,
        &body,
        Some(section_id),
        auto_moderated,
        initial_post_pow_bits,
        images,
        cancel,
        on_progress,
    )
    .await?;
    let contract_id = *prepared.key.id();

    let code = load_contract_code(WasmAsset::TopicContract).await?;
    TOPIC_CACHE.with_mut(|topics| {
        topics.insert(
            contract_id,
            TopicConversation {
                key: prepared.key,
                params: prepared.params.clone(),
                state: TopicPartState::Head(Box::new(prepared.state.clone())),
                synced: false,
                last_used: system_time_ms(get_current_system_time()),
            },
        );
    });
    evict_topics(contract_id);
    let contract = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        Parameters::from(to_cbor_vec(&prepared.params)),
    )));
    let request = ContractRequest::Put {
        contract,
        state: WrappedState::new(to_cbor_vec(&prepared.state)),
        related_contracts: Default::default(),
        subscribe: false,
        blocking_subscribe: false,
    };
    if let Err(error) = send_contract_request(request).await {
        TOPIC_CACHE.with_mut(|topics| {
            topics.remove(&contract_id);
        });
        return Err(error);
    }
    if let Err(error) = wait_topic_synced(contract_id).await {
        dioxus::logger::tracing::warn!(
            "topic PUT not confirmed id={} topic={}: {error}",
            contract_id,
            prepared.topic_id
        );
        TOPIC_CACHE.with_mut(|topics| {
            topics.remove(&contract_id);
        });
        return Err(format!(
            "topic {:?} was not accepted by the node: {error}",
            prepared.topic_id
        ));
    }
    if let Err(error) = crate::components::app::section_contract::apply_section_delta(
        owner,
        section_id,
        prepared.page,
        prepared.board_delta,
    )
    .await
    {
        dioxus::logger::tracing::warn!(
            "topic {} was put but not indexed in its section: {}",
            prepared.topic_id,
            error
        );
        crate::components::app::toasts::show_error(crate::i18n::tf(
            "Topic created, but could not be listed in the section: {error}",
            &[("error", &error)],
        ));
    }
    crate::util::owned_images::mark_published(&published_images);
    let read_at = prepared
        .state
        .header
        .as_ref()
        .map(|h| h.header.created_at)
        .unwrap_or(0)
        .max(system_time_ms(get_current_system_time()));
    mark_own_topic_activity_read(owner, prepared.topic_id, read_at);
    if let Ok(board) = board_for_peek(owner) {
        if !board.is_private() {
            crate::components::app::directory_contract::maybe_ping_board_activity(
                owner,
                board.self_sk.member_id(),
            );
        }
    }
    crate::util::safe_spawn_local(async move {
        crate::components::app::profile_contract::bump_own_stats(owner, 1, 0).await;
    });
    Ok(prepared.topic_id)
}

async fn ensure_part_for_new_post(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> Result<u32, String> {
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    let full = match &conversation.state {
        TopicPartState::Head(head) => {
            head.is_closed_part()
                || head.posts.len() >= DEFAULT_TOPIC_PAGE_SIZE
                || encode(head.as_ref())
                    .map(|bytes| bytes.len() >= fora_topic_core::MAX_TOPIC_STATE_BYTES * 7 / 8)
                    .unwrap_or(false)
        }
        TopicPartState::Page(page) => {
            page.is_closed_part()
                || page.is_full()
                || encode(page.as_ref())
                    .map(|bytes| bytes.len() >= MAX_TOPIC_PAGE_BYTES * 7 / 8)
                    .unwrap_or(false)
        }
    };
    if full {
        continue_topic(owner, topic_id, part).await
    } else {
        Ok(part)
    }
}

/// Publish a reply with optional attached images and a live PoW progress callback.
pub async fn send_reply_with_pow<F>(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    text: String,
    images: Vec<fora_core::board_state::images::ImageRef>,
    cancel: std::rc::Rc<std::cell::Cell<bool>>,
    mut on_progress: F,
) -> Result<(), String>
where
    F: FnMut(crate::util::pow_miner::PowProgress),
{
    crate::util::open_join::ensure_self_open_join_meets_policy(
        owner,
        cancel.clone(),
        &mut on_progress,
    )
    .await?;
    let published_images = images.clone();
    let part = ensure_part_for_new_post(owner, topic_id, part).await?;
    let prepared = prepare_reply(
        owner,
        topic_id,
        part,
        TopicPostContentV1::Text(text),
        images,
        cancel,
        on_progress,
    )
    .await?;
    publish_prepared_reply(owner, prepared).await?;
    crate::util::owned_images::mark_published(&published_images);
    Ok(())
}

#[allow(clippy::too_many_arguments)]
pub async fn send_poll_reply_with_options(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    question: String,
    options: Vec<String>,
    multiselect: bool,
    closes_at: Option<i64>,
    results_visibility: PollResultsVisibility,
) -> Result<(), String> {
    let cancel = std::rc::Rc::new(std::cell::Cell::new(false));
    send_poll_reply_with_pow(
        owner,
        topic_id,
        part,
        question,
        options,
        multiselect,
        closes_at,
        results_visibility,
        cancel,
        |_| {},
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub async fn send_poll_reply_with_pow<F>(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    question: String,
    options: Vec<String>,
    multiselect: bool,
    closes_at: Option<i64>,
    results_visibility: PollResultsVisibility,
    cancel: std::rc::Rc<std::cell::Cell<bool>>,
    mut on_progress: F,
) -> Result<(), String>
where
    F: FnMut(crate::util::pow_miner::PowProgress),
{
    crate::util::open_join::ensure_self_open_join_meets_policy(
        owner,
        cancel.clone(),
        &mut on_progress,
    )
    .await?;
    let options: Vec<String> = options
        .into_iter()
        .map(|option| option.trim().to_string())
        .filter(|option| !option.is_empty())
        .collect();
    if question.trim().is_empty() {
        return Err("the poll needs a question".to_string());
    }
    if options.len() < 2 {
        return Err("a poll needs at least two options".to_string());
    }
    let poll = PollContentV1 {
        title: question.trim().to_string(),
        description: String::new(),
        options,
        closes_at,
        multiselect,
        results_visibility,
        auto_moderated: false,
        category_id: None,
        topic_membership_key: None,
    };
    let part = ensure_part_for_new_post(owner, topic_id, part).await?;
    let prepared = prepare_reply(
        owner,
        topic_id,
        part,
        TopicPostContentV1::Poll(poll),
        Vec::new(),
        cancel,
        on_progress,
    )
    .await?;
    publish_prepared_reply(owner, prepared).await
}

async fn publish_prepared_reply(
    owner: KeySetId,
    prepared: PreparedReply,
) -> Result<(), String> {
    let contract_id = prepared.contract_id;
    match prepared.delta {
        PreparedReplyDelta::Head(delta) => publish_topic_delta(contract_id, *delta).await?,
        PreparedReplyDelta::Page(delta) => publish_topic_page_delta(contract_id, *delta).await?,
    }
    let mut read_at = system_time_ms(get_current_system_time());
    if let Some(activity) = prepared.activity {
        read_at = read_at.max(activity.activity.last_activity);
        let section = prepared
            .section
            .or_else(|| section_for_topic_peek(owner, prepared.topic_id).map(|(s, _)| s));
        if let Err(error) = crate::components::app::activity_contract::record_activity(
            owner,
            section,
            prepared.topic_id,
            prepared.part,
            activity,
        )
        .await
        {
            dioxus::logger::tracing::warn!(
                "reply sent but activity not recorded: {}",
                error
            );
        }
    }
    mark_own_topic_activity_read(owner, prepared.topic_id, read_at);
    if let Ok(board) = board_for_peek(owner) {
        if !board.is_private() {
            crate::components::app::directory_contract::maybe_ping_board_activity(
                owner,
                board.self_sk.member_id(),
            );
        }
    }
    crate::util::safe_spawn_local(async move {
        crate::components::app::profile_contract::bump_own_stats(owner, 0, 1).await;
    });
    Ok(())
}

/// Soft-delete a post (author or moderator authority checked by the contract).
pub async fn delete_post(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    target: MessageId,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    let target_created_at = conversation
        .state
        .posts()
        .get(&target)
        .map(|post| post.post.created_at)
        .or_else(|| {
            conversation
                .state
                .as_head()
                .and_then(|head| head.header.as_ref())
                .filter(|header| header.header.id() == target)
                .map(|header| header.header.created_at)
        })
        .unwrap_or(0);
    let now = system_time_ms(get_current_system_time()).max(target_created_at);
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let target_author = conversation
        .state
        .posts()
        .get(&target)
        .map(|post| post.post.author)
        .or_else(|| {
            conversation
                .state
                .as_head()
                .and_then(|head| head.header.as_ref())
                .filter(|header| header.header.id() == target)
                .map(|header| header.header.author)
        });
    let chain = conversation.state.section_chain();
    let (signing_key, authority) = if target_author == Some(self_id) {
        (board.self_sk.clone(), None)
    } else if board.is_active_owner() {
        (board.owner_key().clone(), None)
    } else {
        (
            board.self_sk.clone(),
            admin_authority_proof(&board.board_state, &self_id).or_else(|| {
                moderation_authority_proof(
                    &board.board_state,
                    &self_id,
                    ModerationPower::Delete,
                    &chain,
                )
            }),
        )
    };
    let signer = signing_key.member_id();
    let action = fora_topic_core::TopicActionV1 {
        kind: TopicActionKind::Delete,
        target,
        payload: SealedBytes::public(Vec::new()),
        generation: conversation
            .state
            .latest_action(target, TopicActionKind::Delete)
            .map(|entry| entry.action.generation.saturating_add(1))
            .unwrap_or(1),
        created_at: now,
        signer,
        replaces_images: false,
    };
    let is_topic_header = conversation
        .state
        .as_head()
        .and_then(|head| head.header.as_ref())
        .is_some_and(|header| header.header.id() == target);
    let mut authorized =
        fora_topic_core::AuthorizedTopicActionV1::new(action, &signing_key, authority);
    if matches!(&conversation.state, TopicPartState::Page(page) if page.is_sealed()) {
        authorized = authorized.with_signer_key(signing_key.verifying_key());
    }
    publish_part_action(&conversation, authorized).await?;
    if target_author == Some(self_id) {
        let (dt, dr) = if is_topic_header { (-1, 0) } else { (0, -1) };
        crate::util::safe_spawn_local(async move {
            crate::components::app::profile_contract::bump_own_stats(owner, dt, dr).await;
        });
    }
    Ok(())
}

/// Set one moderation flag on a topic. Topic-level flags always live on
/// `part == 0` (the topic head) and in the board/section manifest.
pub async fn set_flag(
    owner: KeySetId,
    topic_id: MessageId,
    _part: u32,
    kind: TopicFlagKind,
    value: bool,
) -> Result<(), String> {
    let board = board_for_peek(owner)?;
    if !board.is_current_owner() {
        return Err("only the board owner can change this flag for now".to_string());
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
    let target = header.header.id();
    let (kind_on, kind_off) = match kind {
        TopicFlagKind::Pinned => (TopicActionKind::Pin, TopicActionKind::Unpin),
        TopicFlagKind::Closed => (TopicActionKind::Close, TopicActionKind::Open),
        TopicFlagKind::Announced => {
            (TopicActionKind::Announce, TopicActionKind::Unannounce)
        }
        TopicFlagKind::Hidden => (TopicActionKind::Hide, TopicActionKind::Restore),
        TopicFlagKind::Approved => (TopicActionKind::Approve, TopicActionKind::Reject),
        TopicFlagKind::Merged => {
            return Err("use merge_topic for a merge".to_string());
        }
        TopicFlagKind::Section => {
            return Err("use move_topic for a section move".to_string());
        }
        TopicFlagKind::Part => {
            return Err("use continue_topic for a new part".to_string());
        }
    };
    let action_kind = if value { kind_on } else { kind_off };
    let now = system_time_ms(get_current_system_time()).max(header.header.created_at);
    let owner_key = board.owner_key();
    let signer = MemberId::from(&owner_key.verifying_key());
    let generation = [kind_on, kind_off]
        .into_iter()
        .filter_map(|k| head.latest_action(target, k).map(|entry| entry.action.generation))
        .max()
        .unwrap_or(0)
        + 1;
    let action = fora_topic_core::TopicActionV1 {
        kind: action_kind,
        target,
        payload: SealedBytes::public(Vec::new()),
        generation,
        created_at: now,
        signer,
        replaces_images: false,
    };
    let authorized = fora_topic_core::AuthorizedTopicActionV1::new(action, owner_key, None);
    let delta = TopicDeltaV1 {
        actions: vec![authorized],
        ..Default::default()
    };
    publish_topic_delta(*conversation.key.id(), delta).await?;

    let chain = head
        .section
        .as_ref()
        .map(|section| section.snapshot.chain.clone())
        .unwrap_or_default();
    let index = crate::components::app::section_contract::merged_index_peek(
        owner,
        &board.board_state.topics,
    );
    let current_generation = index
        .flag(&topic_id, kind)
        .map(|flag| flag.generation)
        .unwrap_or(0);
    let flag = TopicFlagV1 {
        topic_id,
        kind,
        value,
        destination: None,
        section: None,
        section_chain: Vec::new(),
        destination_sections: Vec::new(),
        part: None,
        scope_chain: chain,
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

struct PreparedTopic {
    params: TopicParamsV1,
    key: ContractKey,
    state: TopicStateV1,
    topic_id: MessageId,
    page: u32,
    board_delta: ChatBoardStateV1Delta,
}

#[allow(clippy::too_many_arguments)]
async fn prepare_topic<F>(
    owner: KeySetId,
    title: &str,
    body: &str,
    section: Option<MessageId>,
    auto_moderated: bool,
    initial_post_pow_bits: u8,
    images: Vec<fora_core::board_state::images::ImageRef>,
    cancel: std::rc::Rc<std::cell::Cell<bool>>,
    on_progress: F,
) -> Result<PreparedTopic, String>
where
    F: FnMut(crate::util::pow_miner::PowProgress),
{
    let mut board = board_for_peek(owner)?;
    if board.board_state.mode != BoardModeV1::SectionedTopicIndex {
        return Err("this board does not use section-sharded topic contracts".to_string());
    }
    let section_id = section.ok_or("choose a section for the topic")?;
    let page = crate::components::app::section_contract::active_page(owner, section_id).await?;
    let child_topics = crate::components::app::section_contract::section_page_index_peek(
        owner,
        section_id,
        page,
    )
    .ok_or("the section page is still loading")?;
    board.board_state.topics = child_topics;
    if title.trim().is_empty() {
        return Err("the topic needs a title".to_string());
    }

    let now = system_time_ms(get_current_system_time());
    let author = MemberId::from(&board.self_sk.verifying_key());
    let mut recent_topics: Vec<i64> = board
        .board_state
        .topics
        .entries
        .iter()
        .filter(|entry| entry.entry.author == author)
        .map(|entry| entry.entry.created_at)
        .collect();
    recent_topics.push(now);
    if exceeds_window(
        &recent_topics,
        TOPIC_RATE_WINDOW_MS,
        MAX_TOPICS_PER_WINDOW,
    ) {
        return Err(
            "too many topics created in the last hour; wait before creating another".to_string(),
        );
    }
    let is_owner = board.is_current_owner();
    let participant = participant_for(&board, author);
    if !is_owner && participant.is_none() {
        return Err("the active identity is not a member of this board".to_string());
    }
    let (section_snapshot, section_chain) = if let Some(section_id) = section {
        let section_data = board
            .board_state
            .sections
            .section(&section_id)
            .ok_or("the section does not exist")?;
        let chain = board.board_state.sections.chain(&section_id);
        if is_owner {
            let snapshot = SectionSnapshotV1 {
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
            (
                Some(AuthorizedSectionSnapshotV1::new(
                    snapshot,
                    board.owner_key(),
                    None,
                )),
                chain,
            )
        } else {
            // A member can start a topic in a section that is open to every
            // member. The index enforces the section roles; without an
            // owner-signed snapshot the topic contract cannot apply the
            // section-only policies, so those sections stay owner-only.
            if !section_data.allowed_roles.is_empty()
                || section_data.hidden
                || !section_data.images_allowed
                || section_data.auto_moderated_topics == Some(true)
            {
                return Err(
                    "only the board owner can create a topic in this section".to_string(),
                );
            }
            (None, chain)
        }
    } else {
        (None, Vec::new())
    };
    let topic_section = if section_snapshot.is_some() { section } else { None };
    let mut topic_id_bytes = [0u8; 32];
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut topic_id_bytes);
    OsRng.fill_bytes(&mut nonce);
    let topic_id = MessageId::from_bytes(topic_id_bytes);

    let auto_moderated_allowed = section
        .and_then(|id| board.board_state.sections.section(&id))
        .and_then(|s| s.auto_moderated_topics)
        .unwrap_or(board.board_state.configuration.configuration.auto_moderated_topics);
    let effective_auto_moderated = auto_moderated && auto_moderated_allowed;
    let effective_initial_pow = if effective_auto_moderated {
        initial_post_pow_bits.min(fora_core::board_state::identity_proof::MAX_POST_POW_BITS)
    } else {
        0
    };

    let required_creation_pow = required_topic_creation_pow(owner, section);
    let post_pow_nonce = if required_creation_pow > 0 {
        let (pow_nonce, _) = crate::util::pow_miner::mine_post_pow(
            crate::util::pow_miner::PostPowTarget {
                board_owner: owner,
                topic_id: topic_id_bytes,
                author,
                created_at: now,
                post_nonce: nonce,
                min_bits: required_creation_pow,
            },
            cancel,
            on_progress,
        )
        .await?;
        Some(pow_nonce)
    } else {
        None
    };

    let sealed_title = seal_text(&board, title)?;
    let sealed_body = seal_text(&board, body)?;
    let header = TopicHeaderV1 {
        topic_id: topic_id_bytes,
        author,
        author_key: board.self_sk.verifying_key(),
        section: topic_section,
        section_chain: if topic_section.is_some() {
            section_chain.clone()
        } else {
            Vec::new()
        },
        title: sealed_title.clone(),
        body: sealed_body.clone(),
        images,
        auto_moderated: effective_auto_moderated,
        created_at: now,
        nonce,
        initial_post_pow_bits: effective_initial_pow,
        post_pow_nonce,
    };
    let authorized_header = AuthorizedTopicHeaderV1::new(header.clone(), &board.self_sk);

    let mut authority_ids = HashSet::new();
    if !is_owner {
        authority_ids.insert(author);
    }
    let authority = authority_from_board(&board, is_owner, &authority_ids)?;

    let participants = participant
        .map(|participant| vec![participant])
        .unwrap_or_default();
    let state = TopicStateV1 {
        board_owner_keys: board.owner_verifying_keys(),
        header: Some(authorized_header),
        section: section_snapshot,
        authority,
        participants,
        trust: Vec::new(),
        posts: Default::default(),
        actions: Vec::new(),
        approvals: Vec::new(),
        generation: fora_topic_core::TopicGenerationV1::new(0),
        ..Default::default()
    };

    let params = TopicParamsV1::new(owner, topic_id_bytes, 0);
    state
        .verify(&params)
        .map_err(|error| format!("the new topic does not verify: {error}"))?;
    let key = topic_key_for(owner, topic_id, 0);

    let preview: String = body.chars().take(200).collect();
    let entry = TopicEntryV1 {
        topic_id,
        part: 0,
        protocol_version: fora_core::board_state::topics::TOPIC_PROTOCOL_VERSION,
        author,
        section,
        section_chain: section_chain.clone(),
        title: sealed_title,
        preview: seal_text(&board, &preview)?,
        header_hash: header.hash(),
        created_at: now,
        generation: 1,
    };
    let authorized_entry = AuthorizedTopicEntryV1::new(entry, &board.self_sk);
    let board_delta = ChatBoardStateV1Delta {
        topics: Some(TopicIndexDelta {
            entries: vec![authorized_entry],
            ..Default::default()
        }),
        ..Default::default()
    };

    Ok(PreparedTopic {
        params,
        key,
        state,
        topic_id,
        page,
        board_delta,
    })
}

enum PreparedReplyDelta {
    Head(Box<TopicDeltaV1>),
    Page(Box<TopicPageDeltaV1>),
}

struct PreparedReply {
    contract_id: ContractInstanceId,
    topic_id: MessageId,
    part: u32,
    section: Option<MessageId>,
    delta: PreparedReplyDelta,
    activity: Option<AuthorizedTopicActivityV1>,
}

async fn prepare_reply<F>(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
    content: TopicPostContentV1,
    images: Vec<fora_core::board_state::images::ImageRef>,
    cancel: std::rc::Rc<std::cell::Cell<bool>>,
    on_progress: F,
) -> Result<PreparedReply, String>
where
    F: FnMut(crate::util::pow_miner::PowProgress),
{
    let board = board_for_peek(owner)?;
    let conversation = conversation_for_peek(owner, topic_id, part)?;
    if !conversation.state.is_loaded() {
        return Err("the topic is still loading".to_string());
    }
    match &content {
        TopicPostContentV1::Text(text) if text.trim().is_empty() && images.is_empty() => {
            return Err("the reply is empty".to_string());
        }
        TopicPostContentV1::Poll(poll)
            if poll.title.trim().is_empty() || poll.options.len() < 2 =>
        {
            return Err("the poll is incomplete".to_string());
        }
        _ => {}
    }
    let mut now = system_time_ms(get_current_system_time());
    let loaded_head = topic_head_peek(owner, topic_id);
    // Ensure reply timestamp never predates the topic header or continuation
    // page header (anti-backdating check).
    if let Some(head_ts) = loaded_head
        .as_ref()
        .and_then(|h| h.header.as_ref().map(|hdr| hdr.header.created_at))
    {
        if now < head_ts {
            now = head_ts;
        }
    }
    if let Some(page_ts) = conversation
        .state
        .as_page()
        .and_then(|p| p.header.as_ref().map(|hdr| hdr.header.created_at))
    {
        if now < page_ts {
            now = page_ts;
        }
    }
    // Also ensure reply timestamp is >= latest SetPostPow action so we mine against
    // the exact active difficulty and never trip timestamp ordering.
    if let Some(head) = loaded_head.as_ref() {
        if let Some(latest_pow_ts) = head
            .actions
            .iter()
            .filter(|a| a.action.kind == TopicActionKind::SetPostPow)
            .map(|a| a.action.created_at)
            .max()
        {
            if now < latest_pow_ts {
                now = latest_pow_ts;
            }
        }
    }
    let author = MemberId::from(&board.self_sk.verifying_key());
    let mut nonce = [0u8; 16];
    OsRng.fill_bytes(&mut nonce);
    let required_pow = required_reply_pow(owner, topic_id, part);
    let post_pow_nonce = if required_pow > 0 {
        let (pow_nonce, _) = crate::util::pow_miner::mine_post_pow(
            crate::util::pow_miner::PostPowTarget {
                board_owner: owner,
                topic_id: *topic_id.as_bytes(),
                author,
                created_at: now,
                post_nonce: nonce,
                min_bits: required_pow,
            },
            cancel,
            on_progress,
        )
        .await?;
        Some(pow_nonce)
    } else {
        None
    };
    let post = fora_topic_core::TopicPostV1 {
        author,
        parent: None,
        content: encode_content(&board, &content)?,
        images,
        post_pow_nonce,
        created_at: now,
        nonce,
    };
    let authorized = fora_topic_core::AuthorizedTopicPostV1::new(post, &board.self_sk);
    let post_id = authorized.id();
    let mut participants = Vec::new();
    let existing_participant = conversation
        .state
        .participants()
        .iter()
        .find(|entry| entry.record.member_id == author);
    if existing_participant.is_none() {
        if author == board.current_owner_id() || author == MemberId::from(&owner) {
            // The owner is implicit and never appears in the participant list.
        } else if let Some(participant) = participant_for(&board, author) {
            participants.push(participant);
        } else {
            return Err("the active identity is not a member of this board".to_string());
        }
    } else if let Some(existing) = existing_participant {
        // If our existing participant record in this topic is a stale open-join
        // record that fails the topic's active source_configuration, replace it
        // with our upgraded credential using `joined_at = existing.joined_at - 1`
        // so `topic-core::merge_participant` deterministically adopts it.
        if let Some(src_cfg) = conversation.state.authority().source_configuration.as_ref() {
            let existing_m = &existing.record.certificate.member;
            let stale_existing = crate::util::open_join::is_self_open_join_member(existing_m)
                && existing_m.member.open_join.as_ref().is_some_and(|oj| {
                    oj.verify_open_join_admission(
                        &owner,
                        &author,
                        &src_cfg.configuration,
                        existing.record.certificate.grandfathered_proof.as_ref(),
                    )
                    .is_err()
                });
            if stale_existing {
                if let Some(mut upgraded) = participant_for(&board, author) {
                    upgraded.record.joined_at = existing.record.joined_at.saturating_sub(1);
                    participants.push(AuthorizedParticipantV1::new(
                        upgraded.record,
                        &board.self_sk,
                    ));
                }
            }
        }
    }
    // When a participant joins a topic/page for the first time (e.g. a
    // token-joined member whose role was created after the topic), bundle any
    // newer board authority (role definitions, root/proofs) in the same delta
    // so the reply verifies atomically without racing on-demand authority sync.
    // Always strip `source_configuration` if it would retroactively invalidate
    // an older open-join participant already stored in the topic.
    let bundled_authority = if !participants.is_empty() {
        let mut member_ids: HashSet<MemberId> = conversation
            .state
            .participants()
            .iter()
            .map(|p| p.record.member_id)
            .collect();
        member_ids.insert(author);
        authority_from_board(&board, board.is_current_owner(), &member_ids)
            .ok()
            .map(|mut generated| {
                moderation::sanitize_authority_for_existing_participants(
                    owner,
                    conversation.state.participants(),
                    &mut generated,
                );
                generated
            })
            .filter(|generated| {
                conversation.state.authority().merged_with(generated)
                    != *conversation.state.authority()
            })
    } else {
        None
    };
    let delta = match &conversation.state {
        TopicPartState::Head(_) => PreparedReplyDelta::Head(Box::new(TopicDeltaV1 {
            posts: vec![authorized],
            participants,
            authority: bundled_authority,
            ..Default::default()
        })),
        TopicPartState::Page(_) => PreparedReplyDelta::Page(Box::new(TopicPageDeltaV1 {
            posts: vec![authorized],
            participants,
            authority: bundled_authority,
            ..Default::default()
        })),
    };

    // Activity hint for the board list. If the board update fails the reply is
    // still valid; the next successful one refreshes the count.
    let contract_id = *conversation.key.id();
    let head_trusted = loaded_head
        .as_ref()
        .map(|head| head.is_trusted(author))
        .unwrap_or(false);
    let topic_indexed = board.board_state.topics.entry(&topic_id).is_some()
        || crate::components::app::section_contract::SECTION_BOARDS
            .peek()
            .values()
            .any(|b| b.params.owner == owner && b.contains_topic(&topic_id));
    let activity = topic_indexed.then(|| {
        let current = crate::components::app::activity_contract::latest_activity_for_peek(
            owner,
            &board.board_state.topics,
            &topic_id,
        );
        let value = TopicActivityV1 {
            topic_id,
            part,
            last_activity: now,
            last_post_id: Some(post_id),
            reply_count: current
                .as_ref()
                .map(|activity| activity.reply_count + 1)
                .unwrap_or(1),
            pending_approvals: {
                let current_pending = current
                    .as_ref()
                    .map(|activity| activity.pending_approvals)
                    .unwrap_or(0);
                let policy = conversation.state.authority().policy();
                if policy.approval_required
                    && !head_trusted
                    && !conversation.state.is_trusted(author)
                {
                    current_pending.saturating_add(1)
                } else {
                    current_pending
                }
            },
            generation: current
                .as_ref()
                .map(|activity| activity.generation.saturating_add(1))
                .unwrap_or(1),
        };
        AuthorizedTopicActivityV1 {
            signature: fora_core::util::sign_struct(&value, &board.self_sk),
            activity: value,
            signer: Some(author),
            signer_key: Some(board.self_sk.verifying_key()),
        }
    });

    Ok(PreparedReply {
        contract_id,
        topic_id,
        part,
        section: conversation.state.section_id(),
        delta,
        activity,
    })
}

fn participant_for(
    board: &BoardData,
    member_id: MemberId,
) -> Option<AuthorizedParticipantV1> {
    let shard_entry =
        crate::components::app::member_contract::find_member_entry(board.owner_vk, member_id);
    let self_entry = board
        .self_authorized_member
        .as_ref()
        .filter(|member| member.member.id() == member_id);
    let gf_proof_lookup =
        crate::components::app::member_contract::grandfathered_proof_for(board.owner_vk, member_id);
    let mut candidates = Vec::new();
    if let Some(m) = board
        .board_state
        .members
        .members
        .iter()
        .find(|member| member.member.id() == member_id)
    {
        candidates.push(m.clone());
    }
    if let Some(entry) = shard_entry.as_ref() {
        candidates.push(entry.member.clone());
    }
    if let Some(m) = self_entry {
        candidates.push(m.clone());
    }
    let member = crate::util::open_join::pick_best_member_record(
        board.owner_vk,
        &board.board_state.configuration.configuration,
        gf_proof_lookup.as_ref(),
        candidates,
    )?;
    let owner_id = MemberId::from(&board.owner_vk);
    let current_owner = board.current_owner_id();
    let mut chain: Vec<AuthorizedMember> = if let Some(entry) = &shard_entry {
        entry.invite_chain.clone()
    } else if self_entry.is_some() && !board.invite_chain.is_empty() {
        board.invite_chain.clone()
    } else {
        Vec::new()
    };
    if chain.is_empty() {
        let mut current = member.clone();
        let mut seen = std::collections::HashSet::new();
        for _ in 0..64 {
            let inviter = current.member.invited_by;
            if inviter == owner_id || inviter == current_owner {
                break;
            }
            // A token join is self-signed and carries its proof, not a member
            // ancestor chain.
            if current.member.join_proof.is_some() || inviter == current.member.id() {
                break;
            }
            if !seen.insert(inviter) {
                return None;
            }
            let parent = board
                .board_state
                .members
                .members
                .iter()
                .find(|candidate| candidate.member.id() == inviter)
                .cloned()
                .or_else(|| {
                    crate::components::app::member_contract::find_member_entry(
                        board.owner_vk,
                        inviter,
                    )
                    .map(|entry| entry.member)
                })?;
            chain.push(parent.clone());
            current = parent;
        }
    }
    let join_proof = member.member.join_proof.clone();
    let token = join_proof.as_ref().and_then(|proof| {
        board
            .board_state
            .invites
            .tokens
            .iter()
            .find(|token| token.token.id == proof.token_id)
            .cloned()
    });
    let board_config = member
        .member
        .open_join
        .is_some()
        .then(|| board.board_state.configuration.clone());
    let grandfathered_proof = if member.member.invited_by == member.member.id()
        && member.member.join_proof.is_none()
        && member.member.open_join.is_some()
    {
        crate::components::app::member_contract::grandfathered_proof_for(board.owner_vk, member_id)
    } else {
        None
    };
    let record = ParticipantRecordV1 {
        member_id,
        member_vk: member.member.member_vk.clone(),
        certificate: ParticipantCertificateV1 {
            member,
            chain,
            token,
            join_proof,
            board_config,
            grandfathered_proof,
        },
        joined_at: system_time_ms(get_current_system_time()),
    };
    Some(AuthorizedParticipantV1::new(record, &board.self_sk))
}

fn seal_text(board: &BoardData, text: &str) -> Result<SealedBytes, String> {
    if board.is_private() {
        let (secret, version) = board
            .get_secret()
            .ok_or("the board secret is not available")?;
        let (ciphertext, nonce) =
            encrypt_with_symmetric_key(secret, text.as_bytes(), version);
        Ok(SealedBytes::private(
            ciphertext,
            nonce,
            version,
            text.len() as u32,
        ))
    } else {
        Ok(SealedBytes::public(text.as_bytes().to_vec()))
    }
}

pub fn read_text(board: &BoardData, sealed: &SealedBytes) -> Option<String> {
    match sealed {
        SealedBytes::Public { value } => String::from_utf8(value.clone()).ok(),
        SealedBytes::Private {
            ciphertext,
            nonce,
            secret_version,
            ..
        } => {
            let secret = board.get_secret_for_version(*secret_version)?;
            decrypt_with_symmetric_key(secret, ciphertext, nonce, *secret_version)
                .ok()
                .and_then(|value| String::from_utf8(value).ok())
        }
    }
}

fn board_for(owner: KeySetId) -> Result<BoardData, String> {
    BOARDS
        .read()
        .map
        .get(&owner)
        .cloned()
        .ok_or_else(|| "the board is not loaded".to_string())
}

fn board_for_peek(owner: KeySetId) -> Result<BoardData, String> {
    BOARDS
        .peek()
        .map
        .get(&owner)
        .cloned()
        .ok_or_else(|| "the board is not loaded".to_string())
}

fn conversation_for(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> Result<TopicConversation, String> {
    let key = topic_key_for(owner, topic_id, part);
    TOPIC_CACHE
        .read()
        .get(key.id())
        .cloned()
        .ok_or_else(|| "the topic is not loaded".to_string())
}

fn conversation_for_peek(
    owner: KeySetId,
    topic_id: MessageId,
    part: u32,
) -> Result<TopicConversation, String> {
    let key = topic_key_for(owner, topic_id, part);
    TOPIC_CACHE
        .peek()
        .get(key.id())
        .cloned()
        .ok_or_else(|| "the topic is not loaded".to_string())
}

/// Verified `(section, page)` lookup from the board index and loaded section
/// pages. Never guesses `page == 0` when the topic lives on an unloaded page.
fn section_page_for_topic_peek(owner: KeySetId, topic_id: MessageId) -> Option<(MessageId, u32)> {
    let board = board_for_peek(owner).ok()?;
    if let Some(entry) = board.board_state.topics.entry(&topic_id) {
        return entry.entry.section.map(|section| (section, 0));
    }
    if let Some(section_board) = crate::components::app::section_contract::SECTION_BOARDS
        .peek()
        .values()
        .find(|board| board.params.owner == owner && board.contains_topic(&topic_id))
    {
        return Some((section_board.params.section, section_board.params.page));
    }
    None
}

fn section_hint_from_topic_cache(owner: KeySetId, topic_id: MessageId) -> Option<MessageId> {
    TOPIC_CACHE
        .peek()
        .values()
        .find(|conversation| {
            conversation.params.board_owner == owner
                && conversation.params.topic_id == *topic_id.as_bytes()
                && conversation.state.is_loaded()
        })
        .and_then(|conversation| conversation.state.section_id())
}

pub(super) fn section_for_topic_peek(
    owner: KeySetId,
    topic_id: MessageId,
) -> Option<(MessageId, u32)> {
    section_page_for_topic_peek(owner, topic_id)
        .or_else(|| section_hint_from_topic_cache(owner, topic_id).map(|section| (section, 0)))
}

/// Extra index pages load on demand, so the page that holds a topic may not
/// be in memory yet. The topic state knows its section; load that section's
/// pages and retry so entry updates never silently target `page == 0`.
async fn locate_section_page(
    owner: KeySetId,
    topic_id: MessageId,
    exact_page: bool,
) -> Result<(MessageId, u32), String> {
    if let Some(found) = section_page_for_topic_peek(owner, topic_id) {
        return Ok(found);
    }
    let section = section_hint_from_topic_cache(owner, topic_id);
    if let Some(section) = section {
        let _ = crate::components::app::section_contract::load_all_section_pages(owner, section)
            .await;
    }
    if let Some(found) = section_page_for_topic_peek(owner, topic_id) {
        return Ok(found);
    }
    if !exact_page {
        if let Some(section) = section {
            return Ok((section, 0));
        }
    }
    Err("the topic section page is not loaded".to_string())
}

async fn apply_topic_board_delta(
    owner: KeySetId,
    topic_id: MessageId,
    delta: ChatBoardStateV1Delta,
) -> Result<(), String> {
    let has_entries = delta
        .topics
        .as_ref()
        .is_some_and(|topics| !topics.entries.is_empty());
    let (section, page) = locate_section_page(owner, topic_id, has_entries).await?;
    // Section flags live on page 0 (the manifest) so compact extra pages
    // (`page > 0`) stay immutable once sealed and never need authority syncs.
    let target_page = if has_entries { page } else { 0 };
    crate::components::app::section_contract::apply_section_delta(owner, section, target_page, delta)
        .await
}

fn apply_board_delta(owner: KeySetId, delta: ChatBoardStateV1Delta) -> Result<(), String> {
    let activity_only = delta.is_activity_only();
    let mut apply_error = None;
    BOARDS.with_mut(|boards| {
        let Some(board) = boards.map.get_mut(&owner) else {
            apply_error = Some("the board is not loaded".to_string());
            return;
        };
        let parent = board.board_state.clone();
        if let Err(error) = board.board_state.apply_delta(
            &parent,
            &ChatBoardParametersV1 { owner },
            &Some(delta),
        ) {
            apply_error = Some(error);
        }
    });
    if let Some(error) = apply_error {
        return Err(error);
    }
    if activity_only {
        mark_needs_sync_later(owner, std::time::Duration::from_secs(10));
    } else {
        mark_needs_sync(owner);
    }
    Ok(())
}

async fn send_topic_delta_bytes(
    owner: KeySetId,
    contract_id: ContractInstanceId,
    key: ContractKey,
    next_state: TopicPartState,
    bytes: Vec<u8>,
) -> Result<(), String> {
    TOPIC_CACHE.with_mut(|topics| {
        if let Some(conversation) = topics.get_mut(&contract_id) {
            conversation.state = next_state;
            #[cfg(feature = "no-sync")]
            {
                conversation.synced = true;
            }
            #[cfg(not(feature = "no-sync"))]
            {
                conversation.synced = false;
            }
            conversation.last_used = system_time_ms(get_current_system_time());
        }
    });

    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, key, bytes);
        Ok(())
    }

    #[cfg(not(feature = "no-sync"))]
    {
    if let Some((tid, part)) = TOPIC_CACHE
        .peek()
        .get(&contract_id)
        .map(|c| (MessageId::from_bytes(c.params.topic_id), c.params.part))
    {
        crate::components::app::outbox::record_topic_sending(
            owner,
            tid,
            part,
            contract_id,
            bytes.clone(),
        );
    }
    let retry_key = key;
    let retry_bytes = bytes.clone();
    match send_contract_request(ContractRequest::Update {
        key,
        data: UpdateData::Delta(bytes.into()),
    })
    .await
    {
        Ok(()) => Ok(()),
        Err(error) => {
            let mut dropped_oldest = false;
            {
                let mut queue = PENDING_TOPIC_DELTAS
                    .lock()
                    .unwrap_or_else(|e| e.into_inner());
                if queue.len() >= MAX_PENDING_TOPIC_DELTAS {
                    queue.remove(0);
                    dropped_oldest = true;
                }
                queue.push(PendingTopicDelta {
                    owner,
                    key: retry_key,
                    bytes: retry_bytes,
                    attempts: 0,
                });
            }
            if dropped_oldest {
                crate::components::app::toasts::show_error(crate::i18n::t(
                    "Topic sync queue full; an older unsynced change was dropped.",
                ));
            }
            dioxus::logger::tracing::warn!(
                "topic delta could not be sent; queued for retry: {error}"
            );
            // The delta is already applied locally; the outbox will retry it.
            Ok(())
        }
    }
    }
}

async fn publish_topic_delta(
    contract_id: ContractInstanceId,
    mut delta: TopicDeltaV1,
) -> Result<(), String> {
    let (owner, key, next_state, bytes) = {
        let topics = TOPIC_CACHE.peek();
        let conversation = topics
            .get(&contract_id)
            .ok_or_else(|| "the topic is not loaded".to_string())?;
        let mut next_head = conversation
            .state
            .as_head()
            .ok_or_else(|| "expected topic head state for part 0 delta".to_string())?
            .clone();
        if next_head.board_owner_keys.is_none() && delta.board_owner_keys.is_none() {
            delta.board_owner_keys =
                crate::components::app::member_contract::owner_verifying_keys_for(
                    conversation.params.board_owner,
                );
        }
        next_head
            .apply_delta(&conversation.params, &delta)
            .map_err(|error| format!("apply topic delta: {error}"))?;
        let bytes = encode(&delta).map_err(|error| format!("encode topic delta: {error}"))?;
        (
            conversation.params.board_owner,
            conversation.key,
            TopicPartState::Head(Box::new(next_head)),
            bytes,
        )
    };
    send_topic_delta_bytes(owner, contract_id, key, next_state, bytes).await
}

async fn publish_topic_page_delta(
    contract_id: ContractInstanceId,
    mut delta: TopicPageDeltaV1,
) -> Result<(), String> {
    let (owner, key, next_state, bytes) = {
        let topics = TOPIC_CACHE.peek();
        let conversation = topics
            .get(&contract_id)
            .ok_or_else(|| "the topic page is not loaded".to_string())?;
        let mut next_page = conversation
            .state
            .as_page()
            .ok_or_else(|| "expected compact topic page state for part > 0 delta".to_string())?
            .clone();
        if next_page.board_owner_keys.is_none() && delta.board_owner_keys.is_none() {
            delta.board_owner_keys =
                crate::components::app::member_contract::owner_verifying_keys_for(
                    conversation.params.board_owner,
                );
        }
        next_page
            .apply_delta(&conversation.params, &delta)
            .map_err(|error| format!("apply topic page delta: {error}"))?;
        let bytes = encode(&delta).map_err(|error| format!("encode topic page delta: {error}"))?;
        (
            conversation.params.board_owner,
            conversation.key,
            TopicPartState::Page(Box::new(next_page)),
            bytes,
        )
    };
    send_topic_delta_bytes(owner, contract_id, key, next_state, bytes).await
}

async fn publish_part_action(
    conversation: &TopicConversation,
    action: fora_topic_core::AuthorizedTopicActionV1,
) -> Result<(), String> {
    publish_part_action_with_authority(conversation, action, None).await
}

async fn publish_part_action_with_authority(
    conversation: &TopicConversation,
    action: fora_topic_core::AuthorizedTopicActionV1,
    authority: Option<TopicAuthorityV1>,
) -> Result<(), String> {
    match &conversation.state {
        TopicPartState::Head(_) => {
            publish_topic_delta(
                *conversation.key.id(),
                TopicDeltaV1 {
                    authority,
                    actions: vec![action],
                    ..Default::default()
                },
            )
            .await
        }
        TopicPartState::Page(page) => {
            let delta = if page.is_sealed() {
                TopicPageDeltaV1 {
                    authority,
                    post_seal_actions: vec![action],
                    ..Default::default()
                }
            } else {
                TopicPageDeltaV1 {
                    authority,
                    actions: vec![action],
                    ..Default::default()
                }
            };
            publish_topic_page_delta(*conversation.key.id(), delta).await
        }
    }
}

async fn publish_part_authority(
    conversation: &TopicConversation,
    authority: TopicAuthorityV1,
) -> Result<(), String> {
    match &conversation.state {
        TopicPartState::Head(_) => {
            publish_topic_delta(
                *conversation.key.id(),
                TopicDeltaV1 {
                    authority: Some(authority),
                    ..Default::default()
                },
            )
            .await
        }
        TopicPartState::Page(_) => {
            publish_topic_page_delta(
                *conversation.key.id(),
                TopicPageDeltaV1 {
                    authority: Some(authority),
                    ..Default::default()
                },
            )
            .await
        }
    }
}

#[cfg(not(feature = "no-sync"))]
const MAX_PENDING_TOPIC_DELTAS: usize = 64;

struct PendingTopicDelta {
    owner: KeySetId,
    key: ContractKey,
    bytes: Vec<u8>,
    attempts: u8,
}

static PENDING_TOPIC_DELTAS: Mutex<Vec<PendingTopicDelta>> = Mutex::new(Vec::new());
static RETRY_RUNNING: AtomicBool = AtomicBool::new(false);

/// Drop any queued topic deltas belonging to a board removed from this device.
pub fn discard_pending_deltas_for_board(owner: KeySetId) {
    crate::components::app::outbox::discard_for_board(owner);
    PENDING_TOPIC_DELTAS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .retain(|item| item.owner != owner);
}

/// Retry topic deltas that could not be sent. Applying the same delta again is
/// idempotent: posts, actions and approvals are keyed by id or generation.
pub async fn retry_pending_topic_deltas() {
    if RETRY_RUNNING.swap(true, Ordering::SeqCst) {
        return;
    }
    struct RetryRunningGuard;
    impl Drop for RetryRunningGuard {
        fn drop(&mut self) {
            RETRY_RUNNING.store(false, Ordering::SeqCst);
        }
    }
    let _guard = RetryRunningGuard;
    let pending = {
        let mut queue = PENDING_TOPIC_DELTAS
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        std::mem::take(&mut *queue)
    };
    let mut keep = Vec::new();
    let mut dropped_any = false;
    for mut item in pending {
        let result = send_contract_request(ContractRequest::Update {
            key: item.key,
            data: UpdateData::Delta(item.bytes.clone().into()),
        })
        .await;
        match result {
            Ok(()) => {
                dioxus::logger::tracing::info!("retried a queued topic delta");
            }
            Err(error) => {
                item.attempts += 1;
                if item.attempts < 5 {
                    keep.push(item);
                } else {
                    dropped_any = true;
                    dioxus::logger::tracing::warn!(
                        "dropping a topic delta after 5 failed attempts: {error}"
                    );
                }
            }
        }
    }
    if dropped_any {
        crate::components::app::toasts::show_error(crate::i18n::t(
            "Some topic changes could not be synced after multiple attempts.",
        ));
    }
    PENDING_TOPIC_DELTAS
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .extend(keep);
}

/// Start the periodic retry loop once per page.
pub fn start_topic_outbox() {
    static STARTED: AtomicBool = AtomicBool::new(false);
    if STARTED.swap(true, Ordering::SeqCst) {
        return;
    }
    crate::util::safe_spawn_local(async move {
        loop {
            crate::util::sleep(std::time::Duration::from_secs(20)).await;
            retry_pending_topic_deltas().await;
            crate::components::app::outbox::retry_due_outbox(false).await;
        }
    });
}

/// Wait for a newly PUT topic contract to be confirmed by `PutResponse` (or an
/// incoming state response).
async fn wait_topic_synced(contract_id: ContractInstanceId) -> Result<(), String> {
    #[cfg(feature = "no-sync")]
    {
        TOPIC_CACHE.with_mut(|topics| {
            if let Some(conversation) = topics.get_mut(&contract_id) {
                conversation.synced = true;
            }
        });
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        // Topic contracts carry a ~1.4 MiB WASM payload and can take 45-60s+ to
        // PUT on high-latency or VPN-routed Freenet nodes; wait up to 120s so we
        // don't drop a topic just before PutResponse arrives.
        for _ in 0..600 {
            if TOPIC_CACHE
                .peek()
                .get(&contract_id)
                .map(|conversation| conversation.synced)
                .unwrap_or(false)
            {
                return Ok(());
            }
            crate::util::sleep(std::time::Duration::from_millis(200)).await;
        }
        Err("the node did not confirm the topic contract".to_string())
    }
}

fn mark_synced(key: &ContractKey) {
    TOPIC_CACHE.with_mut(|topics| {
        if let Some(conversation) = topics.get_mut(key.id()) {
            conversation.synced = true;
        }
    });
    TOPIC_LAST_FETCH
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(key.id());
}

fn apply_topic_update_notification(
    id: &ContractInstanceId,
    update: UpdateData<'_>,
) -> bool {
    let Some((params, mut next_state)) = TOPIC_CACHE
        .peek()
        .get(id)
        .map(|conv| (conv.params.clone(), conv.state.clone()))
    else {
        return true;
    };

    let applied: Result<(), String> = match (&mut next_state, update) {
        (TopicPartState::Head(head), UpdateData::State(bytes)) => {
            if bytes.as_ref().is_empty() {
                Err("empty state update".to_string())
            } else {
                decode_state(bytes.as_ref()).and_then(|incoming| {
                    if head.header.is_none() {
                        incoming.verify(&params)?;
                        **head = incoming;
                        Ok(())
                    } else {
                        head.merge(&params, &incoming)
                    }
                })
            }
        }
        (TopicPartState::Head(head), UpdateData::Delta(bytes)) => {
            if bytes.as_ref().is_empty() {
                Err("empty delta update".to_string())
            } else {
                decode_delta(bytes.as_ref()).and_then(|delta| head.apply_delta(&params, &delta))
            }
        }
        (TopicPartState::Head(head), UpdateData::StateAndDelta { state, delta }) => {
            let mut ok = Ok(());
            if !state.as_ref().is_empty() {
                ok = decode_state(state.as_ref()).and_then(|incoming| {
                    if head.header.is_none() {
                        incoming.verify(&params)?;
                        **head = incoming;
                        Ok(())
                    } else {
                        head.merge(&params, &incoming)
                    }
                });
            }
            if ok.is_ok() && !delta.as_ref().is_empty() {
                ok = decode_delta(delta.as_ref()).and_then(|d| head.apply_delta(&params, &d));
            }
            ok
        }
        (TopicPartState::Page(page), UpdateData::State(bytes)) => {
            if bytes.as_ref().is_empty() {
                Err("empty page state update".to_string())
            } else {
                decode_page_state(bytes.as_ref()).and_then(|incoming| {
                    if page.header.is_none() {
                        incoming.verify(&params)?;
                        **page = incoming;
                        Ok(())
                    } else {
                        page.merge(&params, &incoming)
                    }
                })
            }
        }
        (TopicPartState::Page(page), UpdateData::Delta(bytes)) => {
            if bytes.as_ref().is_empty() {
                Err("empty page delta update".to_string())
            } else {
                decode_page_delta(bytes.as_ref())
                    .and_then(|delta| page.apply_delta(&params, &delta))
            }
        }
        (TopicPartState::Page(page), UpdateData::StateAndDelta { state, delta }) => {
            let mut ok = Ok(());
            if !state.as_ref().is_empty() {
                ok = decode_page_state(state.as_ref()).and_then(|incoming| {
                    if page.header.is_none() {
                        incoming.verify(&params)?;
                        **page = incoming;
                        Ok(())
                    } else {
                        page.merge(&params, &incoming)
                    }
                });
            }
            if ok.is_ok() && !delta.as_ref().is_empty() {
                ok = decode_page_delta(delta.as_ref()).and_then(|d| page.apply_delta(&params, &d));
            }
            ok
        }
        _ => Err("unsupported UpdateData variant for topic contract".to_string()),
    };

    match applied {
        Ok(()) => {
            TOPIC_CACHE.with_mut(|topics| {
                if let Some(conversation) = topics.get_mut(id) {
                    conversation.state = next_state;
                    conversation.synced = true;
                    conversation.last_used = system_time_ms(get_current_system_time());
                }
            });
            true
        }
        Err(err) => {
            dioxus::logger::tracing::debug!(
                "Topic UpdateNotification decode/apply failed for {id}, falling back to GET: {err}"
            );
            false
        }
    }
}

/// Route a contract response that belongs to a topic contract.
pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let part = {
                let topics = TOPIC_CACHE.peek();
                match topics.get(key.id()) {
                    Some(conversation) => conversation.params.part,
                    None => return Ok(()),
                }
            };
            if state.as_ref().is_empty() {
                TOPIC_LAST_FETCH
                    .lock()
                    .unwrap_or_else(|e| e.into_inner())
                    .remove(key.id());
                return Ok(());
            }
            let decoded = if part == 0 {
                let head = decode_state(state.as_ref())
                    .map_err(|error| format!("decode topic state: {error}"))?;
                TopicPartState::Head(Box::new(head))
            } else {
                let page = decode_page_state(state.as_ref())
                    .map_err(|error| format!("decode topic page state: {error}"))?;
                TopicPartState::Page(Box::new(page))
            };
            let mut rejected: Option<String> = None;
            TOPIC_CACHE.with_mut(|topics| {
                if let Some(conversation) = topics.get_mut(key.id()) {
                    let params = conversation.params.clone();
                    let accepted = match (&mut conversation.state, decoded) {
                        (TopicPartState::Head(existing), TopicPartState::Head(incoming)) => {
                            if existing.header.is_none() {
                                match incoming.verify(&params) {
                                    Ok(()) => {
                                        *existing = incoming;
                                        true
                                    }
                                    Err(err) => {
                                        rejected = Some(format!(
                                            "topic head GetResponse failed verification: {err}"
                                        ));
                                        false
                                    }
                                }
                            } else if let Err(err) = existing.merge(&params, &incoming) {
                                match incoming.verify(&params) {
                                    Ok(()) => {
                                        dioxus::logger::tracing::warn!(
                                            "topic head GetResponse merge failed ({err}); replacing with verified network state"
                                        );
                                        *existing = incoming;
                                        true
                                    }
                                    Err(verify_err) => {
                                        rejected = Some(format!(
                                            "topic head GetResponse merge failed ({err}) and incoming state failed verification ({verify_err})"
                                        ));
                                        false
                                    }
                                }
                            } else {
                                true
                            }
                        }
                        (TopicPartState::Page(existing), TopicPartState::Page(incoming)) => {
                            if existing.header.is_none() {
                                match incoming.verify(&params) {
                                    Ok(()) => {
                                        *existing = incoming;
                                        true
                                    }
                                    Err(err) => {
                                        rejected = Some(format!(
                                            "topic page GetResponse failed verification: {err}"
                                        ));
                                        false
                                    }
                                }
                            } else if let Err(err) = existing.merge(&params, &incoming) {
                                match incoming.verify(&params) {
                                    Ok(()) => {
                                        dioxus::logger::tracing::warn!(
                                            "topic page GetResponse merge failed ({err}); replacing with verified network state"
                                        );
                                        *existing = incoming;
                                        true
                                    }
                                    Err(verify_err) => {
                                        rejected = Some(format!(
                                            "topic page GetResponse merge failed ({err}) and incoming state failed verification ({verify_err})"
                                        ));
                                        false
                                    }
                                }
                            } else {
                                true
                            }
                        }
                        (existing, incoming) => {
                            let verify_res = match &incoming {
                                TopicPartState::Head(h) => h.verify(&params),
                                TopicPartState::Page(p) => p.verify(&params),
                            };
                            match verify_res {
                                Ok(()) => {
                                    *existing = incoming;
                                    true
                                }
                                Err(err) => {
                                    rejected = Some(format!(
                                        "topic GetResponse failed verification: {err}"
                                    ));
                                    false
                                }
                            }
                        }
                    };
                    if accepted {
                        conversation.synced = true;
                        conversation.last_used = system_time_ms(get_current_system_time());
                    }
                }
            });
            TOPIC_NOT_FOUND.write().remove(key.id());
            TOPIC_LAST_FETCH
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(key.id());
            if let Some(err) = rejected {
                dioxus::logger::tracing::warn!("{err}");
                return Err(err);
            }
        }
        ContractResponse::PutResponse { key } => {
            TOPIC_NOT_FOUND.write().remove(key.id());
            mark_synced(&key);
            crate::components::app::outbox::mark_confirmed(*key.id());
            if let Err(err) = send_contract_request(ContractRequest::Subscribe {
                key: *key.id(),
                summary: None,
            })
            .await
            {
                dioxus::logger::tracing::warn!(
                    "Failed to subscribe to topic {} after PutResponse: {err}",
                    key.id()
                );
            }
        }
        ContractResponse::UpdateResponse { key, .. } => {
            TOPIC_NOT_FOUND.write().remove(key.id());
            mark_synced(&key);
            crate::components::app::outbox::mark_confirmed(*key.id());
        }
        ContractResponse::UpdateNotification { key, update } => {
            TOPIC_NOT_FOUND.write().remove(key.id());
            if is_known_topic(key.id()) && !apply_topic_update_notification(key.id(), update) {
                fetch_topic(*key.id()).await?;
            }
        }
        ContractResponse::SubscribeResponse { key, subscribed } => {
            let needs_fetch = subscribed
                && TOPIC_CACHE
                    .peek()
                    .get(key.id())
                    .is_some_and(|conv| !conv.synced);
            if needs_fetch {
                fetch_topic(*key.id()).await?;
            }
        }
        ContractResponse::NotFound { instance_id } => {
            dioxus::logger::tracing::debug!(
                "Topic contract not found on network: {instance_id}"
            );
            TOPIC_NOT_FOUND.write().insert(instance_id);
            let probe_params = TOPIC_CACHE
                .peek()
                .get(&instance_id)
                .map(|conv| conv.params.clone());
            if let Some(params) = probe_params {
                crate::components::app::contract_migration::maybe_start_child_probe(
                    crate::components::app::contract_migration::ContractKind::Topic,
                    params.board_owner,
                    instance_id,
                    to_cbor_vec(&params),
                )
                .await;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Handle a node-level `HostError` / `ClientError` string mentioning a known
/// topic contract ID. If the local node lost cached contract parameters/code
/// (`missing contract parameters` / `not found`) while we hold an unsynced
/// loaded state, automatically re-PUT the topic contract so the user's reply
/// sticks; otherwise surface a clear error toast instead of swallowing it.
pub fn handle_contract_error(err_str: &str) -> bool {
    let matched = TOPIC_CACHE
        .peek()
        .iter()
        .find(|(id, _)| err_str.contains(&id.to_string()))
        .map(|(id, conv)| {
            (
                *id,
                conv.params.clone(),
                conv.state.clone(),
                conv.synced,
            )
        });
    let Some((contract_id, params, state, synced)) = matched else {
        return false;
    };
    let lower = err_str.to_ascii_lowercase();
    let missing_params = lower.contains("missing contract parameters")
        || lower.contains("not found")
        || lower.contains("contract not cached");
    if missing_params && !synced && state.is_loaded() {
        dioxus::logger::tracing::warn!(
            "Topic contract {} failed update with missing params/cache; re-PUTting loaded state",
            contract_id
        );
        crate::util::safe_spawn_local(async move {
            #[cfg(feature = "no-sync")]
            let _ = (&params, &state);
            #[cfg(not(feature = "no-sync"))]
            if let Ok(code) = load_contract_code(WasmAsset::TopicContract).await {
                let state_bytes = match &state {
                    TopicPartState::Head(head) => to_cbor_vec(head.as_ref()),
                    TopicPartState::Page(page) => to_cbor_vec(page.as_ref()),
                };
                let contract = ContractContainer::from(ContractWasmAPIVersion::V1(
                    WrappedContract::new(code, Parameters::from(to_cbor_vec(&params))),
                ));
                let _ = send_contract_request(ContractRequest::Put {
                    contract,
                    state: WrappedState::new(state_bytes),
                    related_contracts: Default::default(),
                    subscribe: true,
                    blocking_subscribe: false,
                })
                .await;
            }
        });
        return true;
    }
    if !synced {
        let short = err_str.chars().take(240).collect::<String>();
        crate::components::app::outbox::mark_failed(contract_id, short.clone());
        crate::components::app::toasts::show_error(crate::i18n::tf(
            "Topic update rejected by node: {error}",
            &[("error", &short)],
        ));
    }
    true
}

async fn send_contract_request(request: ContractRequest<'static>) -> Result<(), String> {
    #[cfg(feature = "no-sync")]
    {
        let _ = request;
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let client_request = ClientRequest::ContractOp(request);
        crate::components::app::send_client_request(client_request)
            .await
            .map_err(|error| format!("send topic contract request: {error}"))
    }
}

#[cfg(test)]
mod last_post_tests {
    use super::resolve_topic_last_post;
    use fora_core::board_state::member::MemberId;
    use fora_core::board_state::message::MessageId;
    use fora_core::board_state::topics::{AuthorizedTopicActivityV1, TopicActivityV1};
    use fora_core::crypto::{ForaSigningKey, SignatureSet};
    use fora_core::util::sign_struct;

    fn test_member(seed: u8) -> (ForaSigningKey, MemberId) {
        let sk = ForaSigningKey::from_bytes(&[seed; 32]);
        let id = sk.member_id();
        (sk, id)
    }

    fn make_activity(
        topic_id: MessageId,
        last_activity: i64,
        last_post_id: Option<MessageId>,
        reply_count: u32,
        signer_sk: &ForaSigningKey,
    ) -> AuthorizedTopicActivityV1 {
        let value = TopicActivityV1 {
            topic_id,
            part: 0,
            last_activity,
            last_post_id,
            reply_count,
            pending_approvals: 0,
            generation: 1,
        };
        let sig: SignatureSet = sign_struct(&value, signer_sk);
        AuthorizedTopicActivityV1 {
            activity: value,
            signer: Some(signer_sk.member_id()),
            signer_key: Some(signer_sk.verifying_key()),
            signature: sig,
        }
    }

    #[test]
    fn falls_back_to_op_when_no_replies_and_no_cache() {
        let (_, op) = test_member(1);
        let (author, ts, post_id, has_replies) = resolve_topic_last_post(op, 1_000, None, None);
        assert_eq!(author, op);
        assert_eq!(ts, 1_000);
        assert_eq!(post_id, None);
        assert!(!has_replies);
    }

    #[test]
    fn uses_activity_signer_without_opening_topic() {
        let (_, op) = test_member(1);
        let (replier_sk, replier) = test_member(2);
        let tid = MessageId::from_bytes([10; 32]);
        let pid = MessageId::from_bytes([11; 32]);
        let act = make_activity(tid, 2_500, Some(pid), 3, &replier_sk);

        let (author, ts, post_id, has_replies) =
            resolve_topic_last_post(op, 1_000, Some(&act), None);
        assert_eq!(author, replier);
        assert_eq!(ts, 2_500);
        assert_eq!(post_id, Some(pid));
        assert!(has_replies);
    }

    #[test]
    fn cached_reply_overrides_moderator_approval_signer() {
        let (_, op) = test_member(1);
        let (_, replier) = test_member(2);
        let (mod_sk, _mod_id) = test_member(3);
        let tid = MessageId::from_bytes([20; 32]);
        let pid = MessageId::from_bytes([21; 32]);
        // Moderator approved post `pid`, so `activity.signer` is the moderator
        let act = make_activity(tid, 3_000, Some(pid), 1, &mod_sk);

        let (author, ts, post_id, has_replies) =
            resolve_topic_last_post(op, 1_000, Some(&act), Some((replier, 3_000, pid)));
        assert_eq!(author, replier);
        assert_eq!(ts, 3_000);
        assert_eq!(post_id, Some(pid));
        assert!(has_replies);
    }

    #[test]
    fn newer_cached_reply_wins_over_stale_activity() {
        let (_, op) = test_member(1);
        let (older_sk, _) = test_member(2);
        let (_, newer_replier) = test_member(4);
        let tid = MessageId::from_bytes([30; 32]);
        let pid_old = MessageId::from_bytes([31; 32]);
        let pid_new = MessageId::from_bytes([32; 32]);
        let act = make_activity(tid, 2_000, Some(pid_old), 1, &older_sk);

        let (author, ts, post_id, has_replies) =
            resolve_topic_last_post(op, 1_000, Some(&act), Some((newer_replier, 4_000, pid_new)));
        assert_eq!(author, newer_replier);
        assert_eq!(ts, 4_000);
        assert_eq!(post_id, Some(pid_new));
        assert!(has_replies);
    }
}
