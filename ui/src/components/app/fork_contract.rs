//! Client synchronization and actions for the isolated Community Fork contract
//! (`fora-fork-contract`).
//!
//! Each forked public forum has one deterministic `ForkContract` keyed by
//! `ForkParametersV1 { fork_owner }`. The genesis payload is strictly
//! write-once (immutable), guaranteeing the `Fork of [Origin]` provenance badge
//! cannot be altered or removed once published.

#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use crate::components::app::{mark_needs_sync, section_contract, topic_contract, BOARDS};
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::to_cbor_vec;
#[cfg(not(feature = "no-sync"))]
use dioxus::logger::tracing::{debug, warn};
use dioxus::prelude::*;
use fora_core::board_state::configuration::AuthorizedConfigurationV1;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::{PrivacyMode, SealedBytes};
use fora_core::board_state::ChatBoardParametersV1;
use fora_core::board_state::ChatBoardStateV1Delta;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use fora_fork_core::{
    ArchivedPostV1, AuthorizedForkGenesisV1, ForkDeltaV1, ForkGenesisV1, ForkMemberClaimV1,
    ForkOverlayKind, ForkParametersV1, ForkPostOverlayV1, ForkStateV1, ForkTopicContinuationV1,
    InheritedMemberV1, InheritedSectionV1, InheritedTopicSnapshotV1, SigningKeySet,
    HYBRID_DEFAULT, MAX_ARCHIVED_REPLIES_PER_TOPIC, MAX_ARCHIVED_TOPICS, MAX_FORK_STATE_BYTES,
    MAX_INHERITED_MEMBERS, MAX_INHERITED_SECTIONS, MAX_NICKNAME_BYTES, MAX_REPLY_TEXT_BYTES,
    MAX_SECTION_DESC_BYTES, MAX_SECTION_NAME_BYTES, MAX_TOPIC_BODY_BYTES, MAX_TOPIC_TITLE_BYTES,
};
use freenet_scaffold::ComposableState;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractWasmAPIVersion, WrappedContract, WrappedState,
};
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey, Parameters, UpdateData};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

/// Loaded fork manifest states keyed by the forked board's founding `KeySetId`.
pub static FORK_STATES: GlobalSignal<HashMap<KeySetId, ForkStateV1>> = Global::new(HashMap::new);

/// Origin board currently open in the Community Fork creation modal.
pub static FORK_MODAL_ORIGIN: GlobalSignal<Option<KeySetId>> = Global::new(|| None);

/// Optional healthy Time Machine snapshot backing the active Community Fork modal.
pub static FORK_MODAL_SNAPSHOT: GlobalSignal<
    Option<crate::components::app::time_machine::BoardTimeMachineSnapshotV1>,
> = Global::new(|| None);

/// Map from `ForkContract` instance ID back to its `fork_owner` (`KeySetId`)
/// so `response_handler.rs` can route incoming responses in O(1).
static INSTANCE_TO_OWNER: LazyLock<Mutex<HashMap<ContractInstanceId, KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

/// Tracks boards whose fork contract has already been probed in this session
/// (cleared on disconnect).
static PROBED_BOARDS: LazyLock<Mutex<HashSet<KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Tracks boards whose fork contract is actively subscribed.
static SUBSCRIBED_BOARDS: LazyLock<Mutex<HashSet<KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn open_fork_modal(origin_vk: KeySetId) {
    *FORK_MODAL_SNAPSHOT.write() = None;
    *FORK_MODAL_ORIGIN.write() = Some(origin_vk);
}

pub fn open_fork_modal_from_snapshot(
    origin_vk: KeySetId,
    snapshot: crate::components::app::time_machine::BoardTimeMachineSnapshotV1,
) {
    *FORK_MODAL_SNAPSHOT.write() = Some(snapshot);
    *FORK_MODAL_ORIGIN.write() = Some(origin_vk);
}

pub fn close_fork_modal() {
    *FORK_MODAL_SNAPSHOT.write() = None;
    *FORK_MODAL_ORIGIN.write() = None;
}

pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut p) = PROBED_BOARDS.lock() {
        p.clear();
    }
    if let Ok(mut s) = SUBSCRIBED_BOARDS.lock() {
        s.clear();
    }
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn truncate_utf8(s: &str, max_bytes: usize) -> String {
    if s.len() <= max_bytes {
        return s.to_string();
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    s[..end].to_string()
}

pub fn fork_params_for(board_vk: KeySetId) -> ForkParametersV1 {
    ForkParametersV1::new(board_vk.to_bytes())
}

pub fn fork_key_for(board_vk: KeySetId) -> ContractKey {
    let params = fork_params_for(board_vk);
    let encoded = Parameters::from(to_cbor_vec(&params));
    let key = contract_key_for(WasmAsset::ForkContract, encoded);
    if let Ok(mut map) = INSTANCE_TO_OWNER.lock() {
        map.insert(*key.id(), board_vk);
    }
    key
}

fn owner_for_instance(instance_id: &ContractInstanceId) -> Option<KeySetId> {
    INSTANCE_TO_OWNER
        .lock()
        .ok()
        .and_then(|map| map.get(instance_id).copied())
}

pub fn is_fork_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    owner_for_instance(&id).is_some()
}

/// Read the cached `ForkStateV1` reactively for `board_vk`.
pub fn fork_state_for(board_vk: &KeySetId) -> Option<ForkStateV1> {
    FORK_STATES.read().get(board_vk).cloned()
}

/// Non-reactive peek of `ForkStateV1`.
pub fn fork_state_peek(board_vk: &KeySetId) -> Option<ForkStateV1> {
    FORK_STATES.peek().get(board_vk).cloned()
}

/// Lazily probe and subscribe to the `ForkContract` for `board_vk` if not yet probed.
pub fn ensure_fork_loaded(board_vk: KeySetId) {
    let key = fork_key_for(board_vk);
    #[cfg(feature = "no-sync")]
    {
        let _ = key;
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if let Ok(mut probed) = PROBED_BOARDS.lock() {
            if !probed.insert(board_vk) {
                return;
            }
        }
        crate::util::safe_spawn_local(async move {
            let req = ClientRequest::ContractOp(ContractRequest::Get {
                key: *key.id(),
                return_contract_code: false,
                subscribe: true,
                blocking_subscribe: false,
            });
            if let Err(err) = send_client_request(req).await {
                debug!("Fork contract GET failed for {:?}: {err}", board_vk);
                if let Ok(mut probed) = PROBED_BOARDS.lock() {
                    probed.remove(&board_vk);
                }
            }
        });
    }
}

fn merge_incoming_state(board_vk: KeySetId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_FORK_STATE_BYTES {
        return;
    }
    let Ok(incoming) = fora_core::cbor_de::decode_slice::<ForkStateV1>(raw) else {
        return;
    };
    let params = fork_params_for(board_vk);
    if incoming.verify(&params).is_err() {
        return;
    }
    if incoming.genesis.is_none() {
        return;
    }
    FORK_STATES.with_mut(|map| {
        let entry = map.entry(board_vk).or_default();
        let _ = entry.merge_state(&params, &incoming);
    });
}

fn merge_incoming_delta(board_vk: KeySetId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_FORK_STATE_BYTES {
        return;
    }
    let Ok(delta) = fora_core::cbor_de::decode_slice::<ForkDeltaV1>(raw) else {
        return;
    };
    let params = fork_params_for(board_vk);
    FORK_STATES.with_mut(|map| {
        let entry = map.entry(board_vk).or_default();
        let _ = entry.apply_delta(&params, &delta);
    });
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            if let Some(owner) = owner_for_instance(key.id()) {
                merge_incoming_state(owner, state.as_ref());
                if let Ok(mut subs) = SUBSCRIBED_BOARDS.lock() {
                    subs.insert(owner);
                }
            }
        }
        ContractResponse::UpdateNotification { key, update } => {
            if let Some(owner) = owner_for_instance(key.id()) {
                match update {
                    UpdateData::State(bytes) => merge_incoming_state(owner, bytes.as_ref()),
                    UpdateData::Delta(bytes) => merge_incoming_delta(owner, bytes.as_ref()),
                    UpdateData::StateAndDelta { state, delta } => {
                        merge_incoming_state(owner, state.as_ref());
                        merge_incoming_delta(owner, delta.as_ref());
                    }
                    _ => {}
                }
            }
        }
        ContractResponse::SubscribeResponse { key, subscribed } => {
            if subscribed {
                if let Some(owner) = owner_for_instance(key.id()) {
                    if let Ok(mut subs) = SUBSCRIBED_BOARDS.lock() {
                        subs.insert(owner);
                    }
                }
            }
        }
        ContractResponse::PutResponse { key } | ContractResponse::UpdateResponse { key, .. } => {
            if let Some(owner) = owner_for_instance(key.id()) {
                if let Ok(mut subs) = SUBSCRIBED_BOARDS.lock() {
                    subs.insert(owner);
                }
            }
        }
        ContractResponse::NotFound { .. } => {}
        _ => {}
    }
    Ok(())
}

/// Detect whether the fork's current owner is using the exact same display name
/// (case-insensitive) as the original forum's founder while having a DIFFERENT
/// cryptographic identity key.
pub fn is_impersonating_origin_owner(
    fork_state: &ForkStateV1,
    fork_board: &crate::board_data::BoardData,
) -> bool {
    let Some(auth_gen) = &fork_state.genesis else {
        return false;
    };
    let origin_name = auth_gen.genesis.origin_owner_name.trim().to_lowercase();
    if origin_name.is_empty() {
        return false;
    }
    let fork_owner_id = fork_board.owner_id();
    if *fork_owner_id.as_bytes() == auth_gen.genesis.origin_owner_id {
        return false;
    }
    let fork_owner_name = fork_board
        .board_state
        .member_info
        .member_info
        .iter()
        .find(|mi| mi.member_info.member_id == fork_owner_id)
        .and_then(|mi| mi.member_info.preferred_nickname.as_public_bytes())
        .map(|b| String::from_utf8_lossy(b).trim().to_lowercase())
        .unwrap_or_default();
    !fork_owner_name.is_empty() && fork_owner_name == origin_name
}

/// Find a local wallet identity matching an inherited pre-fork member of `fork_state`
/// that has NOT yet claimed its continuity on this fork.
pub fn unclaimed_matching_wallet_profile(
    fork_state: &ForkStateV1,
) -> Option<(crate::board_data::IdentityProfile, InheritedMemberV1)> {
    let genesis = &fork_state.genesis.as_ref()?.genesis;
    let profiles = BOARDS.read().profiles.clone();
    for prof in profiles {
        let mid = *MemberId::from(&prof.signing_key.verifying_key()).as_bytes();
        if fork_state.has_claimed(&mid) {
            continue;
        }
        if let Some(inherited) = genesis
            .inherited_members
            .iter()
            .find(|m| m.member_id == mid)
        {
            return Some((prof, inherited.clone()));
        }
    }
    None
}

fn signing_key_set_from_fora_key(sk: &ForaSigningKey) -> Result<SigningKeySet, String> {
    SigningKeySet::from_seed(sk.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("Failed to derive fork signing key: {e:?}"))
}

#[cfg(not(feature = "no-sync"))]
async fn put_fork_state(board_vk: KeySetId, state: &ForkStateV1) -> Result<(), String> {
    let params = fork_params_for(board_vk);
    let params_raw = Parameters::from(to_cbor_vec(&params));
    let code = load_contract_code(WasmAsset::ForkContract).await?;
    let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
        code,
        params_raw,
    )));
    let wrapped = WrappedState::new(to_cbor_vec(state));
    let _ = fork_key_for(board_vk);
    let req = ClientRequest::ContractOp(ContractRequest::Put {
        contract: container,
        state: wrapped,
        related_contracts: Default::default(),
        subscribe: true,
        blocking_subscribe: false,
    });
    send_client_request(req).await.map_err(|e| e.to_string())
}

#[cfg(not(feature = "no-sync"))]
async fn publish_fork_delta(board_vk: KeySetId, delta: &ForkDeltaV1) -> Result<(), String> {
    let key = fork_key_for(board_vk);
    let req = ClientRequest::ContractOp(ContractRequest::Update {
        key,
        data: UpdateData::Delta(to_cbor_vec(delta).into()),
    });
    send_client_request(req).await.map_err(|e| e.to_string())
}

struct PreparedForkSource {
    origin_vk: KeySetId,
    origin_name: String,
    origin_owner_id: MemberId,
    origin_owner_name: String,
    origin_sections: Vec<(MessageId, String, String, String, Option<String>)>,
    inherited_members: Vec<InheritedMemberV1>,
    raw_topics: Vec<(
        MessageId,
        MessageId,
        MemberId,
        String,
        String,
        String,
        i64,
        i64,
        bool,
        Vec<ArchivedPostV1>,
    )>,
}

/// Fork a public forum from a frozen healthy local Time Machine snapshot
/// (for instance after a rogue owner wiped sections or topics).
pub async fn create_community_fork_from_snapshot(
    origin_vk: KeySetId,
    snapshot: crate::components::app::time_machine::BoardTimeMachineSnapshotV1,
    new_board_name: String,
    new_board_description: String,
    owner_nickname: String,
    open_join_enabled: bool,
) -> Result<KeySetId, String> {
    if snapshot.is_private {
        return Err("Only public forums can be forked.".to_string());
    }
    if let Some(origin) = BOARDS.peek().map.get(&origin_vk) {
        if origin.board_state.configuration.configuration.privacy_mode != PrivacyMode::Public {
            return Err("Only public forums can be forked.".to_string());
        }
    }

    let origin_sections: Vec<(MessageId, String, String, String, Option<String>)> = snapshot
        .sections
        .iter()
        .take(MAX_INHERITED_SECTIONS)
        .map(|s| {
            let name = truncate_utf8(&s.name, MAX_SECTION_NAME_BYTES);
            let name = if name.trim().is_empty() {
                "General".to_string()
            } else {
                name
            };
            (
                MessageId::from_bytes(s.id),
                name,
                truncate_utf8(&s.description, MAX_SECTION_DESC_BYTES),
                s.color.clone(),
                s.icon.clone(),
            )
        })
        .collect();

    let inherited_members: Vec<InheritedMemberV1> = snapshot
        .members
        .iter()
        .take(MAX_INHERITED_MEMBERS)
        .map(|m| InheritedMemberV1 {
            member_id: m.member_id,
            nickname: truncate_utf8(&m.nickname, MAX_NICKNAME_BYTES),
            was_owner: m.was_owner,
            topic_count: m.topic_count,
            reply_count: m.reply_count,
        })
        .collect();

    let raw_topics: Vec<_> = snapshot
        .topics
        .iter()
        .take(MAX_ARCHIVED_TOPICS)
        .map(|t| {
            let replies: Vec<ArchivedPostV1> = t
                .replies
                .iter()
                .take(MAX_ARCHIVED_REPLIES_PER_TOPIC)
                .map(|r| ArchivedPostV1 {
                    origin_post_id: r.message_id,
                    author_id: r.author_id,
                    author_name: truncate_utf8(&r.author_name, MAX_NICKNAME_BYTES),
                    created_at_ms: r.created_at,
                    text: truncate_utf8(&r.content, MAX_REPLY_TEXT_BYTES),
                    edited: r.edited,
                })
                .collect();
            (
                MessageId::from_bytes(t.topic_id),
                MessageId::from_bytes(t.section_id),
                MemberId::from_bytes(t.author_id),
                truncate_utf8(&t.author_name, MAX_NICKNAME_BYTES),
                truncate_utf8(&t.title, MAX_TOPIC_TITLE_BYTES),
                truncate_utf8(&t.body, MAX_TOPIC_BODY_BYTES),
                t.created_at,
                t.last_activity_ms,
                t.edited,
                replies,
            )
        })
        .collect();

    finalize_community_fork(
        PreparedForkSource {
            origin_vk,
            origin_name: snapshot.board_name,
            origin_owner_id: MemberId::from_bytes(snapshot.owner_id),
            origin_owner_name: snapshot.owner_name,
            origin_sections,
            inherited_members,
            raw_topics,
        },
        new_board_name,
        new_board_description,
        owner_nickname,
        open_join_enabled,
    )
    .await
}

/// Snapshot a public forum's members, sections, and loaded topics/replies and
/// create a brand-new forked public forum with an immutable `ForkContract`.
pub async fn create_community_fork(
    origin_vk: KeySetId,
    new_board_name: String,
    new_board_description: String,
    owner_nickname: String,
    open_join_enabled: bool,
) -> Result<KeySetId, String> {
    if new_board_name.trim().is_empty() {
        return Err("Please enter a name for the forked forum.".to_string());
    }
    if owner_nickname.trim().is_empty() {
        return Err("Please enter your nickname for the forked forum.".to_string());
    }

    // 1. Capture a complete read-only snapshot from the public origin forum.
    let source = {
        let boards = BOARDS.peek();
        let origin = boards
            .map
            .get(&origin_vk)
            .ok_or_else(|| "Origin forum is not loaded.".to_string())?;
        let cfg = &origin.board_state.configuration.configuration;
        if cfg.privacy_mode != PrivacyMode::Public {
            return Err("Only public forums can be forked.".to_string());
        }
        let merged = origin.clone().with_merged_topics();
        let origin_name = cfg
            .display
            .name
            .as_public_bytes()
            .map(|b| String::from_utf8_lossy(b).trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "Public Forum".to_string());
        let origin_owner_id = origin.owner_id();
        let origin_owner_name = merged
            .board_state
            .member_info
            .member_info
            .iter()
            .find(|mi| mi.member_info.member_id == origin_owner_id)
            .and_then(|mi| mi.member_info.preferred_nickname.as_public_bytes())
            .map(|b| String::from_utf8_lossy(b).trim().to_string())
            .unwrap_or_default();

        let nick_for = |mid: MemberId| -> String {
            merged
                .board_state
                .member_info
                .member_info
                .iter()
                .find(|mi| mi.member_info.member_id == mid)
                .and_then(|mi| mi.member_info.preferred_nickname.as_public_bytes())
                .map(|b| truncate_utf8(&String::from_utf8_lossy(b), MAX_NICKNAME_BYTES))
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(|| {
                    let b58 = bs58::encode(mid.as_bytes()).into_string();
                    b58.chars().take(10).collect()
                })
        };

        // Collect all known public member IDs (owner + active members + admins + topic authors)
        let mut member_set: HashSet<MemberId> = HashSet::new();
        member_set.insert(origin_owner_id);
        for m in &merged.board_state.members.members {
            member_set.insert(m.member.id());
        }
        for a in &merged.board_state.admin.admins {
            member_set.insert(a.admin.id());
        }
        for t in &merged.board_state.topics.entries {
            member_set.insert(t.entry.author);
        }
        let mut inherited_members: Vec<InheritedMemberV1> = member_set
            .into_iter()
            .take(MAX_INHERITED_MEMBERS)
            .map(|mid| {
                let (tc, rc) = crate::components::app::profile_contract::stats_entry_peek(
                    origin_vk, mid,
                )
                .map(|e| (e.record.topic_count, e.record.reply_count))
                .unwrap_or((0, 0));
                InheritedMemberV1 {
                    member_id: *mid.as_bytes(),
                    nickname: nick_for(mid),
                    was_owner: mid == origin_owner_id,
                    topic_count: tc,
                    reply_count: rc,
                }
            })
            .collect();
        inherited_members.sort_by(|a, b| a.member_id.cmp(&b.member_id));

        // Capture visible non-group sections
        let origin_sections: Vec<(MessageId, String, String, String, Option<String>)> = merged
            .board_state
            .sections
            .sections
            .iter()
            .filter(|s| !s.section.deleted && !s.section.is_group && !s.section.hidden)
            .take(MAX_INHERITED_SECTIONS)
            .map(|s| {
                let name = truncate_utf8(&s.section.name, MAX_SECTION_NAME_BYTES);
                let name = if name.trim().is_empty() {
                    "General".to_string()
                } else {
                    name
                };
                let desc = s
                    .section
                    .description
                    .as_deref()
                    .map(|d| truncate_utf8(d, MAX_SECTION_DESC_BYTES))
                    .unwrap_or_default();
                (
                    s.section.id,
                    name,
                    desc,
                    s.section.color.clone(),
                    s.section.icon.clone(),
                )
            })
            .collect();

        // Capture public topics from merged index + any full cached posts in TOPIC_CACHE!
        let mut entries: Vec<_> = merged
            .board_state
            .topics
            .entries
            .iter()
            .filter(|e| !merged.board_state.topics.is_hidden(&e.entry.topic_id))
            .cloned()
            .collect();
        entries.sort_by(|a, b| b.entry.created_at.cmp(&a.entry.created_at));
        entries.truncate(MAX_ARCHIVED_TOPICS);

        let mut raw_topics = Vec::with_capacity(entries.len());
        for entry in entries {
            let tid = entry.entry.topic_id;
            let orig_sec = merged
                .board_state
                .topics
                .section_of(&tid)
                .0
                .or(entry.entry.section)
                .unwrap_or_else(|| MessageId::from_bytes([0u8; 32]));
            let fallback_title = entry
                .entry
                .title
                .as_public_bytes()
                .map(|b| truncate_utf8(&String::from_utf8_lossy(b), MAX_TOPIC_TITLE_BYTES))
                .unwrap_or_else(|| "Untitled topic".to_string());
            let fallback_body = entry
                .entry
                .preview
                .as_public_bytes()
                .map(|b| truncate_utf8(&String::from_utf8_lossy(b), MAX_TOPIC_BODY_BYTES))
                .unwrap_or_default();

            let mut title = fallback_title;
            let mut body = fallback_body;
            let mut edited = false;
            let mut replies: Vec<ArchivedPostV1> = Vec::new();
            let mut last_activity_ms = entry.entry.created_at;

            // If this topic's full contract part 0 is cached, archive its exact full OP & replies!
            if let Some(head) = topic_contract::topic_head(origin_vk, tid) {
                if let Some(header) = &head.header {
                    if let Some(t) = header.header.title.as_public_bytes() {
                        let s = truncate_utf8(&String::from_utf8_lossy(t), MAX_TOPIC_TITLE_BYTES);
                        if !s.trim().is_empty() {
                            title = s;
                        }
                    }
                    if let Some(b) = header.header.body.as_public_bytes() {
                        body = truncate_utf8(&String::from_utf8_lossy(b), MAX_TOPIC_BODY_BYTES);
                    }
                    if let Some(edit_action) = head.latest_action(
                        header.header.id(),
                        fora_topic_core::TopicActionKind::Edit,
                    ) {
                        edited = true;
                        if let Some(raw) = edit_action.action.payload.as_public_bytes() {
                            if let Ok(te) =
                                fora_core::cbor_de::decode_slice::<fora_topic_core::TopicEditV1>(raw)
                            {
                                if let Some(t) = te.title.as_public_bytes() {
                                    let s = truncate_utf8(
                                        &String::from_utf8_lossy(t),
                                        MAX_TOPIC_TITLE_BYTES,
                                    );
                                    if !s.trim().is_empty() {
                                        title = s;
                                    }
                                }
                                if let Some(b) = te.body.as_public_bytes() {
                                    body = truncate_utf8(
                                        &String::from_utf8_lossy(b),
                                        MAX_TOPIC_BODY_BYTES,
                                    );
                                }
                            }
                        }
                    }
                }

                let mut post_list: Vec<_> = head.posts.values().cloned().collect();
                post_list.sort_by_key(|p| (p.post.created_at, p.post.id()));
                for p in post_list.into_iter().take(MAX_ARCHIVED_REPLIES_PER_TOPIC) {
                    let pid = p.post.id();
                    if head.is_purged(pid)
                        || head
                            .latest_action(pid, fora_topic_core::TopicActionKind::Delete)
                            .is_some()
                    {
                        continue;
                    }
                    let mut text = p
                        .post
                        .content
                        .as_public_bytes()
                        .map(|b| truncate_utf8(&String::from_utf8_lossy(b), MAX_REPLY_TEXT_BYTES))
                        .unwrap_or_default();
                    let mut post_edited = false;
                    if let Some(ea) = head.latest_action(pid, fora_topic_core::TopicActionKind::Edit)
                    {
                        post_edited = true;
                        if let Some(raw) = ea.action.payload.as_public_bytes() {
                            if let Ok(pe) =
                                fora_core::cbor_de::decode_slice::<fora_topic_core::PostEditV1>(raw)
                            {
                                if let Some(t) = pe.content.as_public_bytes() {
                                    text = truncate_utf8(
                                        &String::from_utf8_lossy(t),
                                        MAX_REPLY_TEXT_BYTES,
                                    );
                                }
                            }
                        }
                    }
                    if text.trim().is_empty() {
                        continue;
                    }
                    last_activity_ms = last_activity_ms.max(p.post.created_at);
                    replies.push(ArchivedPostV1 {
                        origin_post_id: *pid.as_bytes(),
                        author_id: *p.post.author.as_bytes(),
                        author_name: nick_for(p.post.author),
                        created_at_ms: p.post.created_at,
                        text,
                        edited: post_edited,
                    });
                }
            }

            raw_topics.push((
                tid,
                orig_sec,
                entry.entry.author,
                nick_for(entry.entry.author),
                title,
                body,
                entry.entry.created_at,
                last_activity_ms,
                edited,
                replies,
            ));
        }

        PreparedForkSource {
            origin_vk,
            origin_name,
            origin_owner_id,
            origin_owner_name,
            origin_sections,
            inherited_members,
            raw_topics,
        }
    };

    finalize_community_fork(
        source,
        new_board_name,
        new_board_description,
        owner_nickname,
        open_join_enabled,
    )
    .await
}

async fn finalize_community_fork(
    source: PreparedForkSource,
    new_board_name: String,
    new_board_description: String,
    owner_nickname: String,
    open_join_enabled: bool,
) -> Result<KeySetId, String> {
    let new_name = truncate_utf8(new_board_name.trim(), 80);
    if new_name.is_empty() {
        return Err("Please enter a name for the forked forum.".to_string());
    }
    let nick = truncate_utf8(owner_nickname.trim(), MAX_NICKNAME_BYTES);
    if nick.is_empty() {
        return Err("Please enter your nickname for the forked forum.".to_string());
    }
    let PreparedForkSource {
        origin_vk,
        origin_name,
        origin_owner_id,
        origin_owner_name,
        origin_sections,
        inherited_members,
        raw_topics,
    } = source;

    // 2. Create the brand-new public forked board using standard HD owner identity.
    let (owner_sk, owner_hd_index) = crate::util::hd_wallet::derive_next_hd_board_owner();
    let profile = BOARDS.peek().profiles.first().cloned().unwrap_or_else(|| {
        let (sk, hd_idx) = crate::util::hd_wallet::derive_next_hd_profile();
        crate::board_data::IdentityProfile::new_hd(nick.clone(), sk, hd_idx)
    });
    let identity_mode = crate::board_data::BoardIdentityMode::Same;
    let fork_vk = BOARDS.with_mut(|boards| {
        let vk = boards.create_new_board_with_identity(
            owner_sk.clone(),
            profile,
            identity_mode,
            new_name.clone(),
            nick.clone(),
            false, // Always public (Option 1)
        );
        if let Some(bd) = boards.map.get_mut(&vk) {
            bd.owner_hd_index = Some(owner_hd_index);
            // Apply description & open_join_enabled cleanly in initial board configuration
            let mut cfg = bd.board_state.configuration.configuration.clone();
            let desc_trimmed = new_board_description.trim();
            if !desc_trimmed.is_empty() {
                cfg.display.description = Some(SealedBytes::public(
                    truncate_utf8(desc_trimmed, 240).into_bytes(),
                ));
            }
            cfg.open_join_enabled = open_join_enabled;
            cfg.configuration_version += 1;
            cfg.updated_at = crate::util::get_current_system_time();
            let new_cfg = AuthorizedConfigurationV1::new(cfg, &owner_sk);
            let params = ChatBoardParametersV1 {
                owner: bd.owner_key().verifying_key().into(),
            };
            let delta = ChatBoardStateV1Delta {
                configuration: Some(new_cfg),
                ..Default::default()
            };
            let parent = bd.board_state.clone();
            let _ = bd.board_state.apply_delta(&parent, &params, &Some(delta));
        }
        vk
    });

    crate::components::app::contract_migration::mark_board_fresh(fork_vk);
    mark_needs_sync(fork_vk);

    // 3. Mirror sections into the new fork board and build the origin->fork section map.
    let mut section_map: HashMap<MessageId, MessageId> = HashMap::new();
    let mut inherited_sections: Vec<InheritedSectionV1> = Vec::new();
    let default_fork_section = BOARDS.peek().map.get(&fork_vk).and_then(|bd| {
        bd.board_state
            .sections
            .sections
            .iter()
            .find(|s| !s.section.deleted && !s.section.is_group)
            .map(|s| s.section.id)
    });

    for (idx, (orig_sec_id, sec_name, sec_desc, sec_color, sec_icon)) in
        origin_sections.iter().enumerate()
    {
        // Reuse the default "General" section if the first origin section is also "General"
        let fork_sec_id = if idx == 0
            && sec_name.eq_ignore_ascii_case("General")
            && default_fork_section.is_some()
        {
            default_fork_section.unwrap()
        } else {
            match topic_contract::create_section_with_options(
                fork_vk,
                topic_contract::NewSection {
                    name: sec_name.clone(),
                    description: if sec_desc.is_empty() {
                        None
                    } else {
                        Some(sec_desc.clone())
                    },
                    icon: sec_icon.clone(),
                    color: sec_color.clone(),
                    parent: None,
                    is_group: false,
                    allowed_roles: Vec::new(),
                    hidden: false,
                    images_allowed: true,
                    auto_moderated_topics: None,
                },
            )
            .await
            {
                Ok(id) => id,
                Err(_) => {
                    if let Some(fallback) = default_fork_section {
                        fallback
                    } else {
                        continue;
                    }
                }
            }
        };
        section_map.insert(*orig_sec_id, fork_sec_id);
        inherited_sections.push(InheritedSectionV1 {
            origin_section_id: *orig_sec_id.as_bytes(),
            fork_section_id: *fork_sec_id.as_bytes(),
            name: sec_name.clone(),
            description: sec_desc.clone(),
        });
    }

    let fallback_sec = default_fork_section
        .or_else(|| section_map.values().next().copied())
        .unwrap_or_else(|| MessageId::from_bytes([1u8; 32]));

    // 4. Build Option-A censorship-resistant archived topic snapshots bounded safely under 1.5 MiB.
    let fork_timestamp_ms = now_ms();
    let mut archived_topics: Vec<InheritedTopicSnapshotV1> = Vec::new();
    let mut approx_bytes = 64 * 1024usize;
    let budget_bytes = MAX_FORK_STATE_BYTES - 256 * 1024;
    for (
        orig_tid,
        orig_sec,
        author_id,
        author_name,
        title,
        body,
        created_at_ms,
        last_activity_ms,
        edited,
        replies,
    ) in raw_topics
    {
        let fork_sec = section_map
            .get(&orig_sec)
            .copied()
            .unwrap_or(fallback_sec);
        let item_est = 256
            + title.len()
            + body.len()
            + replies.iter().map(|r| 128 + r.text.len()).sum::<usize>();
        if approx_bytes + item_est > budget_bytes {
            break;
        }
        approx_bytes += item_est;
        archived_topics.push(InheritedTopicSnapshotV1 {
            origin_topic_id: *orig_tid.as_bytes(),
            fork_section_id: *fork_sec.as_bytes(),
            author_id: *author_id.as_bytes(),
            author_name,
            title,
            body,
            created_at_ms,
            last_activity_ms: last_activity_ms.max(created_at_ms),
            edited,
            replies,
        });
    }

    // 5. Sign and publish the immutable write-once ForkGenesisV1!
    let params = fork_params_for(fork_vk);
    let genesis = ForkGenesisV1 {
        origin_board_id: origin_vk.to_bytes(),
        origin_board_name: truncate_utf8(&origin_name, 100),
        origin_owner_id: *origin_owner_id.as_bytes(),
        origin_owner_name: truncate_utf8(&origin_owner_name, MAX_NICKNAME_BYTES),
        fork_timestamp_ms,
        inherited_members,
        inherited_sections,
        archived_topics,
        claim_invite_code: None,
    };
    let hybrid_owner_sk = signing_key_set_from_fora_key(&owner_sk)?;
    let auth_genesis =
        AuthorizedForkGenesisV1::sign(&params, genesis, owner_sk.verifying_key(), &hybrid_owner_sk)?;
    let initial_state = ForkStateV1 {
        genesis: Some(auth_genesis),
        ..Default::default()
    };
    initial_state.verify(&params)?;

    // Store immediately in local reactive cache so UI renders instantly
    FORK_STATES.with_mut(|map| {
        map.insert(fork_vk, initial_state.clone());
    });
    let _ = fork_key_for(fork_vk);
    if let Ok(mut probed) = PROBED_BOARDS.lock() {
        probed.insert(fork_vk);
    }

    #[cfg(not(feature = "no-sync"))]
    {
        if let Err(err) = put_fork_state(fork_vk, &initial_state).await {
            warn!("Fork contract PUT failed (local state cached): {err}");
        }
    }

    // Also publish owner initial member/profile records on the new fork board
    let initial_profile_publish = BOARDS.peek().map.get(&fork_vk).and_then(|bd| {
        let self_vk = bd.self_sk.verifying_key();
        let self_id = MemberId::from(&self_vk);
        let info = bd
            .board_state
            .member_info
            .member_info
            .iter()
            .find(|mi| mi.member_info.member_id == self_id)
            .cloned()?;
        let split_member = bd
            .board_state
            .members
            .members
            .iter()
            .find(|m| m.member.id() == self_id)
            .cloned()
            .map(|m| crate::components::app::member_contract::build_member_shard_entry(bd, m));
        Some((info, self_vk, split_member))
    });
    if let Some((info, self_vk, split_member)) = initial_profile_publish {
        crate::util::safe_spawn_local(async move {
            if let Some(member) = split_member {
                let _ =
                    crate::components::app::member_contract::record_member(fork_vk, member).await;
            }
            let _ =
                crate::components::app::profile_contract::record_member_info(fork_vk, info, self_vk)
                    .await;
        });
    }

    // Navigate directly to the newly forked forum
    let board_id_b58 = bs58::encode(fork_vk.as_bytes()).into_string();
    if let Some(win) = web_sys::window() {
        let _ = win.location().set_hash(&format!("/forum/{board_id_b58}"));
    }
    Ok(fork_vk)
}

/// 1-click claim for an inherited pre-fork member: signs `ForkMemberClaimV1`
/// with their existing identity key, joins the fork board using that exact
/// identity (if not already a member), and publishes the claim delta.
pub async fn claim_inherited_identity(
    fork_vk: KeySetId,
    profile: crate::board_data::IdentityProfile,
    display_name: String,
) -> Result<(), String> {
    let state = fork_state_peek(&fork_vk)
        .ok_or_else(|| "Fork manifest is not loaded.".to_string())?;
    let genesis = &state
        .genesis
        .as_ref()
        .ok_or_else(|| "Fork manifest has no genesis.".to_string())?
        .genesis;

    let member_sk = profile.signing_key.clone();
    let member_vk = member_sk.verifying_key();
    let member_id = *MemberId::from(&member_vk).as_bytes();
    if !genesis.has_inherited_member(&member_id) {
        return Err("This identity is not in the fork's inherited member list.".to_string());
    }

    let nick = truncate_utf8(
        if display_name.trim().is_empty() {
            profile.name.trim()
        } else {
            display_name.trim()
        },
        MAX_NICKNAME_BYTES,
    );

    // If not already a live member of the fork board with this identity, join via open join (when enabled)
    let needs_join = BOARDS
        .peek()
        .map
        .get(&fork_vk)
        .map(|bd| {
            bd.board_state.configuration.configuration.open_join_enabled
                && *MemberId::from(&bd.self_sk.verifying_key()).as_bytes() != member_id
                && !bd.is_current_owner()
        })
        .unwrap_or(false);
    if needs_join {
        let _ = crate::util::open_join::join_public_board_open(
            fork_vk,
            profile.clone(),
            nick.clone(),
            false,
            false,
        )
        .await;
    }

    let params = fork_params_for(fork_vk);
    let hybrid_sk = signing_key_set_from_fora_key(&member_sk)?;
    let claim = ForkMemberClaimV1::sign(
        &params,
        genesis.origin_board_id,
        member_vk,
        &hybrid_sk,
        now_ms(),
        nick,
    )?;
    let delta = ForkDeltaV1 {
        claims: vec![claim],
        ..Default::default()
    };

    FORK_STATES.with_mut(|map| {
        if let Some(s) = map.get_mut(&fork_vk) {
            let _ = s.apply_delta(&params, &delta);
        }
    });

    #[cfg(not(feature = "no-sync"))]
    {
        publish_fork_delta(fork_vk, &delta).await?;
    }
    Ok(())
}

/// Copy-on-write continuation of an archived pre-fork topic: creates a real
/// live `topic-contract` inside the fork board and links it via
/// `ForkTopicContinuationV1`.
pub async fn continue_archived_topic(
    fork_vk: KeySetId,
    origin_topic_id: [u8; 32],
    reply_text: String,
) -> Result<MessageId, String> {
    let reply_text = reply_text.trim().to_string();
    if reply_text.is_empty() {
        return Err("Please write a reply to continue this archived topic.".to_string());
    }
    let state = fork_state_peek(&fork_vk)
        .ok_or_else(|| "Fork manifest is not loaded.".to_string())?;
    let genesis = &state
        .genesis
        .as_ref()
        .ok_or_else(|| "Fork manifest has no genesis.".to_string())?
        .genesis;
    let archived = genesis
        .archived_topic(&origin_topic_id)
        .ok_or_else(|| "Archived topic not found in fork manifest.".to_string())?
        .clone();

    if let Some(existing) = state.continuation_for(&origin_topic_id) {
        return Ok(MessageId::from_bytes(existing.fork_topic_id));
    }

    let (signer_sk, fork_section) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&fork_vk)
            .ok_or_else(|| "Fork forum not loaded.".to_string())?;
        let sec = MessageId::from_bytes(archived.fork_section_id);
        let resolved_sec = if bd
            .board_state
            .sections
            .sections
            .iter()
            .any(|s| !s.section.deleted && s.section.id == sec)
        {
            Some(sec)
        } else {
            bd.board_state
                .sections
                .sections
                .iter()
                .find(|s| !s.section.deleted && !s.section.is_group)
                .map(|s| s.section.id)
        };
        (bd.self_sk.clone(), resolved_sec)
    };

    // Apply any author-signed topic title overlay when naming the continuation
    let effective_title = match state.overlay_for(&origin_topic_id, None) {
        Some(ov) => match &ov.kind {
            ForkOverlayKind::EditTopic { title, .. } => title.clone(),
            _ => archived.title.clone(),
        },
        None => archived.title.clone(),
    };

    let cont_body = format!(
        "> *Continuation of archived topic from **{}***\n\n{}",
        genesis.origin_board_name, reply_text
    );
    let fork_topic_id = topic_contract::create_topic(
        fork_vk,
        effective_title,
        cont_body,
        fork_section,
    )
    .await?;

    let params = fork_params_for(fork_vk);
    let hybrid_sk = signing_key_set_from_fora_key(&signer_sk)?;
    let link = ForkTopicContinuationV1::sign(
        &params,
        origin_topic_id,
        *fork_topic_id.as_bytes(),
        fork_section
            .map(|s| *s.as_bytes())
            .unwrap_or(archived.fork_section_id),
        signer_sk.verifying_key(),
        &hybrid_sk,
        now_ms(),
    )?;
    let delta = ForkDeltaV1 {
        continuations: vec![link],
        ..Default::default()
    };

    FORK_STATES.with_mut(|map| {
        if let Some(s) = map.get_mut(&fork_vk) {
            let _ = s.apply_delta(&params, &delta);
        }
    });

    #[cfg(not(feature = "no-sync"))]
    {
        publish_fork_delta(fork_vk, &delta).await?;
    }

    let _ = section_contract::merged_index_peek;
    Ok(fork_topic_id)
}

/// Submit an author-signed edit or delete overlay on one of the caller's OWN
/// pre-fork archived topics/replies (applies strictly on this fork; never
/// touches the original forum).
pub async fn submit_fork_post_overlay(
    fork_vk: KeySetId,
    origin_topic_id: [u8; 32],
    origin_post_id: Option<[u8; 32]>,
    kind: ForkOverlayKind,
) -> Result<(), String> {
    let state = fork_state_peek(&fork_vk)
        .ok_or_else(|| "Fork manifest is not loaded.".to_string())?;
    let genesis = &state
        .genesis
        .as_ref()
        .ok_or_else(|| "Fork manifest has no genesis.".to_string())?
        .genesis;
    let topic = genesis
        .archived_topic(&origin_topic_id)
        .ok_or_else(|| "Archived topic not found.".to_string())?;
    let expected_author = match origin_post_id {
        None => topic.author_id,
        Some(pid) => topic
            .replies
            .iter()
            .find(|r| r.origin_post_id == pid)
            .ok_or_else(|| "Archived reply not found.".to_string())?
            .author_id,
    };

    // Locate the matching signing key in either the active fork board or local wallet profiles
    let author_sk = {
        let boards = BOARDS.peek();
        let active_match = boards
            .map
            .get(&fork_vk)
            .filter(|bd| *MemberId::from(&bd.self_sk.verifying_key()).as_bytes() == expected_author)
            .map(|bd| bd.self_sk.clone());
        active_match
            .or_else(|| {
                boards
                    .profiles
                    .iter()
                    .find(|p| {
                        *MemberId::from(&p.signing_key.verifying_key()).as_bytes()
                            == expected_author
                    })
                    .map(|p| p.signing_key.clone())
            })
            .ok_or_else(|| {
                "Only the original author's identity key can edit or delete this archived post."
                    .to_string()
            })?
    };

    let next_rev = state
        .overlay_for(&origin_topic_id, origin_post_id)
        .map(|o| o.revision.saturating_add(1))
        .unwrap_or(1);
    let params = fork_params_for(fork_vk);
    let hybrid_sk = signing_key_set_from_fora_key(&author_sk)?;
    let overlay = ForkPostOverlayV1::sign(
        &params,
        origin_topic_id,
        origin_post_id,
        author_sk.verifying_key(),
        &hybrid_sk,
        next_rev,
        now_ms(),
        kind,
    )?;
    let delta = ForkDeltaV1 {
        overlays: vec![overlay],
        ..Default::default()
    };

    FORK_STATES.with_mut(|map| {
        if let Some(s) = map.get_mut(&fork_vk) {
            s.apply_delta(&params, &delta)?;
        }
        Ok::<(), String>(())
    })?;

    #[cfg(not(feature = "no-sync"))]
    {
        publish_fork_delta(fork_vk, &delta).await?;
    }
    Ok(())
}
