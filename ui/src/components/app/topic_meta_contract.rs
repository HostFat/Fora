//! Client synchronization and actions for the isolated per-board Topic Metadata
//! contract (`fora-topic-meta-contract`): topic tags (plaintext on public forums,
//! E2E-encrypted with `board_secret` on private forums) and Q&A accepted answers.

use crate::board_data::BoardData;
#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use crate::components::app::BOARDS;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::ecies::{decrypt_with_symmetric_key, encrypt_with_symmetric_key};
use crate::util::to_cbor_vec;
#[cfg(not(feature = "no-sync"))]
use dioxus::logger::tracing::debug;
use dioxus::prelude::*;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::message::MessageId;
use fora_core::board_state::privacy::PrivacyMode;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use fora_topic_meta_core::{
    parse_tags_input, SigningKeySet, TagsPayloadV1, TopicMetaDeltaV1, TopicMetaParametersV1,
    TopicMetaRecordV1, TopicMetaStateV1, HYBRID_DEFAULT, MAX_META_STATE_BYTES,
};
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

/// Loaded per-board topic metadata states keyed by founding board `KeySetId`.
pub static TOPIC_META_STATES: GlobalSignal<HashMap<KeySetId, TopicMetaStateV1>> =
    Global::new(HashMap::new);

static INSTANCE_TO_OWNER: LazyLock<Mutex<HashMap<ContractInstanceId, KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PROBED_BOARDS: LazyLock<Mutex<HashSet<KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static PUBLISHED_BOARDS: LazyLock<Mutex<HashSet<KeySetId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut p) = PROBED_BOARDS.lock() {
        p.clear();
    }
    if let Ok(mut pubd) = PUBLISHED_BOARDS.lock() {
        pubd.clear();
    }
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

pub fn meta_params_for(board_vk: KeySetId) -> TopicMetaParametersV1 {
    TopicMetaParametersV1::new(board_vk.to_bytes())
}

pub fn meta_key_for(board_vk: KeySetId) -> ContractKey {
    let params = meta_params_for(board_vk);
    let encoded = Parameters::from(to_cbor_vec(&params));
    let key = contract_key_for(WasmAsset::TopicMetaContract, encoded);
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

pub fn is_topic_meta_contract_response(response: &ContractResponse) -> bool {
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

pub fn ensure_meta_loaded(board_vk: KeySetId) {
    let key = meta_key_for(board_vk);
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
                debug!("Topic meta contract GET failed for {:?}: {err}", board_vk);
                if let Ok(mut probed) = PROBED_BOARDS.lock() {
                    probed.remove(&board_vk);
                }
            }
        });
    }
}

fn merge_incoming_state(board_vk: KeySetId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_META_STATE_BYTES {
        return;
    }
    let Ok(incoming) = fora_core::cbor_de::decode_slice::<TopicMetaStateV1>(raw) else {
        return;
    };
    let params = meta_params_for(board_vk);
    if incoming.verify(&params).is_err() {
        return;
    }
    if let Ok(mut pubd) = PUBLISHED_BOARDS.lock() {
        pubd.insert(board_vk);
    }
    TOPIC_META_STATES.with_mut(|map| {
        let entry = map.entry(board_vk).or_default();
        let _ = entry.merge_state(&params, &incoming);
    });
}

fn merge_incoming_delta(board_vk: KeySetId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_META_STATE_BYTES {
        return;
    }
    let Ok(delta) = fora_core::cbor_de::decode_slice::<TopicMetaDeltaV1>(raw) else {
        return;
    };
    let params = meta_params_for(board_vk);
    TOPIC_META_STATES.with_mut(|map| {
        let entry = map.entry(board_vk).or_default();
        let _ = entry.apply_delta(&params, &delta);
    });
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            if let Some(owner) = owner_for_instance(key.id()) {
                merge_incoming_state(owner, state.as_ref());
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
        ContractResponse::PutResponse { key } | ContractResponse::UpdateResponse { key, .. } => {
            if let Some(owner) = owner_for_instance(key.id()) {
                if let Ok(mut pubd) = PUBLISHED_BOARDS.lock() {
                    pubd.insert(owner);
                }
            }
        }
        ContractResponse::NotFound { .. } => {}
        _ => {}
    }
    Ok(())
}

/// Resolved authoritative metadata for a topic (strictly filtered to authorized
/// signers: topic author, active board owner, or active board admins).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ResolvedTopicMeta {
    pub tags: Vec<String>,
    pub accepted_answer: Option<MessageId>,
    pub updated_by: Option<MemberId>,
}

fn decode_tags_payload(board: &BoardData, payload: &TagsPayloadV1) -> Vec<String> {
    match payload {
        TagsPayloadV1::Public(tags) => tags.clone(),
        TagsPayloadV1::Sealed {
            ciphertext,
            nonce,
            secret_version,
        } => {
            let Some(secret) = board.secrets.get(secret_version) else {
                return Vec::new();
            };
            let Ok(plain) = decrypt_with_symmetric_key(secret, ciphertext, nonce, *secret_version)
            else {
                return Vec::new();
            };
            fora_core::cbor_de::decode_slice::<Vec<String>>(&plain).unwrap_or_default()
        }
    }
}

fn is_authorized_meta_signer(
    board: &BoardData,
    topic_author: Option<MemberId>,
    signer_id: MemberId,
) -> bool {
    if topic_author == Some(signer_id) {
        return true;
    }
    if signer_id == board.owner_id() {
        return true;
    }
    if board
        .board_state
        .public_owner_display_member()
        == Some(signer_id)
    {
        return true;
    }
    board
        .board_state
        .admin
        .admins
        .iter()
        .any(|a| a.admin.id() == signer_id)
}

/// Reactively resolve the authoritative tags and Q&A accepted answer for `topic_id`.
pub fn effective_topic_meta(board: &BoardData, topic_id: MessageId) -> ResolvedTopicMeta {
    let states = TOPIC_META_STATES.read();
    let Some(state) = states.get(&board.owner_vk) else {
        return ResolvedTopicMeta::default();
    };
    resolve_from_state(board, state, topic_id)
}

/// Non-reactive peek variant of `effective_topic_meta`.
#[allow(dead_code)]
pub fn effective_topic_meta_peek(board: &BoardData, topic_id: MessageId) -> ResolvedTopicMeta {
    let states = TOPIC_META_STATES.peek();
    let Some(state) = states.get(&board.owner_vk) else {
        return ResolvedTopicMeta::default();
    };
    resolve_from_state(board, state, topic_id)
}

fn resolve_from_state(
    board: &BoardData,
    state: &TopicMetaStateV1,
    topic_id: MessageId,
) -> ResolvedTopicMeta {
    let tid_bytes = *topic_id.as_bytes();
    let topic_author = board
        .board_state
        .topics
        .entry(&topic_id)
        .map(|e| e.entry.author);

    let best = state
        .records
        .iter()
        .filter(|r| r.topic_id == tid_bytes)
        .filter(|r| {
            let sid = MemberId::from_bytes(r.signer_id);
            is_authorized_meta_signer(board, topic_author, sid)
        })
        .max_by_key(|r| (r.updated_at_ms, r.revision, r.signer_id));

    let Some(rec) = best else {
        return ResolvedTopicMeta::default();
    };

    ResolvedTopicMeta {
        tags: decode_tags_payload(board, &rec.tags),
        accepted_answer: rec.accepted_answer.map(MessageId::from_bytes),
        updated_by: Some(MemberId::from_bytes(rec.signer_id)),
    }
}

/// Collect all unique normalized tags currently used across a board's visible topics.
pub fn all_board_tags(board: &BoardData) -> Vec<String> {
    let states = TOPIC_META_STATES.read();
    let Some(state) = states.get(&board.owner_vk) else {
        return Vec::new();
    };
    let mut unique = HashSet::new();
    for entry in &board.board_state.topics.entries {
        if board.board_state.topics.is_hidden(&entry.entry.topic_id) {
            continue;
        }
        let meta = resolve_from_state(board, state, entry.entry.topic_id);
        for tag in meta.tags {
            unique.insert(tag);
        }
    }
    let mut sorted: Vec<String> = unique.into_iter().collect();
    sorted.sort();
    sorted
}

/// Whether the current local user is authorized to edit tags or mark the Q&A
/// accepted answer on `topic_id` (topic author, owner, or active admin).
pub fn can_edit_topic_meta(board: &BoardData, topic_id: MessageId) -> bool {
    if board.spectator || crate::components::app::view_as_member() {
        return false;
    }
    let self_id = MemberId::from(&board.self_sk.verifying_key());
    let topic_author = board
        .board_state
        .topics
        .entry(&topic_id)
        .map(|e| e.entry.author);
    board.is_active_owner()
        || board.is_active_admin()
        || topic_author == Some(self_id)
}

fn signing_key_set_from_fora_key(sk: &ForaSigningKey) -> Result<SigningKeySet, String> {
    SigningKeySet::from_seed(sk.as_bytes(), HYBRID_DEFAULT)
        .map_err(|e| format!("Failed to derive metadata signing key: {e:?}"))
}

#[cfg(not(feature = "no-sync"))]
async fn sync_meta_to_network(
    board_vk: KeySetId,
    state: &TopicMetaStateV1,
    delta: &TopicMetaDeltaV1,
) -> Result<(), String> {
    let already_published = PUBLISHED_BOARDS
        .lock()
        .ok()
        .is_some_and(|s| s.contains(&board_vk));
    let params = meta_params_for(board_vk);
    let key = meta_key_for(board_vk);

    if already_published {
        let req = ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(to_cbor_vec(delta).into()),
        });
        send_client_request(req).await.map_err(|e| e.to_string())
    } else {
        let code = load_contract_code(WasmAsset::TopicMetaContract).await?;
        let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            code,
            Parameters::from(to_cbor_vec(&params)),
        )));
        let req = ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::new(to_cbor_vec(state)),
            related_contracts: Default::default(),
            subscribe: true,
            blocking_subscribe: false,
        });
        send_client_request(req).await.map_err(|e| e.to_string())
    }
}

/// Publish updated tags and/or Q&A accepted answer for `topic_id`.
/// Automatically encrypts tags with `board_secret` on private forums.
pub async fn update_topic_meta(
    board_vk: KeySetId,
    topic_id: MessageId,
    raw_tags: Vec<String>,
    accepted_answer: Option<MessageId>,
) -> Result<(), String> {
    let (signer_sk, tags_payload) = {
        let boards = BOARDS.peek();
        let bd = boards
            .map
            .get(&board_vk)
            .ok_or_else(|| "Forum not loaded.".to_string())?;
        if !can_edit_topic_meta(bd, topic_id) {
            return Err(
                "Only the topic author, forum owner, or admins can update topic tags or solution."
                    .to_string(),
            );
        }
        let normalized: Vec<String> = parse_tags_input(&raw_tags.join(","));
        let is_private =
            bd.board_state.configuration.configuration.privacy_mode != PrivacyMode::Public;
        let payload = if is_private {
            let (secret, ver) = bd
                .get_secret()
                .ok_or_else(|| "Missing private forum encryption key for tags.".to_string())?;
            let plain = to_cbor_vec(&normalized);
            let (ciphertext, nonce) = encrypt_with_symmetric_key(secret, &plain, ver);
            TagsPayloadV1::Sealed {
                ciphertext,
                nonce,
                secret_version: ver,
            }
        } else {
            TagsPayloadV1::Public(normalized)
        };
        let sk = if bd.is_active_owner() {
            bd.owner_key().clone()
        } else {
            bd.self_sk.clone()
        };
        (sk, payload)
    };

    let signer_vk = signer_sk.verifying_key();
    let signer_id_bytes = *MemberId::from(&signer_vk).as_bytes();
    let tid_bytes = *topic_id.as_bytes();
    let params = meta_params_for(board_vk);

    let next_rev = TOPIC_META_STATES
        .peek()
        .get(&board_vk)
        .and_then(|s| {
            s.records
                .iter()
                .find(|r| r.topic_id == tid_bytes && r.signer_id == signer_id_bytes)
                .map(|r| r.revision.saturating_add(1))
        })
        .unwrap_or(1);

    let hybrid_sk = signing_key_set_from_fora_key(&signer_sk)?;
    let record = TopicMetaRecordV1::sign(
        &params,
        tid_bytes,
        tags_payload,
        accepted_answer.map(|id| *id.as_bytes()),
        signer_vk,
        &hybrid_sk,
        next_rev,
        now_ms(),
    )?;

    let delta = TopicMetaDeltaV1 {
        records: vec![record],
    };

    let merged_state = TOPIC_META_STATES.with_mut(|map| {
        let entry = map.entry(board_vk).or_default();
        entry.apply_delta(&params, &delta)?;
        Ok::<TopicMetaStateV1, String>(entry.clone())
    })?;

    let _ = meta_key_for(board_vk);
    #[cfg(not(feature = "no-sync"))]
    {
        sync_meta_to_network(board_vk, &merged_state, &delta).await?;
    }
    #[cfg(feature = "no-sync")]
    {
        let _ = merged_state;
    }
    Ok(())
}
