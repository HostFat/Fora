//! Per-board / per-section recent activity contract.
//!
//! Replies no longer write the board or section index. On flat `TopicIndex`
//! boards the feed is addressed by `ActivityParametersV1 { owner, section: None }`;
//! on `SectionedTopicIndex` boards each section gets its own feed
//! `ActivityParametersV1 { owner, section: Some(section_id) }`.
//!
//! Read-only loads are strictly GET-only with a retry cooldown and never PUT
//! empty feeds. The first write to an unsynced feed uses an additive PUT.

use dioxus::prelude::*;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion, Parameters,
    UpdateData, WrappedContract,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::WrappedState;
use fora_core::board_state::activity::{
    ActivityDeltaV1, ActivityEntryV1, ActivityParametersV1, ActivityStateV1,
};
use fora_core::board_state::message::MessageId;
use fora_core::board_state::sections::SectionId;
use fora_core::board_state::topics::AuthorizedTopicActivityV1;
use fora_core::crypto::KeySetId;
use std::collections::HashMap;

use crate::components::app::send_client_request;
use crate::constants::{contract_key_for, load_contract_code, WasmAsset};
use crate::util::to_cbor_vec;

/// Cooldown before retrying a GET for an unsynced (not yet created) feed.
const UNSYNCED_RETRY_COOLDOWN_MS: i64 = 10_000;
/// Maximum activity feeds kept in RAM across all boards/sections (LRU evicted).
const MAX_CACHED_ACTIVITY_FEEDS: usize = 32;

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn evict_activity_boards(protect: ContractInstanceId) {
    let mut evicted = Vec::new();
    ACTIVITY_BOARDS.with_mut(|boards| {
        while boards.len() > MAX_CACHED_ACTIVITY_FEEDS {
            let victim = boards
                .iter()
                .filter(|(id, board)| **id != protect && !board.dirty)
                .min_by_key(|(_, board)| board.last_fetch)
                .map(|(id, _)| *id);
            match victim {
                Some(id) => {
                    boards.remove(&id);
                    evicted.push(id);
                }
                None => break,
            }
        }
    });
    for id in evicted {
        crate::components::app::notify_contract_evicted("activity_feed", id);
    }
}

#[derive(Clone)]
pub struct ActivityBoard {
    pub params: ActivityParametersV1,
    pub state: ActivityStateV1,
    pub synced: bool,
    /// A local activity update has not been confirmed by the node yet.
    pub dirty: bool,
    pub last_fetch: i64,
}

pub static ACTIVITY_BOARDS: GlobalSignal<HashMap<ContractInstanceId, ActivityBoard>> =
    Global::new(HashMap::new);

/// Reset cached sync/subscription flags after a WebSocket disconnect so the
/// next load/view re-subscribes without discarding cached UI state.
pub fn reset_sync_state_on_disconnect() {
    ACTIVITY_BOARDS.with_mut(|boards| {
        for board in boards.values_mut() {
            board.synced = false;
            board.last_fetch = 0;
        }
    });
}

#[cfg(all(feature = "example-data", target_arch = "wasm32"))]
pub fn seed_activity(
    owner: KeySetId,
    section: Option<SectionId>,
    records: Vec<AuthorizedTopicActivityV1>,
) {
    let key = activity_key(owner, section);
    let contract_id = *key.id();
    let entries = records
        .into_iter()
        .map(|activity| ActivityEntryV1 {
            topic_id: activity.activity.topic_id,
            part: 0,
            activity,
            proof: None,
        })
        .collect();
    let owner_keys = crate::components::app::member_contract::owner_verifying_keys_for(owner);
    let state = ActivityStateV1 { owner_keys, entries };
    ACTIVITY_BOARDS.with_mut(|boards| {
        boards.insert(
            contract_id,
            ActivityBoard {
                params: ActivityParametersV1 { owner, section },
                state,
                synced: true,
                dirty: false,
                last_fetch: now_ms(),
            },
        );
    });
}

pub fn activity_key(owner: KeySetId, section: Option<SectionId>) -> ContractKey {
    let params = ActivityParametersV1 { owner, section };
    let parameters = Parameters::from(to_cbor_vec(&params));
    contract_key_for(WasmAsset::ActivityContract, parameters)
}

async fn activity_contract(
    owner: KeySetId,
    section: Option<SectionId>,
) -> Result<ContractContainer, String> {
    let params = ActivityParametersV1 { owner, section };
    let code = load_contract_code(WasmAsset::ActivityContract).await?;
    Ok(ContractContainer::from(ContractWasmAPIVersion::V1(
        WrappedContract::new(code, Parameters::from(to_cbor_vec(&params))),
    )))
}

pub fn is_known_activity_contract(key: &ContractInstanceId) -> bool {
    ACTIVITY_BOARDS.peek().contains_key(key)
}

pub fn is_activity_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => is_known_activity_contract(key.id()),
        ContractResponse::NotFound { instance_id } => is_known_activity_contract(instance_id),
        _ => false,
    }
}

pub async fn load_activity(
    owner: KeySetId,
    section: Option<SectionId>,
) -> Result<(), String> {
    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, section);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
    let key = activity_key(owner, section);
    let contract_id = *key.id();
    let now = now_ms();
    // Read-only loads never PUT an empty feed; `record_activity` creates it
    // on first write. Unsynced feeds retry after the cooldown.
    let should_skip = ACTIVITY_BOARDS.peek().get(&contract_id).is_some_and(|board| {
        board.synced || now.saturating_sub(board.last_fetch) < UNSYNCED_RETRY_COOLDOWN_MS
    });
    if should_skip {
        return Ok(());
    }
    let params = ActivityParametersV1 { owner, section };
    ACTIVITY_BOARDS.with_mut(|boards| {
        let entry = boards.entry(contract_id).or_insert(ActivityBoard {
            params,
            state: ActivityStateV1::default(),
            synced: false,
            dirty: false,
            last_fetch: now,
        });
        entry.last_fetch = now;
    });
    evict_activity_boards(contract_id);
    if let Err(error) = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
        key: contract_id,
        return_contract_code: false,
        subscribe: true,
        blocking_subscribe: false,
    }))
    .await
    {
        ACTIVITY_BOARDS.with_mut(|boards| {
            if let Some(board) = boards.get_mut(&contract_id) {
                board.last_fetch = 0;
            }
        });
        return Err(format!("get activity contract: {error}"));
    }
    Ok(())
    }
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let Some(params) = ACTIVITY_BOARDS
                .peek()
                .get(key.id())
                .map(|board| board.params.clone())
            else {
                return Ok(());
            };
            let network = if state.as_ref().is_empty() {
                ActivityStateV1::default()
            } else {
                fora_core::cbor_de::decode_slice::<ActivityStateV1>(state.as_ref())
                    .map_err(|error| format!("decode activity state: {error}"))?
            };
            network
                .verify(&params)
                .map_err(|error| format!("activity state does not verify: {error}"))?;
            ACTIVITY_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.state = if board.dirty {
                        let mut merged = board.state.clone();
                        let delta = ActivityDeltaV1 {
                            owner_keys: network.owner_keys.clone(),
                            entries: network.entries.clone(),
                        };
                        if merged.apply_delta(&params, &delta).is_ok() {
                            merged
                        } else {
                            network
                        }
                    } else {
                        network
                    };
                    board.synced = true;
                }
            });
        }
        ContractResponse::PutResponse { key } => {
            ACTIVITY_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.synced = true;
                    board.dirty = false;
                }
            });
            if let Err(err) = send_client_request(ClientRequest::ContractOp(
                ContractRequest::Subscribe {
                    key: *key.id(),
                    summary: None,
                },
            ))
            .await
            {
                dioxus::logger::tracing::warn!(
                    "Failed to subscribe to activity feed {} after PutResponse: {err}",
                    key.id()
                );
            }
        }
        ContractResponse::UpdateResponse { key, .. } => {
            ACTIVITY_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.synced = true;
                    board.dirty = false;
                }
            });
        }
        ContractResponse::SubscribeResponse { .. } => {}
        ContractResponse::NotFound { instance_id } => {
            dioxus::logger::tracing::debug!(
                "Activity feed contract not found on network yet: {instance_id}"
            );
            let probe_params = ACTIVITY_BOARDS
                .peek()
                .get(&instance_id)
                .map(|b| b.params.clone());
            if let Some(params) = probe_params {
                crate::components::app::contract_migration::maybe_start_child_probe(
                    crate::components::app::contract_migration::ContractKind::Activity,
                    params.owner,
                    instance_id,
                    to_cbor_vec(&params),
                )
                .await;
            }
        }
        ContractResponse::UpdateNotification { key, update } => {
            let Some((params, mut activity)) = ACTIVITY_BOARDS
                .peek()
                .get(key.id())
                .map(|board| (board.params.clone(), board.state.clone()))
            else {
                return Ok(());
            };
            match update {
                UpdateData::State(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let network =
                            fora_core::cbor_de::decode_slice::<ActivityStateV1>(bytes.as_ref())
                                .map_err(|error| format!("decode activity update: {error}"))?;
                        let delta = ActivityDeltaV1 {
                            owner_keys: network.owner_keys,
                            entries: network.entries,
                        };
                        activity
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply activity state: {error}"))?;
                    }
                }
                UpdateData::Delta(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let delta = fora_core::cbor_de::decode_slice::<ActivityDeltaV1>(bytes.as_ref())
                            .map_err(|error| format!("decode activity delta: {error}"))?;
                        activity
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply activity delta: {error}"))?;
                    }
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    if !state_bytes.as_ref().is_empty() {
                        let network =
                            fora_core::cbor_de::decode_slice::<ActivityStateV1>(state_bytes.as_ref())
                                .map_err(|error| format!("decode activity update: {error}"))?;
                        let delta = ActivityDeltaV1 {
                            owner_keys: network.owner_keys,
                            entries: network.entries,
                        };
                        activity
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply activity state: {error}"))?;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        let delta =
                            fora_core::cbor_de::decode_slice::<ActivityDeltaV1>(delta_bytes.as_ref())
                                .map_err(|error| format!("decode activity delta: {error}"))?;
                        activity
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply activity delta: {error}"))?;
                    }
                }
                _ => {}
            }
            ACTIVITY_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.state = activity;
                    board.synced = true;
                }
            });
        }
        _ => {}
    }
    Ok(())
}

/// Reactive lookup map of `topic_id -> (freshest last_activity, max reply_count)`
/// across all loaded activity feeds of `owner`. Used by live unread counters so
/// exact unread message counts stay fresh without cloning `BoardData` or fetching
/// topic bodies.
pub fn latest_activity_summary_map_for(owner: KeySetId) -> HashMap<MessageId, (i64, u32)> {
    let boards = ACTIVITY_BOARDS.read();
    let mut best: HashMap<MessageId, (i64, u32)> = HashMap::new();
    for board in boards.values().filter(|board| board.params.owner == owner) {
        for entry in &board.state.entries {
            let tid = entry.activity.activity.topic_id;
            let ts = entry.activity.activity.last_activity;
            let replies = entry.activity.activity.reply_count;
            best.entry(tid)
                .and_modify(|cur| {
                    if ts > cur.0 {
                        cur.0 = ts;
                    }
                    if replies > cur.1 {
                        cur.1 = replies;
                    }
                })
                .or_insert((ts, replies));
        }
    }
    best
}

/// Reactive lookup map of `topic_id -> freshest last_activity` across all
/// loaded activity feeds of `owner`. Used by `DocumentTitleUpdater` so unread
/// counting avoids cloning `BoardData` or merging member/profile/moderation shards.
#[allow(dead_code)]
pub fn latest_activity_map_for(owner: KeySetId) -> HashMap<MessageId, i64> {
    latest_activity_summary_map_for(owner)
        .into_iter()
        .map(|(tid, (ts, _))| (tid, ts))
        .collect()
}

/// Non-reactive lookup for the freshest activity record for `topic_id` across
/// `parent_index` and all loaded activity feeds of `owner` (avoids cloning the
/// whole board or merging all topics in reply/approval hot paths).
pub fn latest_activity_for_peek(
    owner: KeySetId,
    parent_index: &fora_core::board_state::topics::TopicIndexV1,
    topic_id: &MessageId,
) -> Option<fora_core::board_state::topics::TopicActivityV1> {
    let mut best = parent_index
        .activity_for(topic_id)
        .map(|entry| entry.activity.clone());
    let boards = ACTIVITY_BOARDS.peek();
    for board in boards.values().filter(|board| board.params.owner == owner) {
        for entry in &board.state.entries {
            if entry.activity.activity.topic_id != *topic_id {
                continue;
            }
            let cand = &entry.activity.activity;
            let replace = best.as_ref().is_none_or(|existing| {
                cand.last_activity > existing.last_activity
                    || (cand.last_activity == existing.last_activity
                        && cand.generation > existing.generation)
            });
            if replace {
                best = Some(cand.clone());
            }
        }
    }
    best
}

/// Overlay the recent activity contract entries (board-wide and per-section)
/// on a board index. Legacy activity rows stay as a fallback for topics outside
/// the contract window.
pub fn apply_to_index(
    owner: KeySetId,
    members: &std::collections::HashSet<fora_core::board_state::member::MemberId>,
    index: &mut fora_core::board_state::topics::TopicIndexV1,
) {
    let mut by_topic: HashMap<MessageId, AuthorizedTopicActivityV1> = index
        .activity
        .iter()
        .cloned()
        .map(|entry| (entry.activity.topic_id, entry))
        .collect();
    for entry in entries_for(owner, members) {
        let topic_id = entry.activity.activity.topic_id;
        let replace = by_topic
            .get(&topic_id)
            .map(|existing| {
                entry.activity.activity.last_activity > existing.activity.last_activity
                    || (entry.activity.activity.last_activity == existing.activity.last_activity
                        && entry.activity.activity.generation
                            > existing.activity.generation)
            })
            .unwrap_or(true);
        if replace {
            by_topic.insert(topic_id, entry.activity);
        }
    }
    index.activity = by_topic.into_values().collect();
}

/// The recent entries across all loaded activity feeds (flat and per-section)
/// for `owner`. Each entry was already verified on ingress against its member
/// proof (or founding owner), so shard-only authors show up even before their
/// member shard is fetched.
fn entries_for(
    owner: KeySetId,
    members: &std::collections::HashSet<fora_core::board_state::member::MemberId>,
) -> Vec<ActivityEntryV1> {
    let owner_id = fora_core::board_state::member::MemberId::from(&owner);
    let boards = ACTIVITY_BOARDS.read();
    let mut out = Vec::new();
    for board in boards.values().filter(|board| board.params.owner == owner) {
        for entry in &board.state.entries {
            let authorized = entry
                .activity
                .signer
                .map(|signer| {
                    signer == owner_id || members.contains(&signer) || entry.proof.is_some()
                })
                .unwrap_or(false);
            if authorized {
                out.push(entry.clone());
            }
        }
    }
    out
}

pub async fn record_activity(
    owner: KeySetId,
    section: Option<SectionId>,
    topic_id: MessageId,
    part: u32,
    activity: AuthorizedTopicActivityV1,
) -> Result<(), String> {
    let proof = activity
        .signer_key
        .as_ref()
        .and_then(|signer_key| {
            crate::components::app::member_contract::build_member_proof(owner, signer_key)
        })
        .map(Box::new);
    let entry = ActivityEntryV1 {
        topic_id,
        part,
        activity,
        proof,
    };
    let params = ActivityParametersV1 { owner, section };
    let key = activity_key(owner, section);
    let contract_id = *key.id();
    let owner_keys = crate::components::app::member_contract::owner_verifying_keys_for(owner)
        .or_else(|| {
            ACTIVITY_BOARDS
                .peek()
                .get(&contract_id)
                .and_then(|board| board.state.owner_keys.clone())
        })
        .ok_or_else(|| "missing board owner verifying keys for activity feed".to_string())?;
    entry.verify(&params, &owner_keys)?;
    let (already_synced, mut next_state) = ACTIVITY_BOARDS
        .peek()
        .get(&contract_id)
        .map(|board| (board.synced, board.state.clone()))
        .unwrap_or_else(|| (false, ActivityStateV1::default()));
    let delta = ActivityDeltaV1 {
        owner_keys: Some(owner_keys),
        entries: vec![entry],
    };
    next_state
        .apply_delta(&params, &delta)
        .map_err(|error| format!("apply activity delta failed: {error}"))?;
    let now = now_ms();
    ACTIVITY_BOARDS.with_mut(|boards| {
        let board = boards.entry(contract_id).or_insert(ActivityBoard {
            params: params.clone(),
            state: ActivityStateV1::default(),
            synced: false,
            dirty: false,
            last_fetch: now,
        });
        board.state = next_state.clone();
        board.dirty = true;
        board.last_fetch = now;
    });
    evict_activity_boards(contract_id);
    #[cfg(feature = "no-sync")]
    {
        ACTIVITY_BOARDS.with_mut(|boards| {
            if let Some(board) = boards.get_mut(&contract_id) {
                board.synced = true;
                board.dirty = false;
            }
        });
        let _ = (already_synced, key, owner, section, next_state);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    if already_synced {
        send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(to_cbor_vec(&delta).into()),
        }))
        .await
        .map_err(|error| format!("send activity delta failed: {error}"))
    } else {
        // The feed contract has not been confirmed on the node yet (`load_activity`
        // is GET-only and never PUTs empty feeds). PUT creates it on first write
        // and merges additively if another peer already created it.
        let contract = activity_contract(owner, section).await?;
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state: WrappedState::new(to_cbor_vec(&next_state)),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|error| format!("put activity feed failed: {error}"))
    }
}
