//! Per-board / per-section moderation feed.
//!
//! Reporting a topic no longer rewrites the section page that holds it. On flat
//! `TopicIndex` boards reports live in `ModerationParametersV1 { owner, section: None }`;
//! on `SectionedTopicIndex` boards each section gets its own moderation feed
//! `ModerationParametersV1 { owner, section: Some(section_id) }`.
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
use fora_core::board_state::member::MemberId;
use fora_core::board_state::member_shards::verify_member_proof;
use fora_core::board_state::report_feed::{
    ModerationParametersV1, ReportFeedDeltaV1, ReportFeedStateV1,
};
use fora_core::board_state::roles::{
    resolve_signer_key, verify_moderation_authority, ModerationPower,
};
use fora_core::board_state::sections::SectionId;
use fora_core::board_state::topics::{
    AuthorizedTopicReportResolutionV1, AuthorizedTopicReportV1, TopicIndexV1, TopicReportKey,
};
use fora_core::board_state::{BoardModeV1, ChatBoardParametersV1, ChatBoardStateV1};
use fora_core::crypto::KeySetId;
use fora_core::util::verify_struct;
use std::collections::{HashMap, HashSet};

use crate::components::app::send_client_request;
use crate::constants::{contract_key_for, load_contract_code, WasmAsset};
use crate::util::to_cbor_vec;

/// Cooldown before retrying a GET for an unsynced (not yet created) feed.
const UNSYNCED_RETRY_COOLDOWN_MS: i64 = 10_000;
/// Maximum moderation feeds kept in RAM across all boards/sections (LRU evicted).
const MAX_CACHED_MODERATION_FEEDS: usize = 32;

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn evict_moderation_boards(protect: ContractInstanceId) {
    let mut evicted = Vec::new();
    MODERATION_BOARDS.with_mut(|boards| {
        while boards.len() > MAX_CACHED_MODERATION_FEEDS {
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
        crate::components::app::notify_contract_evicted("moderation_feed", id);
    }
}

#[derive(Clone)]
pub struct ModerationBoard {
    pub params: ModerationParametersV1,
    pub state: ReportFeedStateV1,
    pub synced: bool,
    /// A local report or resolution has not been confirmed by the node yet.
    pub dirty: bool,
    pub last_fetch: i64,
}

pub static MODERATION_BOARDS: GlobalSignal<HashMap<ContractInstanceId, ModerationBoard>> =
    Global::new(HashMap::new);

/// Reset cached sync/subscription flags after a WebSocket disconnect so the
/// next load/view re-subscribes without discarding cached UI state.
pub fn reset_sync_state_on_disconnect() {
    MODERATION_BOARDS.with_mut(|boards| {
        for board in boards.values_mut() {
            board.synced = false;
            board.last_fetch = 0;
        }
    });
}

pub fn moderation_key(owner: KeySetId, section: Option<SectionId>) -> ContractKey {
    let params = ModerationParametersV1 { owner, section };
    let parameters = Parameters::from(to_cbor_vec(&params));
    contract_key_for(WasmAsset::ModerationContract, parameters)
}

async fn moderation_contract(
    owner: KeySetId,
    section: Option<SectionId>,
) -> Result<ContractContainer, String> {
    let params = ModerationParametersV1 { owner, section };
    let code = load_contract_code(WasmAsset::ModerationContract).await?;
    Ok(ContractContainer::from(ContractWasmAPIVersion::V1(
        WrappedContract::new(code, Parameters::from(to_cbor_vec(&params))),
    )))
}

pub fn is_known_moderation_contract(key: &ContractInstanceId) -> bool {
    MODERATION_BOARDS.peek().contains_key(key)
}

pub fn is_moderation_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => {
            is_known_moderation_contract(key.id())
        }
        ContractResponse::NotFound { instance_id } => is_known_moderation_contract(instance_id),
        _ => false,
    }
}

pub async fn load_moderation(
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
        let key = moderation_key(owner, section);
        let contract_id = *key.id();
        let now = now_ms();
        // Read-only loads never PUT an empty feed; `record_report`/`record_resolution`
        // create it on first write. Unsynced feeds retry after the cooldown.
        let should_skip = MODERATION_BOARDS.peek().get(&contract_id).is_some_and(|board| {
            board.synced || now.saturating_sub(board.last_fetch) < UNSYNCED_RETRY_COOLDOWN_MS
        });
        if should_skip {
            return Ok(());
        }
        let params = ModerationParametersV1 { owner, section };
        MODERATION_BOARDS.with_mut(|boards| {
            let entry = boards.entry(contract_id).or_insert(ModerationBoard {
                params,
                state: ReportFeedStateV1::default(),
                synced: false,
                dirty: false,
                last_fetch: now,
            });
            entry.last_fetch = now;
        });
        evict_moderation_boards(contract_id);
        if let Err(error) = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
            key: contract_id,
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        }))
        .await
        {
            MODERATION_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(&contract_id) {
                    board.last_fetch = 0;
                }
            });
            return Err(format!("get moderation contract: {error}"));
        }
        Ok(())
    }
}

/// Load the board-wide moderation feed (`section: None`) and, for
/// `SectionedTopicIndex` boards, one feed per active section.
pub async fn load_moderation_for_board(owner: KeySetId) {
    let targets: Vec<Option<SectionId>> = {
        let boards = crate::components::app::BOARDS.peek();
        let Some(board) = boards.map.get(&owner) else {
            return;
        };
        let mut out = vec![None];
        if board.board_state.mode == BoardModeV1::SectionedTopicIndex {
            out.extend(
                board
                    .board_state
                    .sections
                    .sections
                    .iter()
                    .filter(|entry| !entry.section.deleted && entry.section.contract.is_some())
                    .map(|entry| Some(entry.section.id)),
            );
        }
        out
    };
    for section in targets {
        let _ = load_moderation(owner, section).await;
    }
}

/// Return the sections whose loaded moderation feed has an open report targeting
/// a topic not yet present in `index.entries` (e.g., living on an unloaded extra
/// section page). Allows the moderation view to load extra pages only for those
/// specific sections instead of every section on the board.
pub fn missing_report_sections(owner: KeySetId, index: &TopicIndexV1) -> Vec<SectionId> {
    let boards = MODERATION_BOARDS.read();
    let mut resolved: HashSet<TopicReportKey> = index
        .report_resolutions
        .iter()
        .map(resolution_key)
        .collect();
    for board in boards.values().filter(|board| board.params.owner == owner) {
        for entry in &board.state.resolutions {
            resolved.insert(resolution_key(entry));
        }
    }
    let mut sections = Vec::new();
    let mut seen = HashSet::new();
    for board in boards.values().filter(|board| board.params.owner == owner) {
        let Some(section) = board.params.section else {
            continue;
        };
        if seen.contains(&section) {
            continue;
        }
        let has_missing = board.state.reports.iter().any(|entry| {
            !resolved.contains(&report_key(entry))
                && index.entry(&entry.report.topic_id).is_none()
        });
        if has_missing && seen.insert(section) {
            sections.push(section);
        }
    }
    sections
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let Some(params) = MODERATION_BOARDS
                .peek()
                .get(key.id())
                .map(|board| board.params.clone())
            else {
                return Ok(());
            };
            let network = if state.as_ref().is_empty() {
                ReportFeedStateV1::default()
            } else {
                fora_core::cbor_de::decode_slice::<ReportFeedStateV1>(state.as_ref())
                    .map_err(|error| format!("decode moderation state: {error}"))?
            };
            network
                .verify(&params)
                .map_err(|error| format!("moderation state does not verify: {error}"))?;
            let mut hydrate_board: Option<(KeySetId, ReportFeedStateV1)> = None;
            MODERATION_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    // A Get can still carry the state from before our delta.
                    // The feed is additive, so merging keeps the local entry.
                    board.state = if board.dirty {
                        let mut merged = board.state.clone();
                        let delta = ReportFeedDeltaV1 {
                            owner_keys: network.owner_keys.clone(),
                            reports: network.reports.clone(),
                            resolutions: network.resolutions.clone(),
                            ownership_transfers: network.ownership_transfers.clone(),
                            image_retirements: network.image_retirements.clone(),
                            warnings: network.warnings.clone(),
                            suspensions: network.suspensions.clone(),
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
                    if params.section.is_none() {
                        hydrate_board = Some((params.owner, board.state.clone()));
                    }
                }
            });
            if let Some((owner, feed_state)) = hydrate_board {
                crate::components::app::BOARDS.with_mut(|boards| {
                    if let Some(board_data) = boards.map.get_mut(&owner) {
                        feed_state.merge_into_board_moderation(&mut board_data.board_state);
                    }
                });
            }
        }
        ContractResponse::PutResponse { key } => {
            MODERATION_BOARDS.with_mut(|boards| {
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
                    "Failed to subscribe to moderation feed {} after PutResponse: {err}",
                    key.id()
                );
            }
        }
        ContractResponse::UpdateResponse { key, .. } => {
            MODERATION_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.synced = true;
                    board.dirty = false;
                }
            });
        }
        ContractResponse::SubscribeResponse { .. } => {}
        ContractResponse::NotFound { instance_id } => {
            dioxus::logger::tracing::debug!(
                "Moderation feed contract not found on network yet: {instance_id}"
            );
            let probe_params = MODERATION_BOARDS
                .peek()
                .get(&instance_id)
                .map(|b| b.params.clone());
            if let Some(params) = probe_params {
                crate::components::app::contract_migration::maybe_start_child_probe(
                    crate::components::app::contract_migration::ContractKind::Moderation,
                    params.owner,
                    instance_id,
                    to_cbor_vec(&params),
                )
                .await;
            }
        }
        ContractResponse::UpdateNotification { key, update } => {
            let Some((params, mut state)) = MODERATION_BOARDS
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
                            fora_core::cbor_de::decode_slice::<ReportFeedStateV1>(bytes.as_ref())
                                .map_err(|error| format!("decode moderation update: {error}"))?;
                        let delta = ReportFeedDeltaV1 {
                            owner_keys: network.owner_keys,
                            reports: network.reports,
                            resolutions: network.resolutions,
                            ownership_transfers: network.ownership_transfers,
                            image_retirements: network.image_retirements,
                            warnings: network.warnings,
                            suspensions: network.suspensions,
                        };
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply moderation state: {error}"))?;
                    }
                }
                UpdateData::Delta(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let delta =
                            fora_core::cbor_de::decode_slice::<ReportFeedDeltaV1>(bytes.as_ref())
                                .map_err(|error| format!("decode moderation delta: {error}"))?;
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply moderation delta: {error}"))?;
                    }
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    if !state_bytes.as_ref().is_empty() {
                        let network = fora_core::cbor_de::decode_slice::<ReportFeedStateV1>(
                            state_bytes.as_ref(),
                        )
                        .map_err(|error| format!("decode moderation update: {error}"))?;
                        let delta = ReportFeedDeltaV1 {
                            owner_keys: network.owner_keys,
                            reports: network.reports,
                            resolutions: network.resolutions,
                            ownership_transfers: network.ownership_transfers,
                            image_retirements: network.image_retirements,
                            warnings: network.warnings,
                            suspensions: network.suspensions,
                        };
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply moderation state: {error}"))?;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        let delta = fora_core::cbor_de::decode_slice::<ReportFeedDeltaV1>(
                            delta_bytes.as_ref(),
                        )
                        .map_err(|error| format!("decode moderation delta: {error}"))?;
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply moderation delta: {error}"))?;
                    }
                }
                _ => {}
            }
            let hydrate_state = (params.section.is_none()).then(|| state.clone());
            MODERATION_BOARDS.with_mut(|boards| {
                if let Some(board) = boards.get_mut(key.id()) {
                    board.state = state;
                    board.synced = true;
                }
            });
            if let Some(feed_state) = hydrate_state {
                crate::components::app::BOARDS.with_mut(|boards| {
                    if let Some(board_data) = boards.map.get_mut(&params.owner) {
                        feed_state.merge_into_board_moderation(&mut board_data.board_state);
                    }
                });
            }
        }
        _ => {}
    }
    Ok(())
}

fn report_key(entry: &AuthorizedTopicReportV1) -> TopicReportKey {
    (
        entry.report.topic_id,
        entry.report.post_id,
        entry.report.reporter,
    )
}

fn resolution_key(entry: &AuthorizedTopicReportResolutionV1) -> TopicReportKey {
    (
        entry.resolution.topic_id,
        entry.resolution.post_id,
        entry.resolution.reporter,
    )
}

/// Overlay all loaded moderation feeds (flat and per-section) for `owner` on a
/// merged board index. A report is shown if its reporter signature verifies
/// against the board state OR its embedded `MemberProofV1` (so shard-only
/// reporters appear immediately even before their member shard is fetched);
/// a resolution requires moderation power over the topic's section.
pub fn apply_to_index(
    owner: KeySetId,
    state: &ChatBoardStateV1,
    index: &mut TopicIndexV1,
) {
    let (all_reports, all_resolutions) = {
        let boards = MODERATION_BOARDS.read();
        let mut reports = Vec::new();
        let mut resolutions = Vec::new();
        for board in boards.values().filter(|board| board.params.owner == owner) {
            reports.extend(board.state.reports.iter().cloned());
            resolutions.extend(board.state.resolutions.iter().cloned());
        }
        (reports, resolutions)
    };
    apply_reports_to_index(owner, state, index, all_reports, all_resolutions);
}

/// Non-reactive variant of `apply_to_index` for async callers.
pub(crate) fn apply_to_index_peek(
    owner: KeySetId,
    state: &ChatBoardStateV1,
    index: &mut TopicIndexV1,
) {
    let (all_reports, all_resolutions) = {
        let boards = MODERATION_BOARDS.peek();
        let mut reports = Vec::new();
        let mut resolutions = Vec::new();
        for board in boards.values().filter(|board| board.params.owner == owner) {
            reports.extend(board.state.reports.iter().cloned());
            resolutions.extend(board.state.resolutions.iter().cloned());
        }
        (reports, resolutions)
    };
    apply_reports_to_index(owner, state, index, all_reports, all_resolutions);
}

fn apply_reports_to_index(
    owner: KeySetId,
    state: &ChatBoardStateV1,
    index: &mut TopicIndexV1,
    all_reports: Vec<AuthorizedTopicReportV1>,
    all_resolutions: Vec<AuthorizedTopicReportResolutionV1>,
) {
    if all_reports.is_empty() && all_resolutions.is_empty() {
        return;
    }
    let parameters = ChatBoardParametersV1 { owner };
    let founding_owner_keys = state.founding_owner_keys(&parameters).ok();
    for entry in all_reports {
        if index.entry(&entry.report.topic_id).is_none() {
            continue;
        }
        let verified = match resolve_signer_key(state, &parameters, &entry.report.reporter, None) {
            Ok(key) => verify_struct(&entry.report, &entry.signature, &key).is_ok(),
            Err(_) => {
                founding_owner_keys.as_ref().is_some_and(|owner_keys| {
                    entry.signer_key.as_ref().is_some_and(|signer_key| {
                        MemberId::from(signer_key) == entry.report.reporter
                            && verify_struct(&entry.report, &entry.signature, signer_key).is_ok()
                            && verify_member_proof(
                                owner_keys,
                                &entry.report.reporter,
                                signer_key,
                                entry.proof.as_deref(),
                            )
                            .is_ok()
                    })
                })
            }
        };
        if !verified {
            continue;
        }
        merge_report(index, &entry);
    }
    let report_keys: std::collections::HashSet<_> =
        index.reports.iter().map(report_key).collect();
    for entry in all_resolutions {
        let key = resolution_key(&entry);
        if !report_keys.contains(&key) {
            continue;
        }
        let Some(signer_key) = entry.signer_key.as_ref() else {
            continue;
        };
        if MemberId::from(signer_key) != entry.resolution.resolved_by {
            continue;
        }
        if verify_struct(&entry.resolution, &entry.signature, signer_key).is_err() {
            continue;
        }
        let chain = index.section_of(&entry.resolution.topic_id).1;
        if verify_moderation_authority(
            state,
            &parameters,
            &entry.resolution.resolved_by,
            ModerationPower::Delete,
            &chain,
            entry.authority.as_deref(),
            fora_core::board_state::rate_limit::system_time_from_ms(
                entry.resolution.created_at,
            ),
        )
        .is_err()
        {
            continue;
        }
        merge_resolution(index, &entry);
    }
}

fn merge_report(index: &mut TopicIndexV1, entry: &AuthorizedTopicReportV1) {
    let key = report_key(entry);
    match index.reports.iter_mut().find(|existing| report_key(existing) == key) {
        Some(existing) => {
            if entry.report.generation > existing.report.generation {
                *existing = entry.clone();
            }
        }
        None => index.reports.push(entry.clone()),
    }
}

fn merge_resolution(index: &mut TopicIndexV1, entry: &AuthorizedTopicReportResolutionV1) {
    let key = resolution_key(entry);
    match index
        .report_resolutions
        .iter_mut()
        .find(|existing| resolution_key(existing) == key)
    {
        Some(existing) => {
            if entry.resolution.generation > existing.resolution.generation {
                *existing = entry.clone();
            }
        }
        None => index.report_resolutions.push(entry.clone()),
    }
}

async fn send_delta(
    owner: KeySetId,
    section: Option<SectionId>,
    mut delta: ReportFeedDeltaV1,
) -> Result<(), String> {
    let params = ModerationParametersV1 { owner, section };
    let key = moderation_key(owner, section);
    let contract_id = *key.id();
    if delta.owner_keys.is_none() {
        delta.owner_keys = crate::components::app::member_contract::owner_verifying_keys_for(owner)
            .or_else(|| {
                MODERATION_BOARDS
                    .peek()
                    .get(&contract_id)
                    .and_then(|board| board.state.owner_keys.clone())
            });
    }
    let (already_synced, mut next_state) = MODERATION_BOARDS
        .peek()
        .get(&contract_id)
        .map(|board| (board.synced, board.state.clone()))
        .unwrap_or_else(|| (false, ReportFeedStateV1::default()));
    next_state
        .apply_delta(&params, &delta)
        .map_err(|err| format!("moderation delta failed local verification: {err}"))?;
    let now = now_ms();
    MODERATION_BOARDS.with_mut(|boards| {
        let board = boards.entry(contract_id).or_insert(ModerationBoard {
            params: params.clone(),
            state: ReportFeedStateV1::default(),
            synced: false,
            dirty: false,
            last_fetch: now,
        });
        board.state = next_state.clone();
        board.dirty = true;
        board.last_fetch = now;
    });
    evict_moderation_boards(contract_id);
    #[cfg(feature = "no-sync")]
    {
        MODERATION_BOARDS.with_mut(|boards| {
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
        .map_err(|error| format!("send moderation delta failed: {error}"))
    } else {
        // The feed contract has not been confirmed on the node yet (`load_moderation`
        // is GET-only and never PUTs empty feeds). PUT creates it on first write
        // and merges additively if another peer already created it.
        let contract = moderation_contract(owner, section).await?;
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state: WrappedState::new(to_cbor_vec(&next_state)),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|error| format!("put moderation feed failed: {error}"))
    }
}

pub async fn record_report(
    owner: KeySetId,
    section: Option<SectionId>,
    report: AuthorizedTopicReportV1,
) -> Result<(), String> {
    send_delta(
        owner,
        section,
        ReportFeedDeltaV1 {
            reports: vec![report],
            resolutions: Vec::new(),
            ..Default::default()
        },
    )
    .await
}

pub async fn record_resolution(
    owner: KeySetId,
    section: Option<SectionId>,
    resolution: AuthorizedTopicReportResolutionV1,
) -> Result<(), String> {
    send_delta(
        owner,
        section,
        ReportFeedDeltaV1 {
            reports: Vec::new(),
            resolutions: vec![resolution],
            ..Default::default()
        },
    )
    .await
}

fn ownership_snapshot_for_board(
    owner: KeySetId,
) -> Vec<fora_core::board_state::ownership::AuthorizedOwnerTransfer> {
    crate::components::app::BOARDS
        .peek()
        .map
        .get(&owner)
        .map(|b| b.board_state.ownership.transfers.clone())
        .unwrap_or_default()
}

/// Publish a board-wide image retirement into `moderation-contract` (`section: None`).
pub async fn record_image_retirement(
    owner: KeySetId,
    entry: fora_core::board_state::image_retirements::AuthorizedImageRetirement,
) -> Result<(), String> {
    let ownership_transfers = ownership_snapshot_for_board(owner);
    send_delta(
        owner,
        None,
        ReportFeedDeltaV1 {
            ownership_transfers,
            image_retirements: vec![entry],
            ..Default::default()
        },
    )
    .await
}

/// Publish a member warning into `moderation-contract` (`section: None`).
pub async fn record_warning(
    owner: KeySetId,
    entry: fora_core::board_state::member_moderation::AuthorizedWarning,
) -> Result<(), String> {
    let ownership_transfers = ownership_snapshot_for_board(owner);
    send_delta(
        owner,
        None,
        ReportFeedDeltaV1 {
            ownership_transfers,
            warnings: vec![entry],
            ..Default::default()
        },
    )
    .await
}

/// Publish a member suspension (or lift) into `moderation-contract` (`section: None`).
pub async fn record_suspension(
    owner: KeySetId,
    entry: fora_core::board_state::member_moderation::AuthorizedSuspension,
) -> Result<(), String> {
    let ownership_transfers = ownership_snapshot_for_board(owner);
    send_delta(
        owner,
        None,
        ReportFeedDeltaV1 {
            ownership_transfers,
            suspensions: vec![entry],
            ..Default::default()
        },
    )
    .await
}
