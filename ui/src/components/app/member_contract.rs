//! Sharded per-board member directory client.
//!
//! Members live in `MEMBER_SHARD_COUNT` deterministic bucket contracts
//! addressed by `MemberShardParametersV1 { owner, bucket }`. On board open
//! only the current user's bucket is loaded; views that enumerate the full
//! member list (Members, Manage) load the remaining buckets lazily on demand.

use dioxus::prelude::*;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion, Parameters,
    UpdateData, WrappedContract,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::WrappedState;
use fora_core::board_state::member::{AuthorizedMember, MemberId, MembersV1};
use fora_core::board_state::member_shards::{
    member_shard_bucket, merge_into_members, MemberProofV1, MemberShardDeltaV1, MemberShardEntryV1,
    MemberShardParametersV1, MemberShardStateV1, MEMBER_SHARD_COUNT,
};
use fora_core::board_state::ownership::AuthorizedOwnerTransfer;
use fora_core::board_state::{ChatBoardParametersV1, ChatBoardStateV1};
use fora_core::crypto::{KeySetId, VerifyingKeySet};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

use crate::components::app::send_client_request;
use crate::constants::{contract_key_for, load_contract_code, WasmAsset};
use crate::util::to_cbor_vec;

/// Cooldown before retrying an in-flight GET for an unsynced shard.
const UNSYNCED_RETRY_COOLDOWN_MS: i64 = 10_000;
/// Cooldown before retrying a targeted GET for a shard that returned NotFound.
const TARGETED_NOT_FOUND_COOLDOWN_MS: i64 = 15_000;
/// Cooldown before retrying a full-directory scan GET for an empty/NotFound shard.
const FULL_SCAN_NOT_FOUND_COOLDOWN_MS: i64 = 60_000;
/// Maximum populated member shard buckets kept in RAM across all boards
/// (must be >= `MEMBER_SHARD_COUNT` so a full scan never evicts its own board).
const MAX_CACHED_MEMBER_SHARDS: usize = 128;
/// Maximum pending/negative-cache fetch records tracked outside reactive signals.
const MAX_PENDING_MEMBER_SHARD_FETCHES: usize = 512;

#[derive(Clone)]
struct PendingMemberShardFetch {
    params: MemberShardParametersV1,
    last_fetch: i64,
    not_found_at: Option<i64>,
}

static PENDING_MEMBER_SHARDS: LazyLock<
    Mutex<HashMap<ContractInstanceId, PendingMemberShardFetch>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

#[derive(Default, Clone, Copy)]
struct MemberSelfHealState {
    in_flight: bool,
    last_attempt_ms: i64,
    attempts: u32,
}

static SELF_HEALED_MEMBERS: LazyLock<Mutex<HashMap<(KeySetId, MemberId), MemberSelfHealState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn self_heal_cooldown_ms(attempts: u32) -> i64 {
    let shift = attempts.saturating_sub(1).min(3);
    (5_000_i64 << shift).min(60_000)
}

/// If the current user has a local `AuthorizedMember` for `owner` whose bucket is
/// `bucket`, but the synced (or `NotFound`) member shard on Freenet does not
/// contain an entry for them yet (e.g. after a transient network drop on create
/// or join), re-broadcast it automatically with exponential backoff on failure.
pub fn maybe_self_heal_own_membership(owner: KeySetId, bucket: u16) {
    let candidate = {
        let boards = crate::components::app::BOARDS.peek();
        boards.map.get(&owner).and_then(|board| {
            if board.spectator || board.is_placeholder_state() {
                return None;
            }
            let self_vk = board.self_sk.verifying_key();
            let self_id = MemberId::from(&self_vk);
            let current_owner_id = board.current_owner_id();
            if self_id == current_owner_id || self_id == owner.to_member_id() {
                return None;
            }
            if member_shard_bucket(&self_id) != bucket {
                return None;
            }
            let auth_member = board
                .self_authorized_member
                .as_ref()
                .filter(|m| m.member.id() == self_id)
                .cloned()
                .or_else(|| {
                    board
                        .board_state
                        .members
                        .members
                        .iter()
                        .find(|m| m.member.id() == self_id)
                        .cloned()
                })?;
            let entry = build_member_shard_entry(board, auth_member);
            Some((self_id, entry))
        })
    };
    let Some((self_id, entry)) = candidate else {
        return;
    };
    let key = member_shard_key(owner, bucket);
    let already_in_shard = MEMBER_SHARDS
        .peek()
        .get(key.id())
        .is_some_and(|shard| {
            shard
                .state
                .entries
                .iter()
                .any(|e| e.member_id() == self_id)
        });
    if already_in_shard {
        if let Ok(mut map) = SELF_HEALED_MEMBERS.lock() {
            map.remove(&(owner, self_id));
        }
        return;
    }
    let now = now_ms();
    let should_heal = SELF_HEALED_MEMBERS
        .lock()
        .map(|mut map| {
            let st = map.entry((owner, self_id)).or_default();
            if st.in_flight {
                return false;
            }
            if st.attempts > 0 && now.saturating_sub(st.last_attempt_ms) < self_heal_cooldown_ms(st.attempts) {
                return false;
            }
            st.in_flight = true;
            st.last_attempt_ms = now;
            st.attempts = st.attempts.saturating_add(1);
            true
        })
        .unwrap_or(false);
    if !should_heal {
        return;
    }
    crate::util::safe_spawn_local(async move {
        let res = record_member(owner, entry).await;
        if let Ok(mut map) = SELF_HEALED_MEMBERS.lock() {
            if let Some(st) = map.get_mut(&(owner, self_id)) {
                st.in_flight = false;
            }
        }
        match res {
            Ok(()) => {
                dioxus::logger::tracing::info!(
                    "Self-healed missing own membership in member shard for {owner}"
                );
            }
            Err(err) => {
                dioxus::logger::tracing::debug!(
                    "Member self-heal publish skipped/failed for {owner}: {err}"
                );
            }
        }
    });
}

/// Called when a legacy migration backward probe for a member shard finishes
/// without finding any older generation on Freenet.
pub fn on_legacy_probe_exhausted(params_bytes: &[u8]) {
    if let Ok(params) = fora_core::cbor_de::decode_slice::<MemberShardParametersV1>(params_bytes) {
        if params.page == 0 {
            maybe_self_heal_own_membership(params.owner, params.bucket);
        }
    }
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn evict_member_shards(protect: ContractInstanceId) {
    let mut evicted = Vec::new();
    MEMBER_SHARDS.with_mut(|shards| {
        while shards.len() > MAX_CACHED_MEMBER_SHARDS {
            let victim = shards
                .iter()
                .filter(|(id, board)| **id != protect && !board.dirty)
                .min_by_key(|(_, board)| {
                    (
                        board.synced,
                        !board.state.entries.is_empty(),
                        board.last_fetch,
                    )
                })
                .map(|(id, _)| *id);
            match victim {
                Some(id) => {
                    shards.remove(&id);
                    evicted.push(id);
                }
                None => break,
            }
        }
    });
    for id in evicted {
        crate::components::app::notify_contract_evicted("member_shard", id);
    }
}

#[derive(Clone)]
pub struct MemberShardBoard {
    pub params: MemberShardParametersV1,
    pub state: MemberShardStateV1,
    pub synced: bool,
    /// A local member record has not been confirmed by the node yet.
    pub dirty: bool,
    pub last_fetch: i64,
}

pub static MEMBER_SHARDS: GlobalSignal<HashMap<ContractInstanceId, MemberShardBoard>> =
    Global::new(HashMap::new);

/// Reset cached sync/subscription flags after a WebSocket disconnect so the
/// next load/view re-subscribes without discarding cached UI state.
pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut pending) = PENDING_MEMBER_SHARDS.lock() {
        pending.clear();
    }
    if let Ok(mut healed) = SELF_HEALED_MEMBERS.lock() {
        healed.clear();
    }
    MEMBER_SHARDS.with_mut(|shards| {
        for board in shards.values_mut() {
            board.synced = false;
            board.last_fetch = 0;
        }
    });
}

/// Look up the founding board owner's full [`VerifyingKeySet`] from local board state.
pub fn owner_verifying_keys_for(owner: KeySetId) -> Option<VerifyingKeySet> {
    crate::components::app::BOARDS
        .peek()
        .map
        .get(&owner)
        .and_then(|board| board.owner_verifying_keys())
}

pub fn member_shard_key_page(owner: KeySetId, bucket: u16, page: u32) -> ContractKey {
    let params = MemberShardParametersV1::with_page(owner, bucket, page);
    let parameters = Parameters::from(to_cbor_vec(&params));
    contract_key_for(WasmAsset::MemberContract, parameters)
}

pub fn member_shard_key(owner: KeySetId, bucket: u16) -> ContractKey {
    member_shard_key_page(owner, bucket, 0)
}

async fn member_shard_contract(
    owner: KeySetId,
    bucket: u16,
) -> Result<ContractContainer, String> {
    let params = MemberShardParametersV1::new(owner, bucket);
    let code = load_contract_code(WasmAsset::MemberContract).await?;
    Ok(ContractContainer::from(ContractWasmAPIVersion::V1(
        WrappedContract::new(code, Parameters::from(to_cbor_vec(&params))),
    )))
}

pub fn is_known_member_contract(key: &ContractInstanceId) -> bool {
    MEMBER_SHARDS.peek().contains_key(key)
        || PENDING_MEMBER_SHARDS
            .lock()
            .ok()
            .is_some_and(|pending| pending.contains_key(key))
}

pub fn is_member_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => {
            is_known_member_contract(key.id())
        }
        ContractResponse::NotFound { instance_id } => is_known_member_contract(instance_id),
        _ => false,
    }
}

async fn load_member_shard_inner(
    owner: KeySetId,
    bucket: u16,
    not_found_cooldown_ms: i64,
) -> Result<(), String> {
    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, bucket, not_found_cooldown_ms);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if bucket >= MEMBER_SHARD_COUNT {
            return Err(format!("member shard bucket {bucket} out of range"));
        }
        let key = member_shard_key(owner, bucket);
        let contract_id = *key.id();
        let now = now_ms();
        // Read-only loads never PUT an empty shard contract; only `record_member`
        // creates a shard on demand. Skip buckets that are already synced or were
        // requested/confirmed-missing within their cooldown window.
        if MEMBER_SHARDS
            .peek()
            .get(&contract_id)
            .is_some_and(|board| board.synced)
        {
            return Ok(());
        }
        let params = MemberShardParametersV1::new(owner, bucket);
        {
            let mut pending = PENDING_MEMBER_SHARDS
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            if let Some(existing) = pending.get(&contract_id) {
                if let Some(nf_at) = existing.not_found_at {
                    if now.saturating_sub(nf_at) < not_found_cooldown_ms {
                        return Ok(());
                    }
                } else if now.saturating_sub(existing.last_fetch) < UNSYNCED_RETRY_COOLDOWN_MS {
                    return Ok(());
                }
            }
            pending.insert(
                contract_id,
                PendingMemberShardFetch {
                    params,
                    last_fetch: now,
                    not_found_at: None,
                },
            );
            while pending.len() > MAX_PENDING_MEMBER_SHARD_FETCHES {
                let victim = pending
                    .iter()
                    .filter(|(id, _)| **id != contract_id)
                    .min_by_key(|(_, entry)| entry.last_fetch)
                    .map(|(id, _)| *id);
                match victim {
                    Some(id) => {
                        pending.remove(&id);
                    }
                    None => break,
                }
            }
        }
        if let Err(error) = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
            key: contract_id,
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        }))
        .await
        {
            if let Ok(mut pending) = PENDING_MEMBER_SHARDS.lock() {
                pending.remove(&contract_id);
            }
            return Err(format!("get member shard {bucket}: {error}"));
        }
        Ok(())
    }
}

pub async fn load_member_shard(owner: KeySetId, bucket: u16) -> Result<(), String> {
    load_member_shard_inner(owner, bucket, TARGETED_NOT_FOUND_COOLDOWN_MS).await
}

/// Load only the buckets that contain the given member ids.
pub async fn load_member_shards_for(
    owner: KeySetId,
    ids: impl IntoIterator<Item = MemberId>,
) {
    let buckets: HashSet<u16> = ids
        .into_iter()
        .map(|id| member_shard_bucket(&id))
        .collect();
    for bucket in buckets {
        let _ = load_member_shard(owner, bucket).await;
    }
}

/// Lazily load all buckets of a board (GET-only, no PUT of empty contracts),
/// used by views that display or select from the full member directory. Already
/// synced buckets and recently requested/missing buckets are skipped.
pub async fn load_all_member_shards(owner: KeySetId) {
    for bucket in 0..MEMBER_SHARD_COUNT {
        let _ = load_member_shard_inner(owner, bucket, FULL_SCAN_NOT_FOUND_COOLDOWN_MS).await;
    }
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let pending_params = PENDING_MEMBER_SHARDS
                .lock()
                .ok()
                .and_then(|mut pending| pending.remove(key.id()))
                .map(|entry| entry.params);
            let params = MEMBER_SHARDS
                .peek()
                .get(key.id())
                .map(|board| board.params.clone())
                .or(pending_params)
                .ok_or_else(|| "unknown member shard key".to_string())?;
            let network = if state.as_ref().is_empty() {
                MemberShardStateV1::default()
            } else {
                fora_core::cbor_de::decode_slice::<MemberShardStateV1>(state.as_ref())
                    .map_err(|error| format!("decode member shard state: {error}"))?
            };
            network
                .verify(&params)
                .map_err(|error| format!("member shard state does not verify: {error}"))?;
            let now = now_ms();
            MEMBER_SHARDS.with_mut(|shards| {
                let board = shards.entry(*key.id()).or_insert_with(|| MemberShardBoard {
                    params: params.clone(),
                    state: MemberShardStateV1::default(),
                    synced: false,
                    dirty: false,
                    last_fetch: now,
                });
                board.state = if board.dirty {
                    let mut merged = board.state.clone();
                    let delta = MemberShardDeltaV1 {
                        owner_keys: network.owner_keys.clone(),
                        entries: network.entries.clone(),
                        ownership_transfers: network.ownership_transfers.clone(),
                        board_config: network.board_config.clone(),
                        grandfathered_ids: network.grandfathered_ids.clone(),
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
                board.last_fetch = now;
            });
            evict_member_shards(*key.id());
            maybe_upgrade_self_from_shard(params.owner, *key.id());
            if params.page == 0 {
                maybe_self_heal_own_membership(params.owner, params.bucket);
            }
        }
        ContractResponse::NotFound { instance_id } => {
            let now = now_ms();
            let probe_params = PENDING_MEMBER_SHARDS
                .lock()
                .ok()
                .and_then(|mut pending| {
                    pending.get_mut(&instance_id).map(|entry| {
                        entry.not_found_at = Some(now);
                        entry.last_fetch = now;
                        entry.params.clone()
                    })
                })
                .or_else(|| {
                    MEMBER_SHARDS
                        .peek()
                        .get(&instance_id)
                        .map(|b| b.params.clone())
                });
            dioxus::logger::tracing::debug!(
                "Member shard contract not found on network (empty bucket): {instance_id}"
            );
            if let Some(params) = probe_params {
                crate::components::app::contract_migration::maybe_start_child_probe(
                    crate::components::app::contract_migration::ContractKind::Member,
                    params.owner,
                    instance_id,
                    to_cbor_vec(&params),
                )
                .await;
                if params.page == 0
                    && !crate::components::app::contract_migration::is_probe_active(
                        crate::components::app::contract_migration::ContractKind::Member,
                        instance_id,
                    )
                {
                    maybe_self_heal_own_membership(params.owner, params.bucket);
                }
            }
        }
        ContractResponse::PutResponse { key } => {
            MEMBER_SHARDS.with_mut(|shards| {
                if let Some(board) = shards.get_mut(key.id()) {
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
                    "Failed to subscribe to member shard {} after PutResponse: {err}",
                    key.id()
                );
            }
        }
        ContractResponse::UpdateResponse { key, .. } => {
            MEMBER_SHARDS.with_mut(|shards| {
                if let Some(board) = shards.get_mut(key.id()) {
                    board.synced = true;
                    board.dirty = false;
                }
            });
        }
        ContractResponse::SubscribeResponse { .. } => {}
        ContractResponse::UpdateNotification { key, update } => {
            let (params, mut state) = MEMBER_SHARDS
                .peek()
                .get(key.id())
                .map(|board| (board.params.clone(), board.state.clone()))
                .ok_or_else(|| "unknown member shard key".to_string())?;
            match update {
                UpdateData::State(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let network =
                            fora_core::cbor_de::decode_slice::<MemberShardStateV1>(bytes.as_ref())
                                .map_err(|error| format!("decode member shard update: {error}"))?;
                        let delta = MemberShardDeltaV1 {
                            owner_keys: network.owner_keys,
                            entries: network.entries,
                            ownership_transfers: network.ownership_transfers,
                            board_config: network.board_config,
                            grandfathered_ids: network.grandfathered_ids,
                        };
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply member shard state: {error}"))?;
                    }
                }
                UpdateData::Delta(bytes) => {
                    if !bytes.as_ref().is_empty() {
                        let delta =
                            fora_core::cbor_de::decode_slice::<MemberShardDeltaV1>(bytes.as_ref())
                                .map_err(|error| format!("decode member shard delta: {error}"))?;
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply member shard delta: {error}"))?;
                    }
                }
                UpdateData::StateAndDelta {
                    state: state_bytes,
                    delta: delta_bytes,
                } => {
                    if !state_bytes.as_ref().is_empty() {
                        let network = fora_core::cbor_de::decode_slice::<MemberShardStateV1>(
                            state_bytes.as_ref(),
                        )
                        .map_err(|error| format!("decode member shard update: {error}"))?;
                        let delta = MemberShardDeltaV1 {
                            owner_keys: network.owner_keys,
                            entries: network.entries,
                            ownership_transfers: network.ownership_transfers,
                            board_config: network.board_config,
                            grandfathered_ids: network.grandfathered_ids,
                        };
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply member shard state: {error}"))?;
                    }
                    if !delta_bytes.as_ref().is_empty() {
                        let delta = fora_core::cbor_de::decode_slice::<MemberShardDeltaV1>(
                            delta_bytes.as_ref(),
                        )
                        .map_err(|error| format!("decode member shard delta: {error}"))?;
                        state
                            .apply_delta(&params, &delta)
                            .map_err(|error| format!("apply member shard delta: {error}"))?;
                    }
                }
                _ => {}
            }
            MEMBER_SHARDS.with_mut(|shards| {
                if let Some(board) = shards.get_mut(key.id()) {
                    board.state = state;
                    board.synced = true;
                }
            });
            maybe_upgrade_self_from_shard(params.owner, *key.id());
        }
        _ => {}
    }
    Ok(())
}

/// Overlay verified entries from all loaded member shards of `owner` onto
/// `target`.
pub fn apply_to_members(
    owner: KeySetId,
    board: &ChatBoardStateV1,
    target: &mut MembersV1,
) {
    let entries: Vec<MemberShardEntryV1> = {
        let shards = MEMBER_SHARDS.read();
        shards
            .values()
            .filter(|shard| shard.params.owner == owner)
            .flat_map(|shard| shard.state.entries.iter().cloned())
            .collect()
    };
    if entries.is_empty() {
        return;
    }
    let params = ChatBoardParametersV1 { owner };
    merge_into_members(&entries, board, &params, target);
}

/// Find a specific member entry (with its invite chain and invite token) in
/// the loaded shard for `member_id`.
pub fn find_member_entry(
    owner: KeySetId,
    member_id: MemberId,
) -> Option<MemberShardEntryV1> {
    let bucket = member_shard_bucket(&member_id);
    let key = member_shard_key(owner, bucket);
    MEMBER_SHARDS
        .read()
        .get(key.id())
        .and_then(|shard| {
            shard
                .state
                .entries
                .iter()
                .find(|entry| entry.member_id() == member_id)
                .cloned()
        })
}

/// Non-reactive lookup of a cached member shard entry (safe inside async tasks).
pub fn cached_member_entry(
    owner: KeySetId,
    member_id: MemberId,
) -> Option<MemberShardEntryV1> {
    if dioxus::core::Runtime::try_current().is_none() {
        return None;
    }
    let bucket = member_shard_bucket(&member_id);
    let key = member_shard_key(owner, bucket);
    MEMBER_SHARDS
        .peek()
        .get(key.id())
        .and_then(|shard| {
            shard
                .state
                .entries
                .iter()
                .find(|entry| entry.member_id() == member_id)
                .cloned()
        })
}

/// Build the list of `AuthorizedMember` records (target plus any missing
/// invite-chain ancestors) needed to materialize a shard-only member on the
/// parent board (e.g. before promoting them to admin or assigning a role).
pub fn records_for_parent_board(
    owner: KeySetId,
    board: &ChatBoardStateV1,
    member_id: MemberId,
) -> Vec<AuthorizedMember> {
    let already_present: HashSet<MemberId> = board
        .members
        .members
        .iter()
        .map(|member| member.member.id())
        .collect();
    if already_present.contains(&member_id) {
        return Vec::new();
    }
    let Some(entry) = find_member_entry(owner, member_id) else {
        return Vec::new();
    };
    let mut records = Vec::new();
    for ancestor in entry.invite_chain {
        if !already_present.contains(&ancestor.member.id()) {
            records.push(ancestor);
        }
    }
    records.push(entry.member);
    records
}

/// Collect the board's ownership transfer chain plus any admin records needed
/// to verify admin-quorum succession transfers inside standalone contracts.
pub fn ownership_proof_for(
    board: &crate::board_data::BoardData,
) -> Vec<AuthorizedOwnerTransfer> {
    board.board_state.ownership.transfers.clone()
}

/// Build a self-verifying `MemberShardEntryV1` from `board` for `member`,
/// including invite chain, invite token, and any ownership transfer proof.
pub fn build_member_shard_entry(
    board: &crate::board_data::BoardData,
    member: AuthorizedMember,
) -> MemberShardEntryV1 {
    let ownership_transfers = ownership_proof_for(board);
    let is_self_open_join = member.member.invited_by == member.member.id()
        && member.member.join_proof.is_none()
        && member.member.open_join.is_some();
    let invite_chain = if member.member.join_proof.is_some() || is_self_open_join {
        Vec::new()
    } else if board
        .self_authorized_member
        .as_ref()
        .is_some_and(|self_m| self_m.member.id() == member.member.id())
        && !board.invite_chain.is_empty()
    {
        board.invite_chain.clone()
    } else if !board.is_active_owner() && member.member.invited_by == board.self_sk.member_id() {
        // When a non-owner full member sponsors or invites someone, build the
        // authoritative ancestor chain starting from their own promoted/invited
        // record (preferring `self_authorized_member` and member shard cache over
        // any potentially stale self-open-join record in `board.board_state.members`).
        let self_id = board.self_sk.member_id();
        let cached_self = cached_member_entry(board.owner_vk, self_id);
        let self_rec = board
            .self_authorized_member
            .clone()
            .filter(|m| m.member.invited_by != m.member.id() || m.member.join_proof.is_some())
            .or_else(|| {
                cached_self
                    .as_ref()
                    .map(|e| e.member.clone())
                    .filter(|m| m.member.invited_by != m.member.id() || m.member.join_proof.is_some())
            })
            .or_else(|| {
                board
                    .board_state
                    .members
                    .members
                    .iter()
                    .find(|m| m.member.id() == self_id)
                    .cloned()
            });
        let mut chain = Vec::new();
        if let Some(sr) = self_rec {
            let ancestors = if !board.invite_chain.is_empty() {
                board.invite_chain.clone()
            } else if let Some(cached_anc) = cached_self
                .as_ref()
                .map(|e| e.invite_chain.clone())
                .filter(|c| !c.is_empty())
            {
                cached_anc
            } else {
                board
                    .board_state
                    .members
                    .get_invite_chain(
                        &sr,
                        &board.board_state,
                        &ChatBoardParametersV1 { owner: board.owner_vk },
                    )
                    .unwrap_or_default()
            };
            chain.push(sr);
            for anc in ancestors {
                if !chain.iter().any(|x| x.member.id() == anc.member.id()) {
                    chain.push(anc);
                }
            }
        }
        chain
    } else {
        board
            .board_state
            .members
            .get_invite_chain(
                &member,
                &board.board_state,
                &ChatBoardParametersV1 { owner: board.owner_vk },
            )
            .unwrap_or_default()
    };
    let invite_token = member
        .member
        .join_proof
        .as_ref()
        .or_else(|| {
            invite_chain
                .iter()
                .find_map(|anc| anc.member.join_proof.as_ref())
        })
        .and_then(|proof| {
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
        grandfathered_proof_for(board.owner_vk, member.member.id())
    } else {
        None
    };
    MemberShardEntryV1 {
        member,
        invite_chain,
        invite_token,
        ownership_transfers,
        board_config,
        grandfathered_proof,
    }
}

/// If the loaded shard contains a promoted/invited full-member record for this
/// device's active `self_sk` on `owner`, upgrade `board.self_authorized_member`
/// and `board.invite_chain` automatically so the member seamlessly enjoys full
/// promoted status without rejoining.
fn maybe_upgrade_self_from_shard(owner: KeySetId, shard_id: ContractInstanceId) {
    let self_id = crate::components::app::BOARDS
        .peek()
        .map
        .get(&owner)
        .and_then(|board| {
            let current = board.self_authorized_member.as_ref()?;
            let id = board.self_sk.member_id();
            let is_open_join = current.member.invited_by == id
                && current.member.join_proof.is_none()
                && current.member.open_join.is_some();
            is_open_join.then_some(id)
        });
    let Some(self_id) = self_id else {
        return;
    };
    let promoted = MEMBER_SHARDS.peek().get(&shard_id).and_then(|shard| {
        shard
            .state
            .entries
            .iter()
            .find(|e| e.member_id() == self_id && !e.is_self_open_join())
            .cloned()
    });
    let Some(promoted) = promoted else {
        return;
    };
    crate::components::app::BOARDS.with_mut(|boards| {
        if let Some(board) = boards.map.get_mut(&owner) {
            board.self_authorized_member = Some(promoted.member);
            board.invite_chain = promoted.invite_chain;
        }
    });
}

/// Compute a BLAKE3 Merkle inclusion proof for `member_id` from the cached
/// `grandfathered_ids` list of its member shard, if grandfathered under the
/// board's current `Configuration::open_join_grandfathered_roots`.
pub fn grandfathered_proof_for(
    owner: KeySetId,
    member_id: MemberId,
) -> Option<fora_core::board_state::identity_proof::OpenJoinMerkleProofV1> {
    let bucket = member_shard_bucket(&member_id);
    let key = member_shard_key(owner, bucket);
    let shards = MEMBER_SHARDS.peek();
    let shard = shards.get(key.id())?;
    if shard.state.grandfathered_ids.is_empty() {
        return None;
    }
    fora_core::board_state::identity_proof::build_open_join_merkle_proof(
        &shard.state.grandfathered_ids,
        &member_id,
    )
}

/// Collect all currently-loaded unpromoted self-signed open-join members on
/// `owner` (from both the 64 member shards and inline `board_state.members`),
/// grouped by shard bucket.
pub fn collect_open_join_members_by_bucket(
    owner: KeySetId,
    board: &crate::board_data::BoardData,
) -> std::collections::BTreeMap<u16, Vec<MemberId>> {
    let mut full_ids: HashSet<MemberId> = HashSet::new();
    let mut oj_ids: HashSet<MemberId> = HashSet::new();
    let banned: HashSet<MemberId> = board
        .board_state
        .bans
        .0
        .iter()
        .map(|b| b.ban.banned_user)
        .collect();

    for m in &board.board_state.members.members {
        let id = m.member.id();
        if m.member.invited_by == id && m.member.join_proof.is_none() && m.member.open_join.is_some()
        {
            oj_ids.insert(id);
        } else {
            full_ids.insert(id);
        }
    }
    let shards = MEMBER_SHARDS.peek();
    for bucket in 0..MEMBER_SHARD_COUNT {
        let key = member_shard_key(owner, bucket);
        if let Some(shard) = shards.get(key.id()) {
            for entry in &shard.state.entries {
                if entry.is_self_open_join() {
                    oj_ids.insert(entry.member_id());
                } else {
                    full_ids.insert(entry.member_id());
                }
            }
            for gf_id in &shard.state.grandfathered_ids {
                oj_ids.insert(*gf_id);
            }
        }
    }
    // Also include unpromoted open-join authors/participants from loaded section
    // pages and topics so existing contributors stay grandfathered even if a
    // shard purged them during an earlier policy change.
    for sec in crate::components::app::section_contract::SECTION_BOARDS
        .peek()
        .values()
        .filter(|s| s.params.owner == owner)
    {
        for m in &sec.state.authors {
            let id = m.member.id();
            if crate::util::open_join::is_self_open_join_member(m) {
                oj_ids.insert(id);
            } else {
                full_ids.insert(id);
            }
        }
    }
    for conv in crate::components::app::topic_contract::TOPIC_CACHE
        .peek()
        .values()
        .filter(|c| c.params.board_owner == owner)
    {
        for p in conv.state.participants() {
            let m = &p.record.certificate.member;
            let id = m.member.id();
            if crate::util::open_join::is_self_open_join_member(m) {
                oj_ids.insert(id);
            } else {
                full_ids.insert(id);
            }
        }
    }
    let mut by_bucket: std::collections::BTreeMap<u16, Vec<MemberId>> =
        std::collections::BTreeMap::new();
    for id in oj_ids {
        if full_ids.contains(&id) || banned.contains(&id) {
            continue;
        }
        let bucket = member_shard_bucket(&id);
        by_bucket.entry(bucket).or_default().push(id);
    }
    for ids in by_bucket.values_mut() {
        *ids = fora_core::board_state::identity_proof::canonical_sorted_member_ids(ids);
    }
    by_bucket
}

/// Push an updated owner-signed `Configuration` (and per-bucket grandfathered
/// IDs) to every synced or affected member shard so unapproved open-join bots
/// are deterministically purged and grandfathered members receive their list.
pub async fn publish_open_join_policy_to_shards(
    owner: KeySetId,
    auth_cfg: fora_core::board_state::configuration::AuthorizedConfigurationV1,
    ownership_transfers: Vec<AuthorizedOwnerTransfer>,
    grandfathered_by_bucket: std::collections::BTreeMap<u16, Vec<MemberId>>,
) -> Result<usize, String> {
    let owner_keys = owner_verifying_keys_for(owner)
        .ok_or_else(|| "missing board owner verifying keys for member shard policy push".to_string())?;
    let mut updated = 0usize;
    for bucket in 0..MEMBER_SHARD_COUNT {
        let key = member_shard_key(owner, bucket);
        let contract_id = *key.id();
        let gf_ids = grandfathered_by_bucket
            .get(&bucket)
            .cloned()
            .unwrap_or_default();
        let existing = MEMBER_SHARDS.peek().get(&contract_id).cloned();
        let should_push = !gf_ids.is_empty()
            || existing.as_ref().is_some_and(|s| {
                s.synced
                    && (!s.state.entries.is_empty()
                        || !s.state.grandfathered_ids.is_empty()
                        || s.state.board_config.is_some())
            });
        if !should_push {
            continue;
        }
        let params = MemberShardParametersV1::new(owner, bucket);
        let (already_synced, mut next_state) = existing
            .map(|b| (b.synced, b.state))
            .unwrap_or_else(|| (false, MemberShardStateV1::default()));
        let delta = MemberShardDeltaV1 {
            owner_keys: Some(owner_keys.clone()),
            entries: Vec::new(),
            ownership_transfers: ownership_transfers.clone(),
            board_config: Some(auth_cfg.clone()),
            grandfathered_ids: gf_ids,
        };
        if let Err(err) = next_state.apply_delta(&params, &delta) {
            dioxus::logger::tracing::warn!(
                "Skipping member shard bucket {bucket} policy update: {err}"
            );
            continue;
        }
        let now = now_ms();
        MEMBER_SHARDS.with_mut(|shards| {
            let board = shards.entry(contract_id).or_insert(MemberShardBoard {
                params: params.clone(),
                state: MemberShardStateV1::default(),
                synced: false,
                dirty: false,
                last_fetch: now,
            });
            board.state = next_state.clone();
            board.dirty = true;
            board.last_fetch = now;
        });
        #[cfg(not(feature = "no-sync"))]
        {
            if already_synced {
                let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
                    key,
                    data: UpdateData::Delta(to_cbor_vec(&delta).into()),
                }))
                .await;
            } else if let Ok(contract) = member_shard_contract(owner, bucket).await {
                let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
                    contract,
                    state: WrappedState::new(to_cbor_vec(&next_state)),
                    related_contracts: Default::default(),
                    subscribe: false,
                    blocking_subscribe: false,
                }))
                .await;
            }
        }
        #[cfg(feature = "no-sync")]
        {
            let _ = already_synced;
            MEMBER_SHARDS.with_mut(|shards| {
                if let Some(board) = shards.get_mut(&contract_id) {
                    board.synced = true;
                    board.dirty = false;
                }
            });
        }
        updated += 1;
    }
    Ok(updated)
}

/// Build a standalone `MemberProofV1` for `signer_vk` on board `owner`.
/// Returns `None` for the founding board owner (who needs no proof).
pub fn build_member_proof(owner: KeySetId, signer_vk: &VerifyingKeySet) -> Option<MemberProofV1> {
    let signer_id = MemberId::from(signer_vk);
    if signer_id == owner.to_member_id() {
        return None;
    }
    let boards = crate::components::app::BOARDS.peek();
    let board = boards.map.get(&owner)?;
    let ownership_transfers = ownership_proof_for(board);
    if ownership_transfers
        .iter()
        .any(|transfer| &transfer.transfer.to_key == signer_vk)
    {
        return Some(MemberProofV1 {
            ownership_transfers,
            membership: None,
        });
    }
    let entry = cached_member_entry(owner, signer_id)
        .map(|mut existing| {
            if existing.ownership_transfers.is_empty() && !ownership_transfers.is_empty() {
                existing.ownership_transfers = ownership_transfers.clone();
            }
            existing
        })
        .or_else(|| {
            board
                .self_authorized_member
                .as_ref()
                .filter(|member| &member.member.member_vk == signer_vk)
                .cloned()
                .map(|member| build_member_shard_entry(board, member))
        })
        .or_else(|| {
            board
                .board_state
                .members
                .members
                .iter()
                .find(|member| &member.member.member_vk == signer_vk)
                .cloned()
                .map(|member| build_member_shard_entry(board, member))
        })?;
    Some(MemberProofV1 {
        ownership_transfers,
        membership: Some(Box::new(entry)),
    })
}

/// Whether `member_id` is already present in its local member shard and
/// confirmed by the node.
pub fn is_member_synced_in_shard(owner: KeySetId, member_id: MemberId) -> bool {
    let bucket = member_shard_bucket(&member_id);
    let key = member_shard_key(owner, bucket);
    MEMBER_SHARDS.peek().get(key.id()).is_some_and(|shard| {
        shard.synced
            && !shard.dirty
            && shard
                .state
                .entries
                .iter()
                .any(|entry| entry.member_id() == member_id)
    })
}

/// Publish one member entry into its deterministic shard contract.
pub async fn record_member(owner: KeySetId, entry: MemberShardEntryV1) -> Result<(), String> {
    let bucket = member_shard_bucket(&entry.member_id());
    let params = MemberShardParametersV1::new(owner, bucket);
    let key = member_shard_key(owner, bucket);
    let contract_id = *key.id();
    let owner_keys = owner_verifying_keys_for(owner)
        .or_else(|| {
            MEMBER_SHARDS
                .peek()
                .get(&contract_id)
                .and_then(|board| board.state.owner_keys.clone())
        })
        .ok_or_else(|| "missing board owner verifying keys for member shard".to_string())?;
    entry.verify(&params, &owner_keys)?;
    let (already_synced, mut next_state) = MEMBER_SHARDS
        .peek()
        .get(&contract_id)
        .map(|board| (board.synced, board.state.clone()))
        .unwrap_or_else(|| (false, MemberShardStateV1::default()));
    let delta = MemberShardDeltaV1 {
        owner_keys: Some(owner_keys),
        entries: vec![entry],
        ..Default::default()
    };
    next_state
        .apply_delta(&params, &delta)
        .map_err(|error| format!("apply member shard delta failed: {error}"))?;
    if let Ok(mut pending) = PENDING_MEMBER_SHARDS.lock() {
        pending.remove(&contract_id);
    }
    let now = now_ms();
    MEMBER_SHARDS.with_mut(|shards| {
        let board = shards.entry(contract_id).or_insert(MemberShardBoard {
            params: params.clone(),
            state: MemberShardStateV1::default(),
            synced: false,
            dirty: false,
            last_fetch: now,
        });
        board.state = next_state.clone();
        board.dirty = true;
        board.last_fetch = now;
    });
    evict_member_shards(contract_id);
    #[cfg(feature = "no-sync")]
    {
        MEMBER_SHARDS.with_mut(|shards| {
            if let Some(board) = shards.get_mut(&contract_id) {
                board.synced = true;
                board.dirty = false;
            }
        });
        let _ = (already_synced, key, owner, bucket, next_state);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    if already_synced {
        send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(to_cbor_vec(&delta).into()),
        }))
        .await
        .map_err(|error| format!("send member shard delta failed: {error}"))
    } else {
        // The shard contract has not been confirmed on the node yet (`load_*`
        // is GET-only and never PUTs empty buckets). PUT creates the contract
        // on first write and is merged additively if another peer already
        // created it.
        let contract = member_shard_contract(owner, bucket).await?;
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state: WrappedState::new(to_cbor_vec(&next_state)),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|error| format!("put member shard failed: {error}"))
    }
}
