//! Sharded per-board secret distribution client (`secret-contract`).
//!
//! Private board ECIES secrets, restricted-category ECIES secrets, and
//! post-quantum ML-KEM-768 keys/sealed sets live in `SECRET_SHARD_COUNT` (32)
//! deterministic bucket contracts addressed by `SecretShardParametersV1 { owner, bucket }`.
//!
//! Regular members only fetch their own 1/32 bucket on board open (`GET`-only);
//! owners/key-distributors publish per-bucket deltas only to affected buckets.

use dioxus::prelude::*;
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey, Parameters, UpdateData};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractWasmAPIVersion, WrappedContract, WrappedState,
};
use fora_core::board_state::category_secrets::CategorySecretSet;
use fora_core::board_state::member::MemberId;
use fora_core::board_state::pq_secrets::{AuthorizedPqSecretSet, PqSecretSet};
use fora_core::board_state::secret_shards::{
    secret_shard_bucket, SecretShardDeltaV1, SecretShardParametersV1, SecretShardPqKeyEntryV1,
    SecretShardStateV1, SECRET_SHARD_COUNT,
};
use fora_core::board_state::ChatBoardStateV1;
use fora_core::crypto::KeySetId;
use std::collections::{BTreeMap, HashMap};
use std::sync::{LazyLock, Mutex};

use crate::components::app::{send_client_request, BOARDS};
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::to_cbor_vec;

/// Cooldown before retrying a GET for an unsynced (not yet created) secret shard.
const UNSYNCED_RETRY_COOLDOWN_MS: i64 = 10_000;
/// Maximum secret shards kept in RAM across all boards (LRU evicted).
const MAX_CACHED_SECRET_SHARDS: usize = 64;

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn evict_secret_shards(protect: ContractInstanceId) {
    let mut evicted = Vec::new();
    SECRET_SHARDS.with_mut(|shards| {
        while shards.len() > MAX_CACHED_SECRET_SHARDS {
            let victim = shards
                .iter()
                .filter(|(id, board)| **id != protect && !board.dirty)
                .min_by_key(|(_, board)| board.last_fetch)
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
        crate::components::app::notify_contract_evicted("secret_shard", id);
    }
}

#[derive(Clone)]
pub struct SecretShardBoard {
    pub params: SecretShardParametersV1,
    pub state: SecretShardStateV1,
    pub synced: bool,
    pub dirty: bool,
    pub last_fetch: i64,
}

pub static SECRET_SHARDS: GlobalSignal<HashMap<ContractInstanceId, SecretShardBoard>> =
    Global::new(HashMap::new);

#[derive(Default, Clone, Copy)]
struct SecretSelfHealState {
    in_flight: bool,
    last_attempt_ms: i64,
    attempts: u32,
}

static SELF_HEALED_PQ_KEYS: LazyLock<Mutex<HashMap<(KeySetId, MemberId), SecretSelfHealState>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

fn self_heal_cooldown_ms(attempts: u32) -> i64 {
    let shift = attempts.saturating_sub(1).min(3);
    (5_000_i64 << shift).min(60_000)
}

/// If the current user is a member of a private board (or a board with
/// restricted categories) whose `secret-contract` bucket `bucket` does not yet
/// carry their ML-KEM-768 public key, re-broadcast it automatically with
/// exponential backoff on transient failures.
pub fn maybe_self_heal_own_pq_key(owner: KeySetId, bucket: u16) {
    let candidate = {
        let boards = BOARDS.peek();
        boards.map.get(&owner).and_then(|board| {
            if board.spectator || board.is_placeholder_state() {
                return None;
            }
            let has_restricted = board
                .board_state
                .sections
                .sections
                .iter()
                .any(|s| !s.section.deleted && !s.section.allowed_roles.is_empty());
            if !board.is_private() && !has_restricted {
                return None;
            }
            let self_vk = board.self_sk.verifying_key();
            let self_id = MemberId::from(&self_vk);
            if secret_shard_bucket(&self_id) != bucket {
                return None;
            }
            let expected_ek = crate::util::pq::kem_public_key(&board.self_sk);
            let local_entry = board
                .board_state
                .pq_secrets
                .keys
                .iter()
                .filter(|k| k.key.member_id == self_id && k.key.ek == expected_ek)
                .max_by_key(|k| k.key.version)
                .cloned()
                .unwrap_or_else(|| {
                    fora_core::board_state::pq_secrets::AuthorizedPqMemberKey::new(
                        fora_core::board_state::pq_secrets::PqMemberKey {
                            member_id: self_id,
                            ek: expected_ek.clone(),
                            version: 1,
                        },
                        &board.self_sk,
                    )
                });
            let proof =
                crate::components::app::member_contract::build_member_proof(owner, &self_vk);
            let transfers = board.board_state.ownership.transfers.clone();
            Some((self_id, expected_ek, local_entry, proof, transfers))
        })
    };
    let Some((self_id, expected_ek, local_entry, proof, transfers)) = candidate else {
        return;
    };
    let key = secret_shard_key(owner, bucket);
    let already_in_shard = SECRET_SHARDS.peek().get(key.id()).is_some_and(|shard| {
        shard
            .state
            .pq_member_keys
            .iter()
            .any(|k| k.entry.key.member_id == self_id && k.entry.key.ek == expected_ek)
    });
    if already_in_shard {
        if let Ok(mut map) = SELF_HEALED_PQ_KEYS.lock() {
            map.remove(&(owner, self_id));
        }
        return;
    }
    let now = now_ms();
    let should_heal = SELF_HEALED_PQ_KEYS
        .lock()
        .map(|mut map| {
            let st = map.entry((owner, self_id)).or_default();
            if st.in_flight {
                return false;
            }
            if st.attempts > 0
                && now.saturating_sub(st.last_attempt_ms) < self_heal_cooldown_ms(st.attempts)
            {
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
    let delta = SecretShardDeltaV1 {
        owner_keys: crate::components::app::member_contract::owner_verifying_keys_for(owner),
        ownership_transfers: transfers,
        pq_member_keys: vec![SecretShardPqKeyEntryV1 {
            entry: local_entry,
            proof: proof.map(Box::new),
        }],
        ..Default::default()
    };
    crate::util::safe_spawn_local(async move {
        let res = publish_secret_shard_delta(owner, bucket, delta).await;
        if let Ok(mut map) = SELF_HEALED_PQ_KEYS.lock() {
            if let Some(st) = map.get_mut(&(owner, self_id)) {
                st.in_flight = false;
            }
        }
        match res {
            Ok(()) => {
                dioxus::logger::tracing::info!(
                    "Self-healed missing own PQ key in secret shard for {owner}"
                );
            }
            Err(err) => {
                dioxus::logger::tracing::debug!(
                    "Secret PQ key self-heal skipped/failed for {owner}: {err}"
                );
            }
        }
    });
}

/// Called when a legacy migration backward probe for a secret shard finishes
/// without finding any older generation on Freenet.
pub fn on_legacy_probe_exhausted(params_bytes: &[u8]) {
    if let Ok(params) = fora_core::cbor_de::decode_slice::<SecretShardParametersV1>(params_bytes) {
        maybe_self_heal_own_pq_key(params.owner, params.bucket);
    }
}

/// Reset cached sync/subscription flags after a WebSocket disconnect so the
/// next load/view re-subscribes without discarding cached UI state.
pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut healed) = SELF_HEALED_PQ_KEYS.lock() {
        healed.clear();
    }
    SECRET_SHARDS.with_mut(|shards| {
        for board in shards.values_mut() {
            board.synced = false;
            board.last_fetch = 0;
        }
    });
}

pub fn secret_shard_key(owner: KeySetId, bucket: u16) -> ContractKey {
    let params = SecretShardParametersV1 { owner, bucket };
    let parameters = Parameters::from(to_cbor_vec(&params));
    contract_key_for(WasmAsset::SecretContract, parameters)
}

#[cfg(not(feature = "no-sync"))]
async fn secret_shard_contract(
    owner: KeySetId,
    bucket: u16,
) -> Result<ContractContainer, String> {
    let params = SecretShardParametersV1 { owner, bucket };
    let code = load_contract_code(WasmAsset::SecretContract).await?;
    Ok(ContractContainer::from(ContractWasmAPIVersion::V1(
        WrappedContract::new(code, Parameters::from(to_cbor_vec(&params))),
    )))
}

pub fn is_known_secret_contract(key: &ContractInstanceId) -> bool {
    SECRET_SHARDS.peek().contains_key(key)
}

pub fn is_secret_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => is_known_secret_contract(key.id()),
        ContractResponse::NotFound { instance_id } => is_known_secret_contract(instance_id),
        _ => false,
    }
}

/// Fetch and subscribe to one secret shard bucket (`GET`-only; never PUTs empty shards).
pub async fn load_secret_shard(owner: KeySetId, bucket: u16) -> Result<(), String> {
    if bucket >= SECRET_SHARD_COUNT {
        return Err(format!("secret shard bucket {bucket} out of range"));
    }
    #[cfg(feature = "no-sync")]
    {
        let _ = (owner, bucket);
        Ok(())
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let key = secret_shard_key(owner, bucket);
        let contract_id = *key.id();
        let now = now_ms();
        let (should_skip, prev_last_fetch) = {
            let shards = SECRET_SHARDS.peek();
            match shards.get(&contract_id) {
                Some(board) => (
                    board.synced || now.saturating_sub(board.last_fetch) < UNSYNCED_RETRY_COOLDOWN_MS,
                    Some(board.last_fetch),
                ),
                None => (false, None),
            }
        };
        if should_skip {
            return Ok(());
        }
        let params = SecretShardParametersV1 { owner, bucket };
        SECRET_SHARDS.with_mut(|shards| {
            let entry = shards.entry(contract_id).or_insert(SecretShardBoard {
                params,
                state: SecretShardStateV1::default(),
                synced: false,
                dirty: false,
                last_fetch: now,
            });
            entry.last_fetch = now;
        });
        evict_secret_shards(contract_id);
        let res = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
            key: contract_id,
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|error| format!("get secret shard {bucket}: {error}"));
        if res.is_err() {
            SECRET_SHARDS.with_mut(|shards| {
                if let Some(entry) = shards.get_mut(&contract_id) {
                    entry.last_fetch = prev_last_fetch.unwrap_or(0);
                }
            });
        }
        res
    }
}

/// Fetch only the current member's secret shard bucket on board open.
pub async fn load_own_secret_shard(owner: KeySetId, member_id: MemberId) -> Result<(), String> {
    load_secret_shard(owner, secret_shard_bucket(&member_id)).await
}

/// Hydrate a secret shard into the board's in-memory `BoardData` and decrypt any newly arrived secrets.
fn hydrate_board_from_shard(owner: KeySetId, shard: &SecretShardStateV1) {
    BOARDS.with_mut(|boards| {
        if let Some(board_data) = boards.map.get_mut(&owner) {
            shard.merge_into_board_state(&mut board_data.board_state);
            board_data.decrypt_board_secrets();
            board_data.decrypt_pq_board_secrets();
            board_data.decrypt_category_secrets();
        }
    });
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let Some(params) = SECRET_SHARDS
                .peek()
                .get(key.id())
                .map(|board| board.params.clone())
            else {
                return Ok(());
            };
            if state.as_ref().is_empty() {
                return Ok(());
            }
            let incoming: SecretShardStateV1 = fora_core::cbor_de::decode_slice(state.as_ref())
                .map_err(|error| format!("decode secret shard state: {error}"))?;
            incoming
                .verify(&params)
                .map_err(|error| format!("secret shard state does not verify: {error}"))?;
            let mut hydrated: Option<(KeySetId, SecretShardStateV1)> = None;
            SECRET_SHARDS.with_mut(|shards| {
                if let Some(board) = shards.get_mut(key.id()) {
                    let delta = SecretShardDeltaV1 {
                        owner_keys: incoming.owner_keys,
                        ownership_transfers: incoming.ownership_transfers,
                        board_versions: incoming.board_versions,
                        board_secrets: incoming.board_secrets,
                        category_secrets: incoming.category_secrets,
                        pq_member_keys: incoming.pq_member_keys,
                        pq_secrets: incoming.pq_secrets,
                    };
                    if board.state.apply_delta(&params, &delta).is_ok() {
                        board.synced = true;
                        hydrated = Some((params.owner, board.state.clone()));
                    }
                }
            });
            if let Some((owner, shard_state)) = hydrated {
                hydrate_board_from_shard(owner, &shard_state);
            }
            maybe_self_heal_own_pq_key(params.owner, params.bucket);
        }
        ContractResponse::PutResponse { key } => {
            SECRET_SHARDS.with_mut(|shards| {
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
                    "Failed to subscribe to secret shard {} after PutResponse: {err}",
                    key.id()
                );
            }
        }
        ContractResponse::UpdateResponse { key, .. } => {
            SECRET_SHARDS.with_mut(|shards| {
                if let Some(board) = shards.get_mut(key.id()) {
                    board.synced = true;
                    board.dirty = false;
                }
            });
        }
        ContractResponse::UpdateNotification { key, update } => {
            if !is_known_secret_contract(key.id()) {
                return Ok(());
            }
            let mut hydrated: Option<(KeySetId, SecretShardStateV1)> = None;
            SECRET_SHARDS.with_mut(|shards| {
                let Some(board) = shards.get_mut(key.id()) else {
                    return;
                };
                let params = board.params.clone();
                let mut applied = false;
                let apply_state_bytes = |board: &mut SecretShardBoard, bytes: &[u8]| -> bool {
                    if let Ok(incoming) = fora_core::cbor_de::decode_slice::<SecretShardStateV1>(bytes)
                    {
                        let delta = SecretShardDeltaV1 {
                            owner_keys: incoming.owner_keys,
                            ownership_transfers: incoming.ownership_transfers,
                            board_versions: incoming.board_versions,
                            board_secrets: incoming.board_secrets,
                            category_secrets: incoming.category_secrets,
                            pq_member_keys: incoming.pq_member_keys,
                            pq_secrets: incoming.pq_secrets,
                        };
                        if board.state.apply_delta(&params, &delta).is_ok() {
                            board.synced = true;
                            return true;
                        }
                    }
                    false
                };
                match &update {
                    UpdateData::State(bytes) if !bytes.as_ref().is_empty() => {
                        applied = apply_state_bytes(board, bytes.as_ref());
                    }
                    UpdateData::Delta(bytes) if !bytes.as_ref().is_empty() => {
                        if let Ok(delta) =
                            fora_core::cbor_de::decode_slice::<SecretShardDeltaV1>(bytes.as_ref())
                        {
                            if board.state.apply_delta(&params, &delta).is_ok() {
                                board.synced = true;
                                applied = true;
                            }
                        }
                    }
                    UpdateData::StateAndDelta { state, delta } => {
                        if !state.as_ref().is_empty() {
                            applied |= apply_state_bytes(board, state.as_ref());
                        }
                        if !delta.as_ref().is_empty() {
                            if let Ok(d) =
                                fora_core::cbor_de::decode_slice::<SecretShardDeltaV1>(delta.as_ref())
                            {
                                if board.state.apply_delta(&params, &d).is_ok() {
                                    board.synced = true;
                                    applied = true;
                                }
                            }
                        }
                    }
                    _ => {}
                }
                if applied {
                    hydrated = Some((params.owner, board.state.clone()));
                }
            });
            if let Some((owner, shard_state)) = hydrated {
                hydrate_board_from_shard(owner, &shard_state);
            }
        }
        ContractResponse::SubscribeResponse { key, subscribed } => {
            let needs_fetch = subscribed
                && SECRET_SHARDS
                    .peek()
                    .get(key.id())
                    .is_some_and(|board| !board.synced);
            if needs_fetch {
                let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
                    key: *key.id(),
                    return_contract_code: false,
                    subscribe: false,
                    blocking_subscribe: false,
                }))
                .await;
            }
        }
        ContractResponse::NotFound { instance_id } => {
            dioxus::logger::tracing::debug!(
                "Secret shard contract not found on network yet: {instance_id}"
            );
            let probe_params = SECRET_SHARDS
                .peek()
                .get(&instance_id)
                .map(|b| b.params.clone());
            if let Some(params) = probe_params {
                crate::components::app::contract_migration::maybe_start_child_probe(
                    crate::components::app::contract_migration::ContractKind::Secret,
                    params.owner,
                    instance_id,
                    to_cbor_vec(&params),
                )
                .await;
                if !crate::components::app::contract_migration::is_probe_active(
                    crate::components::app::contract_migration::ContractKind::Secret,
                    instance_id,
                ) {
                    maybe_self_heal_own_pq_key(params.owner, params.bucket);
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Partition `board_state`'s private/category/PQ secrets into per-bucket deltas
/// and publish only changed buckets to `secret-contract`.
pub async fn publish_board_secrets_from_state(
    owner: KeySetId,
    board_state: &ChatBoardStateV1,
) -> Result<(), String> {
    let owner_keys = board_state
        .founding_owner_keys(&fora_core::board_state::ChatBoardParametersV1 { owner })
        .ok()
        .or_else(|| crate::components::app::member_contract::owner_verifying_keys_for(owner));
    let mut by_bucket: BTreeMap<u16, SecretShardDeltaV1> = BTreeMap::new();

    // Board ECIES secrets
    for blob in &board_state.secrets.encrypted_secrets {
        let bucket = secret_shard_bucket(&blob.secret.member_id);
        let entry = by_bucket.entry(bucket).or_default();
        entry.board_secrets.push(blob.clone());
    }
    if !board_state.secrets.versions.is_empty() {
        for delta in by_bucket.values_mut() {
            if !delta.board_secrets.is_empty() {
                delta.board_versions = board_state.secrets.versions.clone();
            }
        }
    }

    // Restricted-category ECIES secrets
    for set in &board_state.category_secrets.categories {
        let mut per_bucket_blobs: BTreeMap<u16, Vec<_>> = BTreeMap::new();
        for blob in &set.encrypted_secrets {
            let bucket = secret_shard_bucket(&blob.secret.member_id);
            per_bucket_blobs.entry(bucket).or_default().push(blob.clone());
        }
        for (bucket, blobs) in per_bucket_blobs {
            let entry = by_bucket.entry(bucket).or_default();
            entry.category_secrets.push(CategorySecretSet {
                category_id: set.category_id,
                current_version: set.current_version,
                versions: set.versions.clone(),
                encrypted_secrets: blobs,
            });
        }
    }

    // PQ member keys
    for pq_key in &board_state.pq_secrets.keys {
        let bucket = secret_shard_bucket(&pq_key.key.member_id);
        let proof = pq_key
            .signer_key
            .as_ref()
            .and_then(|vk| crate::components::app::member_contract::build_member_proof(owner, vk));
        let entry = by_bucket.entry(bucket).or_default();
        entry.pq_member_keys.push(SecretShardPqKeyEntryV1 {
            entry: pq_key.clone(),
            proof: proof.map(Box::new),
        });
    }

    // PQ sealed sets (partitioned by recipient bucket; note signatures cover the
    // set's recipient list, so only single-bucket or per-bucket signed sets pass
    // strict standalone verification).
    for set in &board_state.pq_secrets.sets {
        let mut buckets: BTreeMap<u16, Vec<_>> = BTreeMap::new();
        for sealed in &set.set.secrets {
            buckets
                .entry(secret_shard_bucket(&sealed.member_id))
                .or_default()
                .push(sealed.clone());
        }
        if buckets.len() == 1 {
            if let Some((&bucket, _)) = buckets.iter().next() {
                by_bucket
                    .entry(bucket)
                    .or_default()
                    .pq_secrets
                    .push(set.clone());
            }
        } else if buckets.is_empty() {
            let bucket = secret_shard_bucket(&MemberId::from(&owner));
            by_bucket
                .entry(bucket)
                .or_default()
                .pq_secrets
                .push(set.clone());
        } else {
            // Multi-bucket set: re-sign each bucket subset with our local signing key
            // when we are the original signer so standalone per-bucket verification succeeds.
            let expected_signer = set.signer.unwrap_or_else(|| MemberId::from(&owner));
            let local_signer = crate::components::app::BOARDS
                .peek()
                .map
                .get(&owner)
                .and_then(|bd| {
                    if bd.is_current_owner() && bd.owner_key().member_id() == expected_signer {
                        Some(bd.owner_key().clone())
                    } else if bd.self_sk.member_id() == expected_signer {
                        Some(bd.self_sk.clone())
                    } else {
                        None
                    }
                });
            for (bucket, secrets) in buckets {
                let per_bucket_inner = PqSecretSet {
                    secrets,
                    ..set.set.clone()
                };
                let per_bucket = if let Some(ref sk) = local_signer {
                    AuthorizedPqSecretSet::new(per_bucket_inner, sk)
                        .with_optional_authority(set.authority.as_deref().cloned())
                } else {
                    let mut unsigned = set.clone();
                    unsigned.set = per_bucket_inner;
                    unsigned
                };
                let params = SecretShardParametersV1 { owner, bucket };
                let mut probe = SecretShardStateV1::default();
                let probe_delta = SecretShardDeltaV1 {
                    owner_keys: owner_keys.clone(),
                    ownership_transfers: board_state.ownership.transfers.clone(),
                    pq_secrets: vec![per_bucket.clone()],
                    ..Default::default()
                };
                if probe.apply_delta(&params, &probe_delta).is_ok() {
                    by_bucket
                        .entry(bucket)
                        .or_default()
                        .pq_secrets
                        .push(per_bucket);
                }
            }
        }
    }

    for (bucket, mut delta) in by_bucket {
        if delta.is_empty() {
            continue;
        }
        delta.owner_keys = owner_keys.clone();
        delta.ownership_transfers = board_state.ownership.transfers.clone();
        publish_secret_shard_delta(owner, bucket, delta).await?;
    }
    Ok(())
}

pub async fn publish_secret_shard_delta(
    owner: KeySetId,
    bucket: u16,
    mut delta: SecretShardDeltaV1,
) -> Result<(), String> {
    if delta.is_empty() {
        return Ok(());
    }
    if delta.owner_keys.is_none() {
        delta.owner_keys = crate::components::app::member_contract::owner_verifying_keys_for(owner);
    }
    let params = SecretShardParametersV1 { owner, bucket };
    let key = secret_shard_key(owner, bucket);
    let contract_id = *key.id();

    let (already_synced, mut next_state) = SECRET_SHARDS
        .peek()
        .get(&contract_id)
        .map(|board| (board.synced, board.state.clone()))
        .unwrap_or_else(|| (false, SecretShardStateV1::default()));
    let before = next_state.clone();
    next_state
        .apply_delta(&params, &delta)
        .map_err(|error| format!("apply secret shard {bucket} delta failed: {error}"))?;
    let changed = next_state != before || !already_synced;
    if !changed {
        return Ok(());
    }

    let now = now_ms();
    SECRET_SHARDS.with_mut(|shards| {
        let board = shards.entry(contract_id).or_insert(SecretShardBoard {
            params: params.clone(),
            state: SecretShardStateV1::default(),
            synced: false,
            dirty: false,
            last_fetch: now,
        });
        board.state = next_state.clone();
        board.dirty = true;
        board.last_fetch = now;
    });
    evict_secret_shards(contract_id);

    #[cfg(feature = "no-sync")]
    {
        SECRET_SHARDS.with_mut(|shards| {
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
        .map_err(|error| format!("send secret shard {bucket} delta failed: {error}"))
    } else {
        let contract = secret_shard_contract(owner, bucket).await?;
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract,
            state: WrappedState::new(to_cbor_vec(&next_state)),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|error| format!("put secret shard {bucket} failed: {error}"))
    }
}
