//! Client synchronization and non-blocking BLAKE3 PoW submission for Fora's
//! isolated 72-hour epoch-sharded `Deboosted / Contested` PoW Signal contract
//! (`fora-pow-signal-contract`), shared by both Imageboards (`/#/ib`) and
//! Public Forums (`/explore`).

#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use fora_pow_signal_core::{
    epoch_id_for_ms, evaluate_target_signal, median_recent_deboost_units, mine_ballot,
    PowSignalBallotV1, PowSignalDirection, PowSignalEvaluation, PowSignalParamsV1, PowSignalScope,
    PowSignalStateV1, DEFAULT_CLIENT_POW_BITS, MAX_STATE_BYTES, MIN_POW_BITS, RECENT_EPOCH_WINDOW,
};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::prelude::{
    ContractContainer, ContractWasmAPIVersion, WrappedContract, WrappedState,
};
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey, Parameters, UpdateData};
use std::collections::{BTreeMap, HashMap, HashSet};
use std::sync::{LazyLock, Mutex};

const GRIND_CHUNK: u64 = 20_000;

/// Reactive recent epoch shards (`epoch_id -> state`) for Imageboards (`/#/ib`).
pub static POW_SIGNAL_IB_SHARDS: GlobalSignal<BTreeMap<u32, PowSignalStateV1>> =
    Global::new(BTreeMap::new);

/// Reactive recent epoch shards (`epoch_id -> state`) for Public Forums (`/explore`).
pub static POW_SIGNAL_FORUM_SHARDS: GlobalSignal<BTreeMap<u32, PowSignalStateV1>> =
    Global::new(BTreeMap::new);

/// Active in-progress local PoW mining target `(scope, target_id, direction)` so
/// buttons show immediate visual feedback without blocking the UI thread.
pub static POW_SIGNAL_MINING: GlobalSignal<Option<(PowSignalScope, [u8; 32], PowSignalDirection)>> =
    Global::new(|| None);

static INSTANCE_TO_SHARD: LazyLock<Mutex<HashMap<ContractInstanceId, (PowSignalScope, u32)>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static PROBED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static PUBLISHED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

pub fn reset_sync_state_on_disconnect() {
    if let Ok(mut p) = PROBED_INSTANCES.lock() {
        p.clear();
    }
    if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
        pubd.clear();
    }
}

pub fn now_ms_u64() -> u64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
        .max(0) as u64
}

pub fn current_pow_signal_epoch() -> u32 {
    epoch_id_for_ms(now_ms_u64())
}

pub fn pow_signal_params(scope: PowSignalScope, epoch_id: u32) -> PowSignalParamsV1 {
    PowSignalParamsV1::new(scope, epoch_id)
}

pub fn pow_signal_key(scope: PowSignalScope, epoch_id: u32) -> ContractKey {
    let params = pow_signal_params(scope, epoch_id);
    let key = contract_key_for(
        WasmAsset::PowSignalContract,
        Parameters::from(to_cbor_vec(&params)),
    );
    if let Ok(mut m) = INSTANCE_TO_SHARD.lock() {
        m.insert(*key.id(), (scope, epoch_id));
    }
    key
}

pub fn is_pow_signal_contract_response(response: &ContractResponse) -> bool {
    let id = match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => *key.id(),
        ContractResponse::NotFound { instance_id } => *instance_id,
        _ => return false,
    };
    INSTANCE_TO_SHARD
        .lock()
        .ok()
        .is_some_and(|m| m.contains_key(&id))
}

/// Lazily fetch and subscribe to the 4 most recent 72h epoch shards (`E`, `E-1`, `E-2`, `E-3`)
/// for `scope` (12-day rolling window).
pub fn ensure_recent_pow_signal_shards_loaded(scope: PowSignalScope) {
    let cur = current_pow_signal_epoch();
    for age in 0..RECENT_EPOCH_WINDOW {
        let Some(ep) = cur.checked_sub(age) else {
            continue;
        };
        ensure_shard_loaded(scope, ep);
    }
}

fn ensure_shard_loaded(scope: PowSignalScope, epoch_id: u32) {
    let key = pow_signal_key(scope, epoch_id);
    let cid = *key.id();
    #[cfg(feature = "no-sync")]
    {
        let _ = cid;
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        if let Ok(mut p) = PROBED_INSTANCES.lock() {
            if !p.insert(cid) {
                return;
            }
        }
        crate::util::safe_spawn_local(async move {
            let req = ClientRequest::ContractOp(ContractRequest::Get {
                key: cid,
                return_contract_code: false,
                subscribe: true,
                blocking_subscribe: false,
            });
            if send_client_request(req).await.is_err() {
                if let Ok(mut p) = PROBED_INSTANCES.lock() {
                    p.remove(&cid);
                }
            }
        });
    }
}

fn merge_incoming_bytes(cid: ContractInstanceId, raw: &[u8]) {
    if raw.is_empty() || raw.len() > MAX_STATE_BYTES {
        return;
    }
    let shard = {
        let Ok(m) = INSTANCE_TO_SHARD.lock() else {
            return;
        };
        m.get(&cid).copied()
    };
    let Some((scope, epoch_id)) = shard else {
        return;
    };
    let params = pow_signal_params(scope, epoch_id);
    let Ok(incoming) = crate::util::try_from_cbor_slice::<PowSignalStateV1>(raw) else {
        return;
    };
    if incoming.verify(&params).is_err() {
        return;
    }
    if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
        pubd.insert(cid);
    }
    match scope {
        PowSignalScope::ImageboardsDirectory => {
            let mut shards = POW_SIGNAL_IB_SHARDS.write();
            let entry = shards.entry(epoch_id).or_default();
            let _ = entry.merge(&params, &incoming);
        }
        PowSignalScope::ForumsDirectory => {
            let mut shards = POW_SIGNAL_FORUM_SHARDS.write();
            let entry = shards.entry(epoch_id).or_default();
            let _ = entry.merge(&params, &incoming);
        }
    }
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            merge_incoming_bytes(*key.id(), state.as_ref());
        }
        ContractResponse::UpdateNotification { key, update } => {
            let cid = *key.id();
            match update {
                UpdateData::State(b) => merge_incoming_bytes(cid, b.as_ref()),
                UpdateData::Delta(b) => merge_incoming_bytes(cid, b.as_ref()),
                UpdateData::StateAndDelta { state, delta } => {
                    merge_incoming_bytes(cid, state.as_ref());
                    merge_incoming_bytes(cid, delta.as_ref());
                }
                _ => {}
            }
        }
        ContractResponse::PutResponse { key } | ContractResponse::UpdateResponse { key, .. } => {
            if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
                pubd.insert(*key.id());
            }
        }
        _ => {}
    }
    Ok(())
}

/// Compute the adaptive network median deboost work across the 4 recent shards for `scope`.
pub fn recent_median_deboost(
    scope: PowSignalScope,
    shards: &BTreeMap<u32, PowSignalStateV1>,
) -> u64 {
    median_recent_deboost_units(scope, shards, current_pow_signal_epoch())
}

/// Evaluate a target Imageboard or Forum under the 72h anti-trick limbo rule.
pub fn evaluate_signal(
    scope: PowSignalScope,
    shards: &BTreeMap<u32, PowSignalStateV1>,
    target_id: [u8; 32],
    activity_mass_units: u64,
    median_recent_deboost: u64,
) -> PowSignalEvaluation {
    evaluate_target_signal(
        scope,
        shards,
        current_pow_signal_epoch(),
        target_id,
        activity_mass_units,
        median_recent_deboost,
    )
}

async fn yield_to_browser() {
    #[cfg(target_arch = "wasm32")]
    {
        let promise = js_sys::Promise::new(&mut |resolve, _reject| {
            if let Some(win) = web_sys::window() {
                let _ = win.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, 0);
            } else {
                let _ = resolve.call0(&wasm_bindgen::JsValue::NULL);
            }
        });
        let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
    }
}

async fn mine_ballot_non_blocking(
    params: &PowSignalParamsV1,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    target_bits: u8,
) -> Result<PowSignalBallotV1, String> {
    let required = target_bits.max(MIN_POW_BITS);
    let salt: u64 = rand::random();
    let mut nonce: u64 = rand::random();
    let max_chunks = 500u64; // up to 10M hashes safety bound
    for _ in 0..max_chunks {
        if let Some(found) = mine_ballot(
            params,
            target_id,
            direction,
            salt,
            required,
            nonce,
            GRIND_CHUNK,
        ) {
            return Ok(found);
        }
        nonce = nonce.wrapping_add(GRIND_CHUNK);
        yield_to_browser().await;
    }
    Err("PoW mining exceeded safety bound; please retry.".to_string())
}

/// Mine a BLAKE3 PoW ballot in non-blocking slices and publish it into the current
/// 72-hour epoch shard for `(scope, target_id, direction)`.
/// Returns the achieved leading-zero PoW bits.
pub async fn submit_pow_signal_vote(
    scope: PowSignalScope,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    target_bits: Option<u8>,
) -> Result<u8, String> {
    if POW_SIGNAL_MINING.peek().is_some() {
        return Err("Another PoW signal vote is already running.".to_string());
    }
    *POW_SIGNAL_MINING.write() = Some((scope, target_id, direction));
    let res = submit_pow_signal_vote_inner(
        scope,
        target_id,
        direction,
        target_bits.unwrap_or(DEFAULT_CLIENT_POW_BITS),
    )
    .await;
    *POW_SIGNAL_MINING.write() = None;
    res
}

async fn submit_pow_signal_vote_inner(
    scope: PowSignalScope,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    target_bits: u8,
) -> Result<u8, String> {
    let epoch_id = current_pow_signal_epoch();
    let params = pow_signal_params(scope, epoch_id);
    let key = pow_signal_key(scope, epoch_id);
    let cid = *key.id();

    let ballot = mine_ballot_non_blocking(&params, target_id, direction, target_bits).await?;
    let achieved_bits = ballot.pow_bits(&params);

    let mut delta = PowSignalStateV1::default();
    delta.insert_ballot(&params, ballot.clone())?;

    let merged = match scope {
        PowSignalScope::ImageboardsDirectory => {
            let mut shards = POW_SIGNAL_IB_SHARDS.write();
            let entry = shards.entry(epoch_id).or_default();
            entry.merge(&params, &delta)?;
            entry.clone()
        }
        PowSignalScope::ForumsDirectory => {
            let mut shards = POW_SIGNAL_FORUM_SHARDS.write();
            let entry = shards.entry(epoch_id).or_default();
            entry.merge(&params, &delta)?;
            entry.clone()
        }
    };

    #[cfg(feature = "no-sync")]
    {
        let _ = (cid, merged);
        return Ok(achieved_bits);
    }

    #[cfg(not(feature = "no-sync"))]
    {
        let bytes = to_cbor_vec(&merged);
        if bytes.len() > MAX_STATE_BYTES {
            return Err("PoW signal shard exceeds contract limit.".to_string());
        }
        let already_published = PUBLISHED_INSTANCES
            .lock()
            .ok()
            .is_some_and(|p| p.contains(&cid));

        if already_published {
            let upd = ClientRequest::ContractOp(ContractRequest::Update {
                key: key.clone(),
                data: UpdateData::State(bytes.clone().into()),
            });
            if send_client_request(upd).await.is_ok() {
                return Ok(achieved_bits);
            }
        }

        let wasm_bytes = load_contract_code(WasmAsset::PowSignalContract).await?;
        let container = ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract::new(
            wasm_bytes.as_ref().clone().into(),
            Parameters::from(to_cbor_vec(&params)),
        )));
        let put = ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::from(bytes.clone()),
            related_contracts: Default::default(),
            subscribe: true,
            blocking_subscribe: false,
        });
        match send_client_request(put).await {
            Ok(_) => {
                if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
                    pubd.insert(cid);
                }
                Ok(achieved_bits)
            }
            Err(_) => {
                let upd = ClientRequest::ContractOp(ContractRequest::Update {
                    key,
                    data: UpdateData::State(bytes.into()),
                });
                send_client_request(upd)
                    .await
                    .map_err(|e| format!("Failed to publish PoW signal vote: {e}"))?;
                if let Ok(mut pubd) = PUBLISHED_INSTANCES.lock() {
                    pubd.insert(cid);
                }
                Ok(achieved_bits)
            }
        }
    }
}
