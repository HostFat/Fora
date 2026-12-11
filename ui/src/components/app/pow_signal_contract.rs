//! Client synchronization and non-blocking PoW submission for Fora's isolated
//! 72-hour epoch-sharded `Deboosted / Contested` PoW Signal contracts:
//! - Primary (default): BLAKE3 (`fora-pow-signal-contract`)
//! - Dormant fallback (opt-in): Argon2id 16 MiB (`fora-pow-signal-argon2-contract`)
//!
//! When `PowSignalEngine::Blake3` (the default) is active, the Argon2id contract
//! is completely dormant: zero network requests, zero WASM fetches, zero CPU/RAM.

#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
#[cfg(not(feature = "no-sync"))]
use crate::constants::load_contract_code;
use crate::constants::{contract_key_for, WasmAsset};
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use fora_pow_signal_argon2_core as a2;
use fora_pow_signal_core::{
    epoch_id_for_ms, mine_ballot, PowSignalBallotV1, PowSignalDirection, PowSignalEvaluation,
    PowSignalParamsV1, PowSignalScope, PowSignalStateV1, PowSignalStatus, DEFAULT_CLIENT_POW_BITS,
    MAX_STATE_BYTES, MIN_POW_BITS, RECENT_EPOCH_WINDOW,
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

const GRIND_CHUNK_BLAKE3: u64 = 20_000;
const ARGON2_MAX_ATTEMPTS: u64 = 4_096;

/// Selectable PoW Signal engine. `Blake3` is the fast, mobile-friendly default;
/// `Argon2id` is a dormant memory-hard (16 MiB) fallback that stays completely
/// idle unless explicitly enabled by the user.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum PowSignalEngine {
    #[default]
    Blake3,
    Argon2id,
}

impl PowSignalEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Blake3 => "blake3",
            Self::Argon2id => "argon2id",
        }
    }

    pub fn from_str(s: &str) -> Self {
        match s {
            "argon2id" => Self::Argon2id,
            _ => Self::Blake3,
        }
    }
}

/// Reactive recent BLAKE3 epoch shards (`epoch_id -> state`) for Imageboards (`/#/ib`).
pub static POW_SIGNAL_IB_SHARDS: GlobalSignal<BTreeMap<u32, PowSignalStateV1>> =
    Global::new(BTreeMap::new);

/// Reactive recent BLAKE3 epoch shards (`epoch_id -> state`) for Public Forums (`/explore`).
pub static POW_SIGNAL_FORUM_SHARDS: GlobalSignal<BTreeMap<u32, PowSignalStateV1>> =
    Global::new(BTreeMap::new);

/// Precomputed BLAKE3 bucket summaries for O(1) UI evaluation without rehashing on render.
pub static POW_SIGNAL_IB_SUMMARIES: GlobalSignal<
    BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
> = Global::new(BTreeMap::new);

/// Precomputed BLAKE3 bucket summaries for O(1) UI evaluation without rehashing on render.
pub static POW_SIGNAL_FORUM_SUMMARIES: GlobalSignal<
    BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
> = Global::new(BTreeMap::new);

/// Dormant Argon2id epoch shards (`epoch_id -> raw state`) for Imageboards.
pub static POW_SIGNAL_ARGON2_IB_SHARDS: GlobalSignal<BTreeMap<u32, a2::PowSignalArgon2StateV1>> =
    Global::new(BTreeMap::new);

/// Dormant Argon2id epoch shards (`epoch_id -> raw state`) for Public Forums.
pub static POW_SIGNAL_ARGON2_FORUM_SHARDS: GlobalSignal<
    BTreeMap<u32, a2::PowSignalArgon2StateV1>,
> = Global::new(BTreeMap::new);

/// Precomputed Argon2id bucket summaries for O(1) UI evaluation without rehashing.
pub static POW_SIGNAL_ARGON2_IB_SUMMARIES: GlobalSignal<
    BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
> = Global::new(BTreeMap::new);

/// Precomputed Argon2id bucket summaries for O(1) UI evaluation without rehashing.
pub static POW_SIGNAL_ARGON2_FORUM_SUMMARIES: GlobalSignal<
    BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
> = Global::new(BTreeMap::new);

/// Active in-progress local PoW mining target `(scope, target_id, direction)` so
/// buttons show immediate visual feedback without blocking the UI thread.
pub static POW_SIGNAL_MINING: GlobalSignal<Option<(PowSignalScope, [u8; 32], PowSignalDirection)>> =
    Global::new(|| None);

/// Reactive snapshot of the selected engine's precomputed bucket summaries for O(1) UI evaluation.
#[derive(Clone)]
pub struct PowSignalReadSnapshot {
    summaries: BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
}

fn summarize_blake3_shard(
    params: &PowSignalParamsV1,
    state: &PowSignalStateV1,
) -> BTreeMap<[u8; 32], a2::PrecomputedBucketSummary> {
    state
        .targets
        .iter()
        .map(|(&target_id, bucket)| {
            (
                target_id,
                a2::PrecomputedBucketSummary {
                    deboost_work: bucket.deboost_work(params),
                    defend_work: bucket.defend_work(params),
                    deboost_ballots: bucket.deboost.len(),
                    defend_ballots: bucket.defend.len(),
                },
            )
        })
        .collect()
}

static INSTANCE_TO_SHARD: LazyLock<
    Mutex<HashMap<ContractInstanceId, (PowSignalEngine, PowSignalScope, u32)>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));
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

fn to_a2_scope(scope: PowSignalScope) -> a2::PowSignalScope {
    match scope {
        PowSignalScope::ImageboardsDirectory => a2::PowSignalScope::ImageboardsDirectory,
        PowSignalScope::ForumsDirectory => a2::PowSignalScope::ForumsDirectory,
    }
}

fn to_a2_direction(dir: PowSignalDirection) -> a2::PowSignalDirection {
    match dir {
        PowSignalDirection::Deboost => a2::PowSignalDirection::Deboost,
        PowSignalDirection::Defend => a2::PowSignalDirection::Defend,
    }
}

fn from_a2_eval(e: a2::PowSignalEvaluation) -> PowSignalEvaluation {
    PowSignalEvaluation {
        status: match e.status {
            a2::PowSignalStatus::Normal => PowSignalStatus::Normal,
            a2::PowSignalStatus::Contested => PowSignalStatus::Contested,
            a2::PowSignalStatus::Deboosted => PowSignalStatus::Deboosted,
        },
        deboost_units: e.deboost_units,
        defend_units: e.defend_units,
        threshold_units: e.threshold_units,
        deboost_ballots: e.deboost_ballots,
        defend_ballots: e.defend_ballots,
    }
}

pub fn pow_signal_params(scope: PowSignalScope, epoch_id: u32) -> PowSignalParamsV1 {
    PowSignalParamsV1::new(scope, epoch_id)
}

pub fn pow_signal_argon2_params(
    scope: PowSignalScope,
    epoch_id: u32,
) -> a2::PowSignalArgon2ParamsV1 {
    a2::PowSignalArgon2ParamsV1::new(to_a2_scope(scope), epoch_id)
}

pub fn pow_signal_key(scope: PowSignalScope, epoch_id: u32) -> ContractKey {
    let params = pow_signal_params(scope, epoch_id);
    let key = contract_key_for(
        WasmAsset::PowSignalContract,
        Parameters::from(to_cbor_vec(&params)),
    );
    if let Ok(mut m) = INSTANCE_TO_SHARD.lock() {
        m.insert(*key.id(), (PowSignalEngine::Blake3, scope, epoch_id));
    }
    key
}

pub fn pow_signal_argon2_key(scope: PowSignalScope, epoch_id: u32) -> ContractKey {
    let params = pow_signal_argon2_params(scope, epoch_id);
    let key = contract_key_for(
        WasmAsset::PowSignalArgon2Contract,
        Parameters::from(to_cbor_vec(&params)),
    );
    if let Ok(mut m) = INSTANCE_TO_SHARD.lock() {
        m.insert(*key.id(), (PowSignalEngine::Argon2id, scope, epoch_id));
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
/// for `(scope, engine)`. When `engine == Blake3`, Argon2id shards are never touched.
pub fn ensure_recent_pow_signal_shards_loaded(scope: PowSignalScope, engine: PowSignalEngine) {
    let cur = current_pow_signal_epoch();
    for age in 0..RECENT_EPOCH_WINDOW {
        let Some(ep) = cur.checked_sub(age) else {
            continue;
        };
        ensure_shard_loaded(scope, engine, ep);
    }
}

fn ensure_shard_loaded(scope: PowSignalScope, engine: PowSignalEngine, epoch_id: u32) {
    let key = match engine {
        PowSignalEngine::Blake3 => pow_signal_key(scope, epoch_id),
        PowSignalEngine::Argon2id => pow_signal_argon2_key(scope, epoch_id),
    };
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
    if raw.is_empty() || raw.len() > MAX_STATE_BYTES.max(a2::MAX_STATE_BYTES) {
        return;
    }
    let shard = {
        let Ok(m) = INSTANCE_TO_SHARD.lock() else {
            return;
        };
        m.get(&cid).copied()
    };
    let Some((engine, scope, epoch_id)) = shard else {
        return;
    };

    match engine {
        PowSignalEngine::Blake3 => {
            if raw.len() > MAX_STATE_BYTES {
                return;
            }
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
                    let summary_opt = {
                        let mut shards = POW_SIGNAL_IB_SHARDS.write();
                        let entry = shards.entry(epoch_id).or_default();
                        if entry.merge(&params, &incoming).is_ok() {
                            Some(summarize_blake3_shard(&params, entry))
                        } else {
                            None
                        }
                    };
                    if let Some(summary_map) = summary_opt {
                        POW_SIGNAL_IB_SUMMARIES
                            .write()
                            .insert(epoch_id, summary_map);
                    }
                }
                PowSignalScope::ForumsDirectory => {
                    let summary_opt = {
                        let mut shards = POW_SIGNAL_FORUM_SHARDS.write();
                        let entry = shards.entry(epoch_id).or_default();
                        if entry.merge(&params, &incoming).is_ok() {
                            Some(summarize_blake3_shard(&params, entry))
                        } else {
                            None
                        }
                    };
                    if let Some(summary_map) = summary_opt {
                        POW_SIGNAL_FORUM_SUMMARIES
                            .write()
                            .insert(epoch_id, summary_map);
                    }
                }
            }
        }
        PowSignalEngine::Argon2id => {
            if raw.len() > a2::MAX_STATE_BYTES {
                return;
            }
            let params = pow_signal_argon2_params(scope, epoch_id);
            let Ok(incoming) =
                crate::util::try_from_cbor_slice::<a2::PowSignalArgon2StateV1>(raw)
            else {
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
                    let mut shards = POW_SIGNAL_ARGON2_IB_SHARDS.write();
                    let entry = shards.entry(epoch_id).or_default();
                    if let Ok(summary_map) = entry.merge(&params, &incoming) {
                        POW_SIGNAL_ARGON2_IB_SUMMARIES
                            .write()
                            .insert(epoch_id, summary_map);
                    }
                }
                PowSignalScope::ForumsDirectory => {
                    let mut shards = POW_SIGNAL_ARGON2_FORUM_SHARDS.write();
                    let entry = shards.entry(epoch_id).or_default();
                    if let Ok(summary_map) = entry.merge(&params, &incoming) {
                        POW_SIGNAL_ARGON2_FORUM_SUMMARIES
                            .write()
                            .insert(epoch_id, summary_map);
                    }
                }
            }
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

/// Reactively read the active engine's precomputed summaries for `scope` (O(1), zero rehashing).
pub fn read_pow_signal_snapshot(
    scope: PowSignalScope,
    engine: PowSignalEngine,
) -> PowSignalReadSnapshot {
    let summaries = match (engine, scope) {
        (PowSignalEngine::Blake3, PowSignalScope::ImageboardsDirectory) => {
            POW_SIGNAL_IB_SUMMARIES.read().clone()
        }
        (PowSignalEngine::Blake3, PowSignalScope::ForumsDirectory) => {
            POW_SIGNAL_FORUM_SUMMARIES.read().clone()
        }
        (PowSignalEngine::Argon2id, PowSignalScope::ImageboardsDirectory) => {
            POW_SIGNAL_ARGON2_IB_SUMMARIES.read().clone()
        }
        (PowSignalEngine::Argon2id, PowSignalScope::ForumsDirectory) => {
            POW_SIGNAL_ARGON2_FORUM_SUMMARIES.read().clone()
        }
    };
    PowSignalReadSnapshot { summaries }
}

/// Compute the adaptive network median deboost work across the 4 recent shards for `scope`.
pub fn recent_median_deboost(_scope: PowSignalScope, snapshot: &PowSignalReadSnapshot) -> u64 {
    let cur = current_pow_signal_epoch();
    a2::median_recent_deboost_units(&snapshot.summaries, cur)
}

/// Fast-track threshold multiplier (4× threshold = at least 24 units ≈ 12 standard clicks)
/// required to collapse an uncontested target immediately without waiting 3–6 days.
pub const FAST_TRACK_THRESHOLD_MULTIPLIER: u64 = 4;

/// Minimum distinct deboost ballots required for immediate fast-track collapse
/// (prevents a single lucky high-bit ballot from collapsing a target alone).
pub const FAST_TRACK_MIN_BALLOTS: usize = 6;

/// Minimum deboost-to-defend ratio required for fast-track when any defense exists.
pub const FAST_TRACK_UNCONTESTED_RATIO: u64 = 10;

/// Apply the client-side fast-track deboost rule on top of standard 3-epoch evaluation:
/// if a target is `Contested` with overwhelming, multi-ballot negative PoW and virtually
/// no defense, promote it to `Deboosted` immediately without relying on self-declared age.
pub fn apply_fast_track_deboost(mut eval: PowSignalEvaluation) -> PowSignalEvaluation {
    if eval.status == PowSignalStatus::Contested {
        let fast_track_work = eval
            .threshold_units
            .saturating_mul(FAST_TRACK_THRESHOLD_MULTIPLIER);
        let uncontested = eval.defend_units == 0
            || eval.deboost_units
                >= eval
                    .defend_units
                    .saturating_mul(FAST_TRACK_UNCONTESTED_RATIO);
        if eval.deboost_units >= fast_track_work
            && eval.deboost_ballots >= FAST_TRACK_MIN_BALLOTS
            && uncontested
        {
            eval.status = PowSignalStatus::Deboosted;
        }
    }
    eval
}

/// Evaluate a target Imageboard or Forum under the 72h anti-trick limbo + fast-track rule.
pub fn evaluate_signal(
    _scope: PowSignalScope,
    snapshot: &PowSignalReadSnapshot,
    target_id: [u8; 32],
    activity_mass_units: u64,
    median_recent_deboost: u64,
) -> PowSignalEvaluation {
    let cur = current_pow_signal_epoch();
    let base = from_a2_eval(a2::evaluate_target_signal(
        &snapshot.summaries,
        cur,
        target_id,
        activity_mass_units,
        median_recent_deboost,
    ));
    apply_fast_track_deboost(base)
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

async fn mine_blake3_ballot_non_blocking(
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
            GRIND_CHUNK_BLAKE3,
        ) {
            return Ok(found);
        }
        nonce = nonce.wrapping_add(GRIND_CHUNK_BLAKE3);
        yield_to_browser().await;
    }
    Err("PoW mining exceeded safety bound; please retry.".to_string())
}

async fn mine_argon2_ballot_non_blocking(
    params: &a2::PowSignalArgon2ParamsV1,
    target_id: [u8; 32],
    direction: a2::PowSignalDirection,
    target_bits: u8,
) -> Result<(a2::PowSignalArgon2BallotV1, u8), String> {
    let required = target_bits.max(a2::MIN_POW_BITS);
    let salt: u64 = rand::random();
    let mut nonce: u64 = rand::random();
    // Yield after every single 16 MiB Argon2id hash so mobile and desktop browsers stay silky smooth.
    for _ in 0..ARGON2_MAX_ATTEMPTS {
        if let Some(found) =
            a2::mine_ballot(params, target_id, direction, salt, required, nonce, 1)
        {
            return Ok(found);
        }
        nonce = nonce.wrapping_add(1);
        yield_to_browser().await;
    }
    Err("Argon2id PoW mining exceeded safety bound; please retry.".to_string())
}

/// Mine a PoW ballot in non-blocking slices using the selected `engine` and publish it
/// into the current 72-hour epoch shard for `(scope, target_id, direction)`.
/// Returns the achieved leading-zero PoW bits.
pub async fn submit_pow_signal_vote(
    scope: PowSignalScope,
    engine: PowSignalEngine,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    target_bits: Option<u8>,
) -> Result<u8, String> {
    if POW_SIGNAL_MINING.peek().is_some() {
        return Err("Another PoW signal vote is already running.".to_string());
    }
    *POW_SIGNAL_MINING.write() = Some((scope, target_id, direction));
    let res = match engine {
        PowSignalEngine::Blake3 => {
            submit_blake3_vote_inner(
                scope,
                target_id,
                direction,
                target_bits.unwrap_or(DEFAULT_CLIENT_POW_BITS),
            )
            .await
        }
        PowSignalEngine::Argon2id => {
            submit_argon2_vote_inner(
                scope,
                target_id,
                direction,
                target_bits.unwrap_or(a2::DEFAULT_CLIENT_POW_BITS),
            )
            .await
        }
    };
    *POW_SIGNAL_MINING.write() = None;
    res
}

async fn submit_blake3_vote_inner(
    scope: PowSignalScope,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    target_bits: u8,
) -> Result<u8, String> {
    let epoch_id = current_pow_signal_epoch();
    let params = pow_signal_params(scope, epoch_id);
    let key = pow_signal_key(scope, epoch_id);
    let cid = *key.id();

    let ballot =
        mine_blake3_ballot_non_blocking(&params, target_id, direction, target_bits).await?;
    let achieved_bits = ballot.pow_bits(&params);

    let mut delta = PowSignalStateV1::default();
    delta.insert_ballot(&params, ballot)?;

    let merged = match scope {
        PowSignalScope::ImageboardsDirectory => {
            let (summary_map, cloned) = {
                let mut shards = POW_SIGNAL_IB_SHARDS.write();
                let entry = shards.entry(epoch_id).or_default();
                entry.merge(&params, &delta)?;
                (summarize_blake3_shard(&params, entry), entry.clone())
            };
            POW_SIGNAL_IB_SUMMARIES
                .write()
                .insert(epoch_id, summary_map);
            cloned
        }
        PowSignalScope::ForumsDirectory => {
            let (summary_map, cloned) = {
                let mut shards = POW_SIGNAL_FORUM_SHARDS.write();
                let entry = shards.entry(epoch_id).or_default();
                entry.merge(&params, &delta)?;
                (summarize_blake3_shard(&params, entry), entry.clone())
            };
            POW_SIGNAL_FORUM_SUMMARIES
                .write()
                .insert(epoch_id, summary_map);
            cloned
        }
    };

    publish_shard_state(
        WasmAsset::PowSignalContract,
        key,
        cid,
        to_cbor_vec(&params),
        to_cbor_vec(&merged),
        MAX_STATE_BYTES,
        achieved_bits,
    )
    .await
}

async fn submit_argon2_vote_inner(
    scope: PowSignalScope,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    target_bits: u8,
) -> Result<u8, String> {
    let epoch_id = current_pow_signal_epoch();
    let params = pow_signal_argon2_params(scope, epoch_id);
    let key = pow_signal_argon2_key(scope, epoch_id);
    let cid = *key.id();

    let (ballot, achieved_bits) = mine_argon2_ballot_non_blocking(
        &params,
        target_id,
        to_a2_direction(direction),
        target_bits,
    )
    .await?;

    let mut delta = a2::PowSignalArgon2StateV1::default();
    delta.insert_ballot(&params, ballot)?;

    let merged = match scope {
        PowSignalScope::ImageboardsDirectory => {
            let mut shards = POW_SIGNAL_ARGON2_IB_SHARDS.write();
            let entry = shards.entry(epoch_id).or_default();
            let summary_map = entry.merge(&params, &delta)?;
            POW_SIGNAL_ARGON2_IB_SUMMARIES
                .write()
                .insert(epoch_id, summary_map);
            entry.clone()
        }
        PowSignalScope::ForumsDirectory => {
            let mut shards = POW_SIGNAL_ARGON2_FORUM_SHARDS.write();
            let entry = shards.entry(epoch_id).or_default();
            let summary_map = entry.merge(&params, &delta)?;
            POW_SIGNAL_ARGON2_FORUM_SUMMARIES
                .write()
                .insert(epoch_id, summary_map);
            entry.clone()
        }
    };

    publish_shard_state(
        WasmAsset::PowSignalArgon2Contract,
        key,
        cid,
        to_cbor_vec(&params),
        to_cbor_vec(&merged),
        a2::MAX_STATE_BYTES,
        achieved_bits,
    )
    .await
}

async fn publish_shard_state(
    asset: WasmAsset,
    key: ContractKey,
    cid: ContractInstanceId,
    params_bytes: Vec<u8>,
    state_bytes: Vec<u8>,
    max_bytes: usize,
    achieved_bits: u8,
) -> Result<u8, String> {
    #[cfg(feature = "no-sync")]
    {
        let _ = (asset, key, cid, params_bytes, state_bytes, max_bytes);
        return Ok(achieved_bits);
    }

    #[cfg(not(feature = "no-sync"))]
    {
        if state_bytes.len() > max_bytes {
            return Err("PoW signal shard exceeds contract limit.".to_string());
        }
        let already_published = PUBLISHED_INSTANCES
            .lock()
            .ok()
            .is_some_and(|p| p.contains(&cid));

        if already_published {
            let upd = ClientRequest::ContractOp(ContractRequest::Update {
                key: key.clone(),
                data: UpdateData::State(state_bytes.clone().into()),
            });
            if send_client_request(upd).await.is_ok() {
                return Ok(achieved_bits);
            }
        }

        let wasm_bytes = load_contract_code(asset).await?;
        let container = ContractContainer::Wasm(ContractWasmAPIVersion::V1(WrappedContract::new(
            wasm_bytes.as_ref().clone().into(),
            Parameters::from(params_bytes),
        )));
        let put = ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::from(state_bytes.clone()),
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
                    data: UpdateData::State(state_bytes.into()),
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_eval(
        status: PowSignalStatus,
        deboost_units: u64,
        defend_units: u64,
        threshold_units: u64,
        deboost_ballots: usize,
    ) -> PowSignalEvaluation {
        PowSignalEvaluation {
            status,
            deboost_units,
            defend_units,
            threshold_units,
            deboost_ballots,
            defend_ballots: usize::from(defend_units > 0),
        }
    }

    #[test]
    fn fast_track_collapses_overwhelming_uncontested_target() {
        // 4x threshold (24 >= 6*4), 6+ ballots, 0 defend => immediate Deboosted
        let ev = apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 24, 0, 6, 6));
        assert_eq!(ev.status, PowSignalStatus::Deboosted);

        // Still fast-tracks if defend is negligible (< 1/10 of deboost)
        let ev2 = apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 40, 4, 6, 8));
        assert_eq!(ev2.status, PowSignalStatus::Deboosted);
    }

    #[test]
    fn fast_track_requires_multi_ballot_and_threshold_multiplier() {
        // Single lucky high-bit ballot (128 units, 1 ballot) stays Contested
        let lucky = apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 128, 0, 6, 1));
        assert_eq!(lucky.status, PowSignalStatus::Contested);

        // Below 4x threshold (22 < 24) stays Contested even with 10 ballots
        let low_work = apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 22, 0, 6, 10));
        assert_eq!(low_work.status, PowSignalStatus::Contested);
    }

    #[test]
    fn real_defense_cancels_fast_track_immediately() {
        // 4 units of defense against 24 units of deboost (24 < 4*10) cancels fast-track
        let defended = apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 24, 4, 6, 8));
        assert_eq!(defended.status, PowSignalStatus::Contested);

        // Normal status is never promoted
        let normal = apply_fast_track_deboost(mk_eval(PowSignalStatus::Normal, 30, 16, 6, 10));
        assert_eq!(normal.status, PowSignalStatus::Normal);
    }
}
