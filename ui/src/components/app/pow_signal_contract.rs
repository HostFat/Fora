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

/// Precomputed BLAKE3 bucket summaries filtered to Bitcoin-anchored ballots only.
pub static POW_SIGNAL_IB_BTC_SUMMARIES: GlobalSignal<
    BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
> = Global::new(BTreeMap::new);

/// Precomputed BLAKE3 bucket summaries for O(1) UI evaluation without rehashing on render.
pub static POW_SIGNAL_FORUM_SUMMARIES: GlobalSignal<
    BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
> = Global::new(BTreeMap::new);

/// Precomputed BLAKE3 bucket summaries filtered to Bitcoin-anchored ballots only.
pub static POW_SIGNAL_FORUM_BTC_SUMMARIES: GlobalSignal<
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

/// Precomputed Argon2id bucket summaries filtered to Bitcoin-anchored ballots only.
pub static POW_SIGNAL_ARGON2_IB_BTC_SUMMARIES: GlobalSignal<
    BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
> = Global::new(BTreeMap::new);

/// Precomputed Argon2id bucket summaries for O(1) UI evaluation without rehashing.
pub static POW_SIGNAL_ARGON2_FORUM_SUMMARIES: GlobalSignal<
    BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
> = Global::new(BTreeMap::new);

/// Precomputed Argon2id bucket summaries filtered to Bitcoin-anchored ballots only.
pub static POW_SIGNAL_ARGON2_FORUM_BTC_SUMMARIES: GlobalSignal<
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

impl PowSignalReadSnapshot {
    /// Fold legacy/alias target IDs into each logical canonical target ID (e.g.
    /// Imageboard `board_scope_id` absorbing historical `v1`/`v2`/`v3` contract
    /// instance IDs) so community PoW votes survive contract WASM upgrades intact.
    pub fn with_alias_groups(&self, groups: &[([u8; 32], Vec<[u8; 32]>)]) -> Self {
        if groups.is_empty() || self.summaries.is_empty() {
            return self.clone();
        }
        let mut out = self.summaries.clone();
        for map in out.values_mut() {
            for (canonical, aliases) in groups {
                let mut agg = map.get(canonical).cloned().unwrap_or(a2::PrecomputedBucketSummary {
                    deboost_work: 0,
                    defend_work: 0,
                    deboost_ballots: 0,
                    defend_ballots: 0,
                });
                let mut touched = false;
                let mut seen: HashSet<[u8; 32]> = HashSet::new();
                seen.insert(*canonical);
                for alias in aliases {
                    if !seen.insert(*alias) {
                        continue;
                    }
                    if let Some(a) = map.get(alias) {
                        agg.deboost_work = agg.deboost_work.saturating_add(a.deboost_work);
                        agg.defend_work = agg.defend_work.saturating_add(a.defend_work);
                        agg.deboost_ballots = agg.deboost_ballots.saturating_add(a.deboost_ballots);
                        agg.defend_ballots = agg.defend_ballots.saturating_add(a.defend_ballots);
                        touched = true;
                    }
                }
                if touched {
                    map.insert(*canonical, agg);
                }
            }
        }
        Self { summaries: out }
    }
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

fn summarize_blake3_shard_btc(
    params: &PowSignalParamsV1,
    state: &PowSignalStateV1,
    valid_tags: &HashSet<u64>,
) -> BTreeMap<[u8; 32], a2::PrecomputedBucketSummary> {
    if valid_tags.is_empty() {
        return BTreeMap::new();
    }
    let mut out = BTreeMap::new();
    for (&target_id, bucket) in &state.targets {
        let mut deboost_work = 0u64;
        let mut deboost_ballots = 0usize;
        for b in &bucket.deboost {
            let tag = crate::components::app::freenet_bitcoin::extract_salt_tag48(b.salt);
            if valid_tags.contains(&tag) {
                deboost_work = deboost_work.saturating_add(b.work_units(params));
                deboost_ballots = deboost_ballots.saturating_add(1);
            }
        }
        let mut defend_work = 0u64;
        let mut defend_ballots = 0usize;
        for b in &bucket.defend {
            let tag = crate::components::app::freenet_bitcoin::extract_salt_tag48(b.salt);
            if valid_tags.contains(&tag) {
                defend_work = defend_work.saturating_add(b.work_units(params));
                defend_ballots = defend_ballots.saturating_add(1);
            }
        }
        if deboost_ballots > 0 || defend_ballots > 0 {
            out.insert(
                target_id,
                a2::PrecomputedBucketSummary {
                    deboost_work,
                    defend_work,
                    deboost_ballots,
                    defend_ballots,
                },
            );
        }
    }
    out
}

fn summarize_argon2_shard_btc(
    params: &a2::PowSignalArgon2ParamsV1,
    state: &a2::PowSignalArgon2StateV1,
    valid_tags: &HashSet<u64>,
) -> BTreeMap<[u8; 32], a2::PrecomputedBucketSummary> {
    if valid_tags.is_empty() {
        return BTreeMap::new();
    }
    let mut out = BTreeMap::new();
    for (&target_id, bucket) in &state.targets {
        let mut deboost_work = 0u64;
        let mut deboost_ballots = 0usize;
        for b in &bucket.deboost {
            let tag = crate::components::app::freenet_bitcoin::extract_salt_tag48(b.salt);
            if valid_tags.contains(&tag) {
                deboost_work =
                    deboost_work.saturating_add(a2::work_units_for_bits(b.pow_bits(params)));
                deboost_ballots = deboost_ballots.saturating_add(1);
            }
        }
        let mut defend_work = 0u64;
        let mut defend_ballots = 0usize;
        for b in &bucket.defend {
            let tag = crate::components::app::freenet_bitcoin::extract_salt_tag48(b.salt);
            if valid_tags.contains(&tag) {
                defend_work =
                    defend_work.saturating_add(a2::work_units_for_bits(b.pow_bits(params)));
                defend_ballots = defend_ballots.saturating_add(1);
            }
        }
        if deboost_ballots > 0 || defend_ballots > 0 {
            out.insert(
                target_id,
                a2::PrecomputedBucketSummary {
                    deboost_work,
                    defend_work,
                    deboost_ballots,
                    defend_ballots,
                },
            );
        }
    }
    out
}

/// Recompute all BTC-anchored PoW signal summary maps after `freenet-bitcoin`
/// learns new verified mainnet blocks (either from live sync or delegate cache).
pub fn recompute_all_summaries_for_btc_cache() {
    {
        let shards = POW_SIGNAL_IB_SHARDS.peek();
        let mut next = BTreeMap::new();
        for (&ep, st) in shards.iter() {
            let params = pow_signal_params(PowSignalScope::ImageboardsDirectory, ep);
            let tags = crate::components::app::freenet_bitcoin::known_btc_anchor_tags_for_epoch(
                PowSignalScope::ImageboardsDirectory as u8,
                ep,
            );
            next.insert(ep, summarize_blake3_shard_btc(&params, st, &tags));
        }
        *POW_SIGNAL_IB_BTC_SUMMARIES.write() = next;
    }
    {
        let shards = POW_SIGNAL_FORUM_SHARDS.peek();
        let mut next = BTreeMap::new();
        for (&ep, st) in shards.iter() {
            let params = pow_signal_params(PowSignalScope::ForumsDirectory, ep);
            let tags = crate::components::app::freenet_bitcoin::known_btc_anchor_tags_for_epoch(
                PowSignalScope::ForumsDirectory as u8,
                ep,
            );
            next.insert(ep, summarize_blake3_shard_btc(&params, st, &tags));
        }
        *POW_SIGNAL_FORUM_BTC_SUMMARIES.write() = next;
    }
    if !POW_SIGNAL_ARGON2_IB_SHARDS.peek().is_empty() {
        let shards = POW_SIGNAL_ARGON2_IB_SHARDS.peek();
        let mut next = BTreeMap::new();
        for (&ep, st) in shards.iter() {
            let params = pow_signal_argon2_params(PowSignalScope::ImageboardsDirectory, ep);
            let tags = crate::components::app::freenet_bitcoin::known_btc_anchor_tags_for_epoch(
                PowSignalScope::ImageboardsDirectory as u8,
                ep,
            );
            next.insert(ep, summarize_argon2_shard_btc(&params, st, &tags));
        }
        *POW_SIGNAL_ARGON2_IB_BTC_SUMMARIES.write() = next;
    }
    if !POW_SIGNAL_ARGON2_FORUM_SHARDS.peek().is_empty() {
        let shards = POW_SIGNAL_ARGON2_FORUM_SHARDS.peek();
        let mut next = BTreeMap::new();
        for (&ep, st) in shards.iter() {
            let params = pow_signal_argon2_params(PowSignalScope::ForumsDirectory, ep);
            let tags = crate::components::app::freenet_bitcoin::known_btc_anchor_tags_for_epoch(
                PowSignalScope::ForumsDirectory as u8,
                ep,
            );
            next.insert(ep, summarize_argon2_shard_btc(&params, st, &tags));
        }
        *POW_SIGNAL_ARGON2_FORUM_BTC_SUMMARIES.write() = next;
    }
}

static INSTANCE_TO_SHARD: LazyLock<
    Mutex<HashMap<ContractInstanceId, (PowSignalEngine, PowSignalScope, u32)>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));
static PROBED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static PUBLISHED_INSTANCES: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
/// Session-local vote counter per `(scope, target_id, direction)` to gently ramp
/// BLAKE3 click difficulty after repeated votes on the same target (anti-boredom click spam).
static SESSION_VOTES_PER_TARGET: LazyLock<Mutex<HashMap<(u8, [u8; 32], u8), u32>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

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
    crate::components::app::freenet_bitcoin::ensure_bitcoin_tip_synced();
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
            let btc_tags = crate::components::app::freenet_bitcoin::known_btc_anchor_tags_for_epoch(
                scope as u8,
                epoch_id,
            );
            match scope {
                PowSignalScope::ImageboardsDirectory => {
                    let summary_opt = {
                        let mut shards = POW_SIGNAL_IB_SHARDS.write();
                        let entry = shards.entry(epoch_id).or_default();
                        if entry.merge(&params, &incoming).is_ok() {
                            Some((
                                summarize_blake3_shard(&params, entry),
                                summarize_blake3_shard_btc(&params, entry, &btc_tags),
                            ))
                        } else {
                            None
                        }
                    };
                    if let Some((summary_map, btc_map)) = summary_opt {
                        POW_SIGNAL_IB_SUMMARIES
                            .write()
                            .insert(epoch_id, summary_map);
                        POW_SIGNAL_IB_BTC_SUMMARIES
                            .write()
                            .insert(epoch_id, btc_map);
                    }
                }
                PowSignalScope::ForumsDirectory => {
                    let summary_opt = {
                        let mut shards = POW_SIGNAL_FORUM_SHARDS.write();
                        let entry = shards.entry(epoch_id).or_default();
                        if entry.merge(&params, &incoming).is_ok() {
                            Some((
                                summarize_blake3_shard(&params, entry),
                                summarize_blake3_shard_btc(&params, entry, &btc_tags),
                            ))
                        } else {
                            None
                        }
                    };
                    if let Some((summary_map, btc_map)) = summary_opt {
                        POW_SIGNAL_FORUM_SUMMARIES
                            .write()
                            .insert(epoch_id, summary_map);
                        POW_SIGNAL_FORUM_BTC_SUMMARIES
                            .write()
                            .insert(epoch_id, btc_map);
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
            let btc_tags = crate::components::app::freenet_bitcoin::known_btc_anchor_tags_for_epoch(
                scope as u8,
                epoch_id,
            );
            match scope {
                PowSignalScope::ImageboardsDirectory => {
                    let mut shards = POW_SIGNAL_ARGON2_IB_SHARDS.write();
                    let entry = shards.entry(epoch_id).or_default();
                    if let Ok(summary_map) = entry.merge(&params, &incoming) {
                        let btc_map = summarize_argon2_shard_btc(&params, entry, &btc_tags);
                        POW_SIGNAL_ARGON2_IB_SUMMARIES
                            .write()
                            .insert(epoch_id, summary_map);
                        POW_SIGNAL_ARGON2_IB_BTC_SUMMARIES
                            .write()
                            .insert(epoch_id, btc_map);
                    }
                }
                PowSignalScope::ForumsDirectory => {
                    let mut shards = POW_SIGNAL_ARGON2_FORUM_SHARDS.write();
                    let entry = shards.entry(epoch_id).or_default();
                    if let Ok(summary_map) = entry.merge(&params, &incoming) {
                        let btc_map = summarize_argon2_shard_btc(&params, entry, &btc_tags);
                        POW_SIGNAL_ARGON2_FORUM_SUMMARIES
                            .write()
                            .insert(epoch_id, summary_map);
                        POW_SIGNAL_ARGON2_FORUM_BTC_SUMMARIES
                            .write()
                            .insert(epoch_id, btc_map);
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
/// Strictly fail-open: when `POW_SIGNAL_BTC_ONLY` is enabled, uses BTC-anchored summaries ONLY
/// if at least one verified Bitcoin mainnet block is cached; otherwise counts all valid ballots.
pub fn read_pow_signal_snapshot(
    scope: PowSignalScope,
    engine: PowSignalEngine,
) -> PowSignalReadSnapshot {
    let btc_only_requested = *crate::components::app::freenet_bitcoin::POW_SIGNAL_BTC_ONLY.read();
    let has_verified_btc_blocks = !crate::components::app::freenet_bitcoin::BTC_TIP_STATE
        .read()
        .blocks
        .is_empty();
    let use_btc_only = btc_only_requested && has_verified_btc_blocks;
    let summaries = match (use_btc_only, engine, scope) {
        (false, PowSignalEngine::Blake3, PowSignalScope::ImageboardsDirectory) => {
            POW_SIGNAL_IB_SUMMARIES.read().clone()
        }
        (false, PowSignalEngine::Blake3, PowSignalScope::ForumsDirectory) => {
            POW_SIGNAL_FORUM_SUMMARIES.read().clone()
        }
        (false, PowSignalEngine::Argon2id, PowSignalScope::ImageboardsDirectory) => {
            POW_SIGNAL_ARGON2_IB_SUMMARIES.read().clone()
        }
        (false, PowSignalEngine::Argon2id, PowSignalScope::ForumsDirectory) => {
            POW_SIGNAL_ARGON2_FORUM_SUMMARIES.read().clone()
        }
        (true, PowSignalEngine::Blake3, PowSignalScope::ImageboardsDirectory) => {
            POW_SIGNAL_IB_BTC_SUMMARIES.read().clone()
        }
        (true, PowSignalEngine::Blake3, PowSignalScope::ForumsDirectory) => {
            POW_SIGNAL_FORUM_BTC_SUMMARIES.read().clone()
        }
        (true, PowSignalEngine::Argon2id, PowSignalScope::ImageboardsDirectory) => {
            POW_SIGNAL_ARGON2_IB_BTC_SUMMARIES.read().clone()
        }
        (true, PowSignalEngine::Argon2id, PowSignalScope::ForumsDirectory) => {
            POW_SIGNAL_ARGON2_FORUM_BTC_SUMMARIES.read().clone()
        }
    };
    PowSignalReadSnapshot { summaries }
}

/// Reactively count `(btc_anchored_ballots, total_ballots)` across the recent 4-epoch window
/// for `(scope, engine)` so the PoW Info modal can display live anchoring coverage.
pub fn btc_anchored_ballot_counts(
    scope: PowSignalScope,
    engine: PowSignalEngine,
) -> (usize, usize) {
    let cur = current_pow_signal_epoch();
    let min_ep = cur.saturating_sub(RECENT_EPOCH_WINDOW.saturating_sub(1));
    let count_map =
        |map: &BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>| -> usize {
            map.range(min_ep..=cur)
                .flat_map(|(_, targets)| targets.values())
                .map(|b| b.deboost_ballots.saturating_add(b.defend_ballots))
                .sum()
        };
    match (engine, scope) {
        (PowSignalEngine::Blake3, PowSignalScope::ImageboardsDirectory) => (
            count_map(&POW_SIGNAL_IB_BTC_SUMMARIES.read()),
            count_map(&POW_SIGNAL_IB_SUMMARIES.read()),
        ),
        (PowSignalEngine::Blake3, PowSignalScope::ForumsDirectory) => (
            count_map(&POW_SIGNAL_FORUM_BTC_SUMMARIES.read()),
            count_map(&POW_SIGNAL_FORUM_SUMMARIES.read()),
        ),
        (PowSignalEngine::Argon2id, PowSignalScope::ImageboardsDirectory) => (
            count_map(&POW_SIGNAL_ARGON2_IB_BTC_SUMMARIES.read()),
            count_map(&POW_SIGNAL_ARGON2_IB_SUMMARIES.read()),
        ),
        (PowSignalEngine::Argon2id, PowSignalScope::ForumsDirectory) => (
            count_map(&POW_SIGNAL_ARGON2_FORUM_BTC_SUMMARIES.read()),
            count_map(&POW_SIGNAL_ARGON2_FORUM_SUMMARIES.read()),
        ),
    }
}

/// Minimum number of *other* listed directory targets required before the adaptive
/// network median can raise thresholds above `BASE_CONTEST_FLOOR_UNITS`.
pub const MIN_OTHER_TARGETS_FOR_MEDIAN: usize = 5;

fn decayed_deboost_at_summaries(
    summaries: &BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
    ref_epoch: u32,
    target_id: [u8; 32],
) -> u64 {
    let weights: [(u32, u64); 4] = [(0, 8), (1, 4), (2, 2), (3, 1)];
    let mut scaled = 0u64;
    for (age, weight) in weights {
        let Some(ep) = ref_epoch.checked_sub(age) else {
            continue;
        };
        let Some(b) = summaries.get(&ep).and_then(|m| m.get(&target_id)) else {
            continue;
        };
        scaled = scaled.saturating_add(b.deboost_work.saturating_mul(weight));
    }
    scaled / 8
}

/// Compute a leave-one-out network median of recent deboost work across *all* other
/// listed directory targets (including uncontested `0`-work targets).
///
/// Excluding `exclude_target` prevents a single heavily-reported listing from inflating
/// its own threshold, and including `0`-work listings ensures the adaptive median only
/// rises during genuine directory-wide botnet raids (>=50% of listings attacked).
pub fn median_deboost_for_target_at(
    summaries: &BTreeMap<u32, BTreeMap<[u8; 32], a2::PrecomputedBucketSummary>>,
    cur_epoch: u32,
    all_directory_targets: &[[u8; 32]],
    exclude_target: [u8; 32],
) -> u64 {
    let mut seen = HashSet::with_capacity(all_directory_targets.len());
    let mut scores: Vec<u64> = Vec::with_capacity(all_directory_targets.len());
    for &tid in all_directory_targets {
        if tid == exclude_target || !seen.insert(tid) {
            continue;
        }
        scores.push(decayed_deboost_at_summaries(summaries, cur_epoch, tid));
    }
    if scores.len() < MIN_OTHER_TARGETS_FOR_MEDIAN {
        return 0;
    }
    scores.sort_unstable();
    scores[(scores.len() - 1) / 2]
}

/// Compute the leave-one-out adaptive network median for `exclude_target` at the current epoch.
pub fn median_deboost_for_target(
    snapshot: &PowSignalReadSnapshot,
    all_directory_targets: &[[u8; 32]],
    exclude_target: [u8; 32],
) -> u64 {
    median_deboost_for_target_at(
        &snapshot.summaries,
        current_pow_signal_epoch(),
        all_directory_targets,
        exclude_target,
    )
}

/// Absolute minimum deboost work units required for immediate fast-track collapse
/// (prudent floor against drive-by solo trolling; easily reached by a real community).
pub const FAST_TRACK_MIN_WORK_UNITS: u64 = 256;

/// Fast-track threshold multiplier (scales with adaptive threshold under network-wide raids).
pub const FAST_TRACK_THRESHOLD_MULTIPLIER: u64 = 4;

/// Minimum distinct deboost ballots required for immediate fast-track collapse
/// (prevents a few lucky high-bit ballots from collapsing a target alone).
pub const FAST_TRACK_MIN_BALLOTS: usize = 12;

/// Minimum deboost-to-defend ratio required for fast-track when any defense exists.
pub const FAST_TRACK_UNCONTESTED_RATIO: u64 = 10;

/// Progressive session-local BLAKE3 bit ramp per target so normal 1–3 click votes stay
/// instant while bored repetitive clicking slows down naturally (capped at 22 bits).
pub const fn adaptive_session_blake3_bits(prior_votes_in_session: u32) -> u8 {
    match prior_votes_in_session {
        0..=2 => DEFAULT_CLIENT_POW_BITS, // 19 bits
        3..=5 => DEFAULT_CLIENT_POW_BITS + 1, // 20 bits
        6..=9 => DEFAULT_CLIENT_POW_BITS + 2, // 21 bits
        _ => DEFAULT_CLIENT_POW_BITS + 3, // 22 bits cap
    }
}

/// Apply the client-side fast-track deboost rule on top of standard 3-epoch evaluation:
/// if a target is `Contested` with overwhelming, multi-ballot negative PoW and virtually
/// no defense, promote it to `Deboosted` immediately without relying on self-declared age.
pub fn apply_fast_track_deboost(mut eval: PowSignalEvaluation) -> PowSignalEvaluation {
    if eval.status == PowSignalStatus::Contested {
        let fast_track_work = eval
            .threshold_units
            .saturating_mul(FAST_TRACK_THRESHOLD_MULTIPLIER)
            .max(FAST_TRACK_MIN_WORK_UNITS);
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
    let (salt, _) = crate::components::app::freenet_bitcoin::next_pow_signal_ballot_salt(
        params.scope as u8,
        params.epoch_id,
    );
    let mut nonce: u64 = rand::random();
    let max_chunks = 2000u64; // up to 40M hashes safety bound (comfortably covers 22-bit ramp)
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
    let (salt, _) = crate::components::app::freenet_bitcoin::next_pow_signal_ballot_salt(
        params.scope as u8,
        params.epoch_id,
    );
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
    let vote_key = (scope as u8, target_id, direction as u8);
    let prior_votes = SESSION_VOTES_PER_TARGET
        .lock()
        .ok()
        .and_then(|m| m.get(&vote_key).copied())
        .unwrap_or(0);
    let res = match engine {
        PowSignalEngine::Blake3 => {
            let bits = target_bits.unwrap_or_else(|| adaptive_session_blake3_bits(prior_votes));
            submit_blake3_vote_inner(scope, target_id, direction, bits).await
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
    if res.is_ok() {
        if let Ok(mut m) = SESSION_VOTES_PER_TARGET.lock() {
            *m.entry(vote_key).or_insert(0) = prior_votes.saturating_add(1);
        }
    }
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

    let btc_tags = crate::components::app::freenet_bitcoin::known_btc_anchor_tags_for_epoch(
        scope as u8,
        epoch_id,
    );
    let merged = match scope {
        PowSignalScope::ImageboardsDirectory => {
            let (summary_map, btc_map, cloned) = {
                let mut shards = POW_SIGNAL_IB_SHARDS.write();
                let entry = shards.entry(epoch_id).or_default();
                entry.merge(&params, &delta)?;
                (
                    summarize_blake3_shard(&params, entry),
                    summarize_blake3_shard_btc(&params, entry, &btc_tags),
                    entry.clone(),
                )
            };
            POW_SIGNAL_IB_SUMMARIES
                .write()
                .insert(epoch_id, summary_map);
            POW_SIGNAL_IB_BTC_SUMMARIES
                .write()
                .insert(epoch_id, btc_map);
            cloned
        }
        PowSignalScope::ForumsDirectory => {
            let (summary_map, btc_map, cloned) = {
                let mut shards = POW_SIGNAL_FORUM_SHARDS.write();
                let entry = shards.entry(epoch_id).or_default();
                entry.merge(&params, &delta)?;
                (
                    summarize_blake3_shard(&params, entry),
                    summarize_blake3_shard_btc(&params, entry, &btc_tags),
                    entry.clone(),
                )
            };
            POW_SIGNAL_FORUM_SUMMARIES
                .write()
                .insert(epoch_id, summary_map);
            POW_SIGNAL_FORUM_BTC_SUMMARIES
                .write()
                .insert(epoch_id, btc_map);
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

    let btc_tags = crate::components::app::freenet_bitcoin::known_btc_anchor_tags_for_epoch(
        scope as u8,
        epoch_id,
    );
    let merged = match scope {
        PowSignalScope::ImageboardsDirectory => {
            let mut shards = POW_SIGNAL_ARGON2_IB_SHARDS.write();
            let entry = shards.entry(epoch_id).or_default();
            let summary_map = entry.merge(&params, &delta)?;
            let btc_map = summarize_argon2_shard_btc(&params, entry, &btc_tags);
            POW_SIGNAL_ARGON2_IB_SUMMARIES
                .write()
                .insert(epoch_id, summary_map);
            POW_SIGNAL_ARGON2_IB_BTC_SUMMARIES
                .write()
                .insert(epoch_id, btc_map);
            entry.clone()
        }
        PowSignalScope::ForumsDirectory => {
            let mut shards = POW_SIGNAL_ARGON2_FORUM_SHARDS.write();
            let entry = shards.entry(epoch_id).or_default();
            let summary_map = entry.merge(&params, &delta)?;
            let btc_map = summarize_argon2_shard_btc(&params, entry, &btc_tags);
            POW_SIGNAL_ARGON2_FORUM_SUMMARIES
                .write()
                .insert(epoch_id, summary_map);
            POW_SIGNAL_ARGON2_FORUM_BTC_SUMMARIES
                .write()
                .insert(epoch_id, btc_map);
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
        // >= 256 units, >= 12 ballots, 0 defend => immediate Deboosted
        let ev = apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 256, 0, 6, 12));
        assert_eq!(ev.status, PowSignalStatus::Deboosted);

        // Real-world ratio (464 contest vs 32 defend => 14.5x >= 10x, >= 256u, >= 12 ballots) => Deboosted
        let ev2 = apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 464, 32, 6, 14));
        assert_eq!(ev2.status, PowSignalStatus::Deboosted);
    }

    #[test]
    fn fast_track_requires_multi_ballot_and_prudent_floor() {
        // Single lucky high-bit ballot (512 units, 1 ballot) stays Contested
        let lucky = apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 512, 0, 6, 1));
        assert_eq!(lucky.status, PowSignalStatus::Contested);

        // Drive-by solo clicks (40 units, 12 ballots < 256 floor) stay Contested
        let low_work = apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 40, 0, 6, 12));
        assert_eq!(low_work.status, PowSignalStatus::Contested);

        // When network raid raises threshold to 100, 4x threshold = 400 > 256 applies
        let high_thresh =
            apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 300, 0, 100, 20));
        assert_eq!(high_thresh.status, PowSignalStatus::Contested);
    }

    #[test]
    fn real_defense_cancels_fast_track_immediately() {
        // 30 units of defense against 280 units of deboost (280 < 30*10) cancels fast-track
        let defended =
            apply_fast_track_deboost(mk_eval(PowSignalStatus::Contested, 280, 30, 6, 16));
        assert_eq!(defended.status, PowSignalStatus::Contested);

        // Normal status is never promoted
        let normal = apply_fast_track_deboost(mk_eval(PowSignalStatus::Normal, 400, 220, 6, 20));
        assert_eq!(normal.status, PowSignalStatus::Normal);
    }

    #[test]
    fn leave_one_out_median_prevents_self_inflation_and_counts_zero_targets() {
        let ep = 100u32;
        let t1 = [1u8; 32];
        let t2 = [2u8; 32];
        let mut ep_map = BTreeMap::new();
        ep_map.insert(
            t1,
            a2::PrecomputedBucketSummary {
                deboost_work: 464,
                defend_work: 32,
                deboost_ballots: 20,
                defend_ballots: 4,
            },
        );
        ep_map.insert(
            t2,
            a2::PrecomputedBucketSummary {
                deboost_work: 258,
                defend_work: 152,
                deboost_ballots: 12,
                defend_ballots: 8,
            },
        );
        let mut summaries = BTreeMap::new();
        summaries.insert(ep, ep_map);

        // Small directory (3 boards) => median stays 0 (base threshold = 6), never 464!
        let small_dir = vec![t1, t2, [3u8; 32]];
        assert_eq!(median_deboost_for_target_at(&summaries, ep, &small_dir, t1), 0);

        // Larger peaceful directory (10 boards, 8 uncontested = 0) => median stays 0
        let peaceful_dir: Vec<[u8; 32]> = (1u8..=10).map(|i| [i; 32]).collect();
        assert_eq!(
            median_deboost_for_target_at(&summaries, ep, &peaceful_dir, t1),
            0
        );

        // Genuine directory-wide raid (>50% of other boards attacked with 100u) => median rises to 100
        let mut raid_map = BTreeMap::new();
        for i in 1u8..=10 {
            raid_map.insert(
                [i; 32],
                a2::PrecomputedBucketSummary {
                    deboost_work: if i == 1 { 464 } else if i <= 7 { 100 } else { 0 },
                    defend_work: 0,
                    deboost_ballots: 5,
                    defend_ballots: 0,
                },
            );
        }
        let mut raid_summaries = BTreeMap::new();
        raid_summaries.insert(ep, raid_map);
        assert_eq!(
            median_deboost_for_target_at(&raid_summaries, ep, &peaceful_dir, t1),
            100
        );
    }

    #[test]
    fn session_blake3_ramp_scales_gently_and_caps_at_22_bits() {
        assert_eq!(adaptive_session_blake3_bits(0), 19);
        assert_eq!(adaptive_session_blake3_bits(2), 19);
        assert_eq!(adaptive_session_blake3_bits(3), 20);
        assert_eq!(adaptive_session_blake3_bits(6), 21);
        assert_eq!(adaptive_session_blake3_bits(10), 22);
        assert_eq!(adaptive_session_blake3_bits(50), 22);
    }

    #[test]
    fn btc_anchored_shard_summary_filters_only_matching_ballots() {
        use crate::components::app::freenet_bitcoin::{
            compute_btc_anchor_tag48, pack_btc_anchored_salt,
        };
        let scope = PowSignalScope::ImageboardsDirectory;
        let epoch_id = 777u32;
        let params = pow_signal_params(scope, epoch_id);
        let target_id = [0x42u8; 32];
        let btc_hash = [0x99u8; 32];

        let anchored_salt = pack_btc_anchored_salt(scope as u8, epoch_id, &btc_hash, 0x1234);
        let anchored_ballot = mine_ballot(
            &params,
            target_id,
            PowSignalDirection::Deboost,
            anchored_salt,
            MIN_POW_BITS,
            0,
            10_000_000,
        )
        .expect("anchored ballot");
        let random_ballot = mine_ballot(
            &params,
            target_id,
            PowSignalDirection::Deboost,
            0xDEAD_BEEF_CAFE_BABEu64,
            MIN_POW_BITS,
            0,
            10_000_000,
        )
        .expect("random ballot");

        let mut state = PowSignalStateV1::default();
        state.insert_ballot(&params, anchored_ballot).unwrap();
        state.insert_ballot(&params, random_ballot).unwrap();

        let full = summarize_blake3_shard(&params, &state);
        assert_eq!(full.get(&target_id).unwrap().deboost_ballots, 2);

        let mut tags = HashSet::new();
        tags.insert(compute_btc_anchor_tag48(scope as u8, epoch_id, &btc_hash));
        let btc_only = summarize_blake3_shard_btc(&params, &state, &tags);
        let entry = btc_only.get(&target_id).unwrap();
        assert_eq!(entry.deboost_ballots, 1);
        assert!(entry.deboost_work >= 1);
        assert!(entry.deboost_work < full.get(&target_id).unwrap().deboost_work);
    }
}
