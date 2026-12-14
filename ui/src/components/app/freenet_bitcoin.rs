//! Optional, strictly fail-open client integration with `freenet/freenet-bitcoin`
//! (`BitcoinTipContract` on Bitcoin mainnet, discovered via its frozen
//! `freenet-migrate` pointer contract so Fora survives any future re-key of
//! `freenet-bitcoin` automatically).
//!
//! Used as an unpredictable anti-pre-mining entropy beacon for:
//! - Community PoW Signal ballots (`#/explore` and `#/ib`, both BLAKE3 and Argon2id),
//!   packing a 48-bit Bitcoin block commitment + 16-bit local nonce inside the
//!   existing `ballot.salt: u64` field (zero contract WASM re-keying, 100% backward
//!   compatible with existing shards and older clients).
//! - Imageboard Raid Mode `pow_epoch_nonce` entropy mixing.
//!
//! Fail-open guarantee:
//! - Reading `freenet-bitcoin` runs asynchronously in the background with a 10-minute
//!   probe cooldown and zero external HTTP requests.
//! - If the bridge is unreachable, stopped, or stale (`> 6 hours` behind local time),
//!   Fora silently falls back to standard CSPRNG salts and counts all valid PoW ballots
//!   normally without errors or UI disruption.

use crate::components::app::pow_signal_contract::now_ms_u64;
#[cfg(not(feature = "no-sync"))]
use crate::components::app::send_client_request;
use crate::constants::contract_key_from_code_hash;
use crate::util::to_cbor_vec;
use dioxus::prelude::*;
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
#[cfg(not(feature = "no-sync"))]
use freenet_stdlib::client_api::{ClientRequest, ContractRequest};
use freenet_stdlib::client_api::ContractResponse;
use freenet_stdlib::prelude::{ContractInstanceId, ContractKey, UpdateData};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

/// Fixed Freenet web-container ID of the official `freenet-bitcoin` webapp
/// (updated in place via `fdev website update --key freenet-bitcoin`).
pub const FREENET_BITCOIN_WEBAPP_ID: &str = "6s9q7nSCmPrHY85RfPjQpdHo7WTFabDCTtsJAzHXfuLN";

/// Adaptive URL for the `freenet-bitcoin` Freenet webapp: opens directly on the
/// user's active Freenet node (local/LAN/gateway) or falls back to `freenet.org/open`.
pub fn freenet_bitcoin_app_href() -> String {
    crate::util::links::resolve_board_link_href(&format!("freenet:{FREENET_BITCOIN_WEBAPP_ID}/"))
        .unwrap_or_else(|| format!("https://freenet.org/open/#{FREENET_BITCOIN_WEBAPP_ID}/"))
}

/// Official `freenet/freenet-bitcoin` mainnet bridge verifying key (Ed25519, base58).
pub const FREENET_BITCOIN_BRIDGE_ID_B58: &str = "4MZnDAQWccEWXBUb1wt4iTEkDi6Z2MCcZ9WQN1umRsVL";

/// Frozen `freenet-migrate` pointer contract code hash (base58).
pub const POINTER_CODE_HASH_B58: &str = "8wnAPaSRY1oYZCz723fdwK6BgzL6q8ozP3buVovXnt6v";

/// Pointer `app_id` published by `freenet-bitcoin` for `BitcoinTipContract`.
pub const TIP_POINTER_APP_ID: &[u8] = b"freenet-bitcoin.tip";

/// Expected deterministic base58 ID of the mainnet tip pointer contract.
#[cfg_attr(not(test), allow(dead_code))]
pub const EXPECTED_TIP_POINTER_ID_B58: &str = "G9brbHSKXEdFZW8jKtfMHYT2GcrvJH6jhebkykN35mo9";

const POINTER_SIGNING_DOMAIN: &[u8] = b"freenet-pointer/state-v1";
const POINTER_STATE_LEN: usize = 4 + 32 + 64;
const TIP_DOMAIN: &[u8] = b"freenet-bitcoin/tip/v1\0";
const POW_SIGNAL_ANCHOR_DOMAIN: &[u8] = b"fora-powsig-btc-v1\0";
const IB_RAID_ANCHOR_DOMAIN: &[u8] = b"fora-ib-raid-btc-v1\0";

/// Maximum age (seconds) of the latest Bitcoin block timestamp for the beacon
/// to be considered fresh and actively used when anchoring new PoW ballots.
pub const FRESHNESS_MAX_AGE_SECS: u64 = 6 * 3600;

/// Confirmation depth offset (`tip - 2`) chosen when anchoring new ballots to
/// avoid 1-block Bitcoin micro-reorgs.
const ANCHOR_CONFIRMATION_OFFSET: u32 = 2;

/// Maximum number of verified mainnet blocks retained locally in RAM & delegate
/// cache (~3.5 days of blocks, comfortably spanning a full 72-hour PoW epoch).
pub const MAX_CACHED_BLOCKS: usize = 512;

/// Maximum CBOR payload size accepted for `BitcoinTipContract` (protects WASM
/// memory even if retention grows from 64 to 1,008+ blocks in the future).
const MAX_TIP_STATE_BYTES: usize = 2 * 1024 * 1024;

/// Minimum spacing between background pointer/tip re-probes when offline (10 min).
const PROBE_COOLDOWN_MS: u64 = 10 * 60 * 1000;

/// Debounce interval for persisting the observed block cache to `chat_delegate`.
const CACHE_PERSIST_DEBOUNCE_MS: u64 = 30_000;

/// Optional user toggle (session-only, off by default) to restrict PoW Signal
/// tallying exclusively to Bitcoin-anchored ballots during a suspected pre-mining attack.
pub static POW_SIGNAL_BTC_ONLY: GlobalSignal<bool> = Global::new(|| false);

pub fn set_pow_signal_btc_only(enabled: bool) {
    *POW_SIGNAL_BTC_ONLY.write() = enabled;
}

// ── Wire types matching `freenet/freenet-bitcoin` ────────────────────────────

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
enum BitcoinNetwork {
    Bitcoin,
    Testnet4,
    Signet,
    Regtest,
}

macro_rules! impl_cbor_bytes32 {
    ($t:ty) => {
        impl serde::Serialize for $t {
            fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.serialize_bytes(&self.0)
            }
        }
        impl<'de> serde::Deserialize<'de> for $t {
            fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl<'de> serde::de::Visitor<'de> for V {
                    type Value = [u8; 32];
                    fn expecting(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
                        f.write_str("32 bytes")
                    }
                    fn visit_bytes<E: serde::de::Error>(self, v: &[u8]) -> Result<[u8; 32], E> {
                        <[u8; 32]>::try_from(v)
                            .map_err(|_| E::invalid_length(v.len(), &"exactly 32 bytes"))
                    }
                    fn visit_seq<A: serde::de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<[u8; 32], A::Error> {
                        let mut out = [0u8; 32];
                        for (i, slot) in out.iter_mut().enumerate() {
                            *slot = seq.next_element::<u8>()?.ok_or_else(|| {
                                <A::Error as serde::de::Error>::invalid_length(
                                    i,
                                    &"exactly 32 bytes",
                                )
                            })?;
                        }
                        if seq.next_element::<u8>()?.is_some() {
                            return Err(<A::Error as serde::de::Error>::invalid_length(
                                33,
                                &"exactly 32 bytes",
                            ));
                        }
                        Ok(out)
                    }
                }
                d.deserialize_bytes(V).map(Self)
            }
        }
    };
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
struct BlockHash([u8; 32]);
impl_cbor_bytes32!(BlockHash);

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Debug, Default)]
struct BridgeId([u8; 32]);
impl_cbor_bytes32!(BridgeId);

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Default)]
struct BlockAnchor {
    height: u32,
    hash: BlockHash,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
struct BitcoinTipParameters {
    network: BitcoinNetwork,
    trusted_bridges: Vec<BridgeId>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
struct TipEntryBody {
    network: BitcoinNetwork,
    anchor: BlockAnchor,
    prev_hash: BlockHash,
    block_time: u32,
    tx_count: u32,
    median_time: u32,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
struct SignedTipEntry {
    body_cbor: Vec<u8>,
    bridge: BridgeId,
    signature: Vec<u8>,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
struct BlockSummariesV1 {
    #[serde(default)]
    blocks: BTreeMap<u32, SignedTipEntry>,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
struct BlockSummariesDelta {
    #[serde(default)]
    blocks: Vec<SignedTipEntry>,
}

#[derive(Serialize, Deserialize, Clone, Default, Debug)]
struct BitcoinTipStateV1 {
    #[serde(default)]
    blocks: BlockSummariesV1,
}

// ── Local verified state & persistence ───────────────────────────────────────

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VerifiedBtcBlock {
    pub height: u32,
    pub hash: [u8; 32],
    pub block_time: u32,
}

impl VerifiedBtcBlock {
    /// Big-endian display hex matching standard Bitcoin block explorers.
    pub fn display_hash_hex(&self) -> String {
        let mut out = String::with_capacity(64);
        for &b in self.hash.iter().rev() {
            use std::fmt::Write;
            let _ = write!(&mut out, "{b:02x}");
        }
        out
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BtcTipCacheState {
    #[serde(default)]
    pub pointer_version: u32,
    #[serde(default)]
    pub tip_code_hash: Option<[u8; 32]>,
    #[serde(default)]
    pub blocks: BTreeMap<u32, VerifiedBtcBlock>,
    /// True once at least one live response arrived from Freenet in this session.
    #[serde(skip)]
    pub live_synced: bool,
}

impl BtcTipCacheState {
    pub fn tip(&self) -> Option<&VerifiedBtcBlock> {
        self.blocks.values().next_back()
    }

    /// Pick `tip - 2` when available (reorg-safe), otherwise the latest block.
    pub fn anchor_block(&self) -> Option<&VerifiedBtcBlock> {
        let tip = self.tip()?;
        let target_height = tip.height.saturating_sub(ANCHOR_CONFIRMATION_OFFSET);
        self.blocks
            .range(..=target_height)
            .next_back()
            .map(|(_, b)| b)
            .or(Some(tip))
    }

    fn prune(&mut self) {
        while self.blocks.len() > MAX_CACHED_BLOCKS {
            let Some(lowest) = self.blocks.keys().next().copied() else {
                break;
            };
            self.blocks.remove(&lowest);
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BtcBeaconStatus {
    /// Live or recently verified mainnet tip within `FRESHNESS_MAX_AGE_SECS`.
    Fresh {
        tip_height: u32,
        tip_hash_hex: String,
        block_time: u32,
        block_count: usize,
    },
    /// Cached/known tip exists, but the latest block is older than `FRESHNESS_MAX_AGE_SECS`.
    Stale {
        tip_height: u32,
        block_time: u32,
        block_count: usize,
    },
    /// No verified Bitcoin mainnet blocks have been observed yet (fallback mode).
    Unavailable,
}

pub static BTC_TIP_STATE: GlobalSignal<BtcTipCacheState> = Global::new(BtcTipCacheState::default);

static ACTIVE_TIP_CONTRACT_ID: LazyLock<Mutex<Option<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(None));
static LAST_PROBE_MS: AtomicU64 = AtomicU64::new(0);
static PERSIST_PENDING: AtomicBool = AtomicBool::new(false);

fn bridge_id_bytes() -> [u8; 32] {
    let raw = bs58::decode(FREENET_BITCOIN_BRIDGE_ID_B58)
        .into_vec()
        .expect("valid bridge id base58");
    raw.try_into().expect("bridge id is 32 bytes")
}

fn pointer_code_hash_bytes() -> [u8; 32] {
    let raw = bs58::decode(POINTER_CODE_HASH_B58)
        .into_vec()
        .expect("valid pointer code hash base58");
    raw.try_into().expect("pointer code hash is 32 bytes")
}

/// Deterministic `freenet-migrate` pointer params: `bridge_vk (32) || b"freenet-bitcoin.tip"`.
pub fn tip_pointer_params() -> Vec<u8> {
    let vk = bridge_id_bytes();
    let mut out = Vec::with_capacity(32 + TIP_POINTER_APP_ID.len());
    out.extend_from_slice(&vk);
    out.extend_from_slice(TIP_POINTER_APP_ID);
    out
}

/// Deterministic `ContractKey` of `freenet-bitcoin`'s frozen mainnet tip pointer contract.
pub fn tip_pointer_contract_key() -> ContractKey {
    contract_key_from_code_hash(pointer_code_hash_bytes(), &tip_pointer_params())
}

/// Deterministic `ContractKey` of `BitcoinTipContract(Bitcoin, [official_bridge])`
/// for a resolved `code_hash`.
pub fn bitcoin_tip_contract_key(tip_code_hash: [u8; 32]) -> ContractKey {
    let params = BitcoinTipParameters {
        network: BitcoinNetwork::Bitcoin,
        trusted_bridges: vec![BridgeId(bridge_id_bytes())],
    };
    let params_cbor = to_cbor_vec(&params);
    contract_key_from_code_hash(tip_code_hash, &params_cbor)
}

/// Decode and cryptographically verify a 100-byte `freenet-migrate` pointer state
/// (`version_be || code_hash || ed25519_sig`) signed by the official bridge key.
pub fn verify_tip_pointer_state(raw: &[u8]) -> Result<(u32, [u8; 32]), String> {
    if raw.len() != POINTER_STATE_LEN {
        return Err(format!(
            "pointer state must be {POINTER_STATE_LEN} bytes, got {}",
            raw.len()
        ));
    }
    let version = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
    if version == 0 || version == u32::MAX {
        return Err(format!("invalid pointer version {version}"));
    }
    let mut code_hash = [0u8; 32];
    code_hash.copy_from_slice(&raw[4..36]);
    if code_hash == [0u8; 32] {
        return Err("pointer code_hash is withdrawn tombstone".to_string());
    }
    let mut sig_bytes = [0u8; 64];
    sig_bytes.copy_from_slice(&raw[36..100]);
    if sig_bytes == [0u8; 64] {
        return Err("pointer signature is unset".to_string());
    }

    let params = tip_pointer_params();
    let vk = VerifyingKey::from_bytes(&bridge_id_bytes())
        .map_err(|e| format!("invalid bridge verifying key: {e}"))?;
    let mut msg = Vec::with_capacity(POINTER_SIGNING_DOMAIN.len() + params.len() + 4 + 32);
    msg.extend_from_slice(POINTER_SIGNING_DOMAIN);
    msg.extend_from_slice(&params);
    msg.extend_from_slice(&version.to_be_bytes());
    msg.extend_from_slice(&code_hash);

    vk.verify(&msg, &Signature::from_bytes(&sig_bytes))
        .map_err(|e| format!("pointer signature invalid: {e}"))?;
    Ok((version, code_hash))
}

fn verify_signed_tip_entry(
    entry: &SignedTipEntry,
    expected_bridge: &[u8; 32],
) -> Result<VerifiedBtcBlock, String> {
    if &entry.bridge.0 != expected_bridge {
        return Err("tip entry signed by untrusted bridge".to_string());
    }
    let vk = VerifyingKey::from_bytes(expected_bridge)
        .map_err(|e| format!("invalid bridge key: {e}"))?;
    let sig_bytes: [u8; 64] = entry
        .signature
        .as_slice()
        .try_into()
        .map_err(|_| "tip signature must be 64 bytes".to_string())?;
    let mut msg = Vec::with_capacity(TIP_DOMAIN.len() + entry.body_cbor.len());
    msg.extend_from_slice(TIP_DOMAIN);
    msg.extend_from_slice(&entry.body_cbor);
    vk.verify(&msg, &Signature::from_bytes(&sig_bytes))
        .map_err(|e| format!("tip entry signature invalid: {e}"))?;

    let body: TipEntryBody = ciborium::from_reader(entry.body_cbor.as_slice())
        .map_err(|e| format!("tip body CBOR decode failed: {e}"))?;
    if body.network != BitcoinNetwork::Bitcoin {
        return Err("tip entry is not for Bitcoin mainnet".to_string());
    }
    Ok(VerifiedBtcBlock {
        height: body.anchor.height,
        hash: body.anchor.hash.0,
        block_time: body.block_time,
    })
}

fn decode_verified_tip_entries(raw: &[u8], expected_bridge: &[u8; 32]) -> Vec<VerifiedBtcBlock> {
    if raw.is_empty() || raw.len() > MAX_TIP_STATE_BYTES {
        return Vec::new();
    }
    let mut verified = Vec::new();
    if let Ok(state) = ciborium::from_reader::<BitcoinTipStateV1, _>(raw) {
        for (height, entry) in state.blocks.blocks {
            if let Ok(blk) = verify_signed_tip_entry(&entry, expected_bridge) {
                if blk.height == height {
                    verified.push(blk);
                }
            }
        }
        return verified;
    }
    if let Ok(delta) = ciborium::from_reader::<BlockSummariesDelta, _>(raw) {
        for entry in delta.blocks {
            if let Ok(blk) = verify_signed_tip_entry(&entry, expected_bridge) {
                verified.push(blk);
            }
        }
    }
    verified
}

// ── Anti-pre-mining PoW anchoring helpers ────────────────────────────────────

/// Domain-separated 48-bit tag binding a Bitcoin mainnet block hash to a specific
/// `(scope, epoch_id)` PoW Signal shard (`2^-48` pre-mining collision bound).
pub fn compute_btc_anchor_tag48(scope: u8, epoch_id: u32, block_hash: &[u8; 32]) -> u64 {
    let mut h = blake3::Hasher::new();
    h.update(POW_SIGNAL_ANCHOR_DOMAIN);
    h.update(&[scope]);
    h.update(&epoch_id.to_le_bytes());
    h.update(block_hash);
    let d = h.finalize();
    let b = d.as_bytes();
    u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], 0, 0])
}

/// Pack a 48-bit Bitcoin anchor tag + 16-bit local jitter into `PowSignalBallotV1::salt`.
pub fn pack_btc_anchored_salt(
    scope: u8,
    epoch_id: u32,
    block_hash: &[u8; 32],
    rand16: u16,
) -> u64 {
    let tag48 = compute_btc_anchor_tag48(scope, epoch_id, block_hash);
    (tag48 << 16) | (rand16 as u64)
}

#[inline]
pub fn extract_salt_tag48(salt: u64) -> u64 {
    salt >> 16
}

/// Compute the set of valid 48-bit Bitcoin anchor tags for `(scope, epoch_id)` from
/// all verified mainnet blocks currently held in RAM/cache.
pub fn known_btc_anchor_tags_for_epoch(scope: u8, epoch_id: u32) -> HashSet<u64> {
    let state = BTC_TIP_STATE.peek();
    state
        .blocks
        .values()
        .map(|blk| compute_btc_anchor_tag48(scope, epoch_id, &blk.hash))
        .collect()
}

/// Build the `salt: u64` for a new PoW Signal ballot.
/// - When `freenet-bitcoin` holds a fresh verified mainnet block (`<= 6h` old),
///   packs the 48-bit anchor tag (`tip - 2`) + 16-bit random nonce.
/// - Otherwise falls back seamlessly to a pure random `u64`.
pub fn next_pow_signal_ballot_salt(scope: u8, epoch_id: u32) -> (u64, Option<u32>) {
    if let Some(anchor) = fresh_anchor_block() {
        let rand16: u16 = rand::random();
        let salt = pack_btc_anchored_salt(scope, epoch_id, &anchor.hash, rand16);
        (salt, Some(anchor.height))
    } else {
        (rand::random(), None)
    }
}

/// Mix a fresh verified Bitcoin mainnet block hash (if available) with local CSPRNG
/// bytes when generating an Imageboard Raid Mode `pow_epoch_nonce`.
/// Strictly fail-open: returns `local_rand` unchanged if the beacon is offline/stale.
pub fn mix_raid_epoch_nonce(local_rand: [u8; 16]) -> [u8; 16] {
    let Some(anchor) = fresh_anchor_block() else {
        return local_rand;
    };
    let mut h = blake3::Hasher::new();
    h.update(IB_RAID_ANCHOR_DOMAIN);
    h.update(&local_rand);
    h.update(&anchor.hash);
    let d = h.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_bytes()[..16]);
    out
}

/// Return a reorg-safe (`tip - 2`) verified Bitcoin mainnet block if the latest
/// known tip is within `FRESHNESS_MAX_AGE_SECS` of current UTC time.
pub fn fresh_anchor_block() -> Option<VerifiedBtcBlock> {
    let now_secs = now_ms_u64() / 1000;
    let state = BTC_TIP_STATE.peek();
    let tip = state.tip()?;
    let age_secs = now_secs.saturating_sub(u64::from(tip.block_time));
    if age_secs <= FRESHNESS_MAX_AGE_SECS {
        state.anchor_block().cloned()
    } else {
        None
    }
}

/// Reactive status snapshot for UI badges & the PoW info modal.
pub fn btc_beacon_status() -> BtcBeaconStatus {
    let now_secs = now_ms_u64() / 1000;
    let state = BTC_TIP_STATE.read();
    let Some(tip) = state.tip() else {
        return BtcBeaconStatus::Unavailable;
    };
    let age_secs = now_secs.saturating_sub(u64::from(tip.block_time));
    if age_secs <= FRESHNESS_MAX_AGE_SECS {
        BtcBeaconStatus::Fresh {
            tip_height: tip.height,
            tip_hash_hex: tip.display_hash_hex(),
            block_time: tip.block_time,
            block_count: state.blocks.len(),
        }
    } else {
        BtcBeaconStatus::Stale {
            tip_height: tip.height,
            block_time: tip.block_time,
            block_count: state.blocks.len(),
        }
    }
}

// ── Delegate cache persistence ───────────────────────────────────────────────

pub fn apply_persisted_btc_tip_cache(raw: Option<Vec<u8>>) {
    let Some(bytes) = raw else {
        return;
    };
    let Ok(mut loaded) =
        crate::util::compact_codec::decode_compact_or_json::<BtcTipCacheState>(&bytes)
    else {
        return;
    };
    loaded.prune();
    let mut changed = false;
    BTC_TIP_STATE.with_mut(|cur| {
        if loaded.pointer_version > cur.pointer_version {
            cur.pointer_version = loaded.pointer_version;
            if let Some(ch) = loaded.tip_code_hash {
                cur.tip_code_hash = Some(ch);
            }
        }
        for (h, blk) in loaded.blocks {
            if !cur.blocks.contains_key(&h) {
                cur.blocks.insert(h, blk);
                changed = true;
            }
        }
        cur.prune();
    });
    if changed {
        crate::components::app::pow_signal_contract::recompute_all_summaries_for_btc_cache();
    }
}

fn schedule_persist_btc_tip_cache() {
    #[cfg(not(feature = "no-sync"))]
    {
        if PERSIST_PENDING.swap(true, Ordering::SeqCst) {
            return;
        }
        crate::util::safe_spawn_local(async move {
            crate::util::sleep(std::time::Duration::from_millis(CACHE_PERSIST_DEBOUNCE_MS)).await;
            PERSIST_PENDING.store(false, Ordering::SeqCst);
            let snapshot = BTC_TIP_STATE.peek().clone();
            if snapshot.blocks.is_empty() && snapshot.tip_code_hash.is_none() {
                return;
            }
            if let Ok(bytes) = crate::util::compact_codec::encode_compact(&snapshot) {
                crate::components::app::chat_delegate::store_auxiliary_key(
                    crate::components::app::chat_delegate::BTC_TIP_CACHE_STORAGE_KEY,
                    bytes,
                )
                .await;
            }
        });
    }
}

// ── Freenet contract sync & response routing ─────────────────────────────────

pub fn reset_sync_state_on_disconnect() {
    LAST_PROBE_MS.store(0, Ordering::SeqCst);
}

pub fn is_freenet_bitcoin_response(response: &ContractResponse) -> bool {
    let key = match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::SubscribeResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. } => key,
        _ => return false,
    };
    let cid = *key.id();
    if cid == *tip_pointer_contract_key().id() {
        return true;
    }
    ACTIVE_TIP_CONTRACT_ID
        .lock()
        .ok()
        .and_then(|g| *g)
        .is_some_and(|active| active == cid)
}

#[cfg(not(feature = "no-sync"))]
async fn request_get_and_subscribe(cid: ContractInstanceId) {
    let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
        key: cid,
        return_contract_code: false,
        subscribe: true,
        blocking_subscribe: false,
    }))
    .await;
}

/// Non-blocking, cooldown-guarded background sync of `freenet-bitcoin`'s mainnet tip.
/// Safe to call from `#/explore`, `#/ib`, or PoW voting; never blocks the UI and
/// silently degrades if the network or bridge is unavailable.
pub fn ensure_bitcoin_tip_synced() {
    #[cfg(not(feature = "no-sync"))]
    {
        let now = now_ms_u64();
        let last = LAST_PROBE_MS.load(Ordering::SeqCst);
        if last > 0 && now.saturating_sub(last) < PROBE_COOLDOWN_MS {
            return;
        }
        LAST_PROBE_MS.store(now, Ordering::SeqCst);

        let pointer_cid = *tip_pointer_contract_key().id();
        let cached_tip_cid = BTC_TIP_STATE
            .peek()
            .tip_code_hash
            .map(|ch| *bitcoin_tip_contract_key(ch).id());
        if let Some(tip_cid) = cached_tip_cid {
            if let Ok(mut active) = ACTIVE_TIP_CONTRACT_ID.lock() {
                *active = Some(tip_cid);
            }
        }
        crate::util::safe_spawn_local(async move {
            request_get_and_subscribe(pointer_cid).await;
            if let Some(tip_cid) = cached_tip_cid {
                request_get_and_subscribe(tip_cid).await;
            }
        });
    }
}

fn ingest_tip_bytes(raw: &[u8]) {
    let bridge = bridge_id_bytes();
    let verified = decode_verified_tip_entries(raw, &bridge);
    if verified.is_empty() {
        return;
    }
    let mut changed = false;
    BTC_TIP_STATE.with_mut(|cur| {
        cur.live_synced = true;
        for blk in verified {
            let replace = cur
                .blocks
                .get(&blk.height)
                .is_none_or(|prev| prev.hash != blk.hash);
            if replace {
                cur.blocks.insert(blk.height, blk);
                changed = true;
            }
        }
        cur.prune();
    });
    if changed {
        schedule_persist_btc_tip_cache();
        crate::components::app::pow_signal_contract::recompute_all_summaries_for_btc_cache();
    }
}

fn ingest_pointer_bytes(raw: &[u8]) -> Option<ContractInstanceId> {
    let Ok((version, code_hash)) = verify_tip_pointer_state(raw) else {
        return None;
    };
    let mut next_tip_cid = None;
    BTC_TIP_STATE.with_mut(|cur| {
        if version < cur.pointer_version {
            return;
        }
        let changed_hash = cur.tip_code_hash != Some(code_hash);
        cur.pointer_version = version;
        cur.tip_code_hash = Some(code_hash);
        let tip_cid = *bitcoin_tip_contract_key(code_hash).id();
        if let Ok(mut active) = ACTIVE_TIP_CONTRACT_ID.lock() {
            let prev = *active;
            *active = Some(tip_cid);
            if changed_hash || prev != Some(tip_cid) || !cur.live_synced {
                next_tip_cid = Some(tip_cid);
            }
        }
    });
    if next_tip_cid.is_some() {
        schedule_persist_btc_tip_cache();
    }
    next_tip_cid
}

pub async fn handle_contract_response(response: ContractResponse) {
    let pointer_cid = *tip_pointer_contract_key().id();
    let mut tip_to_fetch: Option<ContractInstanceId> = None;

    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let cid = *key.id();
            if cid == pointer_cid {
                tip_to_fetch = ingest_pointer_bytes(state.as_ref());
            } else {
                ingest_tip_bytes(state.as_ref());
            }
        }
        ContractResponse::UpdateNotification { key, update } => {
            let cid = *key.id();
            let mut apply_bytes = |b: &[u8]| {
                if cid == pointer_cid {
                    if let Some(t) = ingest_pointer_bytes(b) {
                        tip_to_fetch = Some(t);
                    }
                } else {
                    ingest_tip_bytes(b);
                }
            };
            match update {
                UpdateData::State(b) => apply_bytes(b.as_ref()),
                UpdateData::Delta(b) => apply_bytes(b.as_ref()),
                UpdateData::StateAndDelta { state, delta } => {
                    apply_bytes(state.as_ref());
                    apply_bytes(delta.as_ref());
                }
                _ => {}
            }
        }
        _ => {}
    }

    #[cfg(not(feature = "no-sync"))]
    if let Some(tip_cid) = tip_to_fetch {
        request_get_and_subscribe(tip_cid).await;
    }
    #[cfg(feature = "no-sync")]
    let _ = tip_to_fetch;
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    #[test]
    fn offline_tip_pointer_id_matches_official_freenet_bitcoin_deployment() {
        let key = tip_pointer_contract_key();
        assert_eq!(
            key.id().to_string(),
            EXPECTED_TIP_POINTER_ID_B58,
            "derived freenet-bitcoin tip pointer ID must match deployed mainnet pointer"
        );
    }

    #[test]
    fn pointer_record_signature_and_tombstone_validation() {
        let sk = SigningKey::from_bytes(&[0x11u8; 32]);
        let vk_bytes = sk.verifying_key().to_bytes();
        let mut params = Vec::new();
        params.extend_from_slice(&vk_bytes);
        params.extend_from_slice(TIP_POINTER_APP_ID);

        let version = 3u32;
        let code_hash = [0xABu8; 32];
        let mut msg = Vec::new();
        msg.extend_from_slice(POINTER_SIGNING_DOMAIN);
        msg.extend_from_slice(&params);
        msg.extend_from_slice(&version.to_be_bytes());
        msg.extend_from_slice(&code_hash);
        let sig = sk.sign(&msg).to_bytes();

        let mut raw = Vec::with_capacity(POINTER_STATE_LEN);
        raw.extend_from_slice(&version.to_be_bytes());
        raw.extend_from_slice(&code_hash);
        raw.extend_from_slice(&sig);

        // Signed by a different key than the official bridge -> must fail closed!
        assert!(verify_tip_pointer_state(&raw).is_err());

        // Tombstone code hash (all zeros) or version 0 must fail closed
        let mut bad_ver = raw.clone();
        bad_ver[0..4].copy_from_slice(&0u32.to_be_bytes());
        assert!(verify_tip_pointer_state(&bad_ver).is_err());

        let mut bad_len = raw.clone();
        bad_len.pop();
        assert!(verify_tip_pointer_state(&bad_len).is_err());
    }

    #[test]
    fn signed_tip_entry_roundtrips_and_rejects_wrong_network_or_tampering() {
        let sk = SigningKey::from_bytes(&[0x33u8; 32]);
        let bridge = sk.verifying_key().to_bytes();
        let block_hash = [0x44u8; 32];

        let mk_entry = |network: BitcoinNetwork, height: u32| {
            let body = TipEntryBody {
                network,
                anchor: BlockAnchor {
                    height,
                    hash: BlockHash(block_hash),
                },
                prev_hash: BlockHash([0x22u8; 32]),
                block_time: 1_760_000_000,
                tx_count: 2500,
                median_time: 1_759_999_000,
            };
            let body_cbor = to_cbor_vec(&body);
            let mut msg = Vec::new();
            msg.extend_from_slice(TIP_DOMAIN);
            msg.extend_from_slice(&body_cbor);
            let sig = sk.sign(&msg).to_bytes().to_vec();
            SignedTipEntry {
                body_cbor,
                bridge: BridgeId(bridge),
                signature: sig,
            }
        };

        // Mainnet entry verifies cleanly inside BitcoinTipStateV1
        let mut blocks = BTreeMap::new();
        blocks.insert(940_000, mk_entry(BitcoinNetwork::Bitcoin, 940_000));
        let state = BitcoinTipStateV1 {
            blocks: BlockSummariesV1 { blocks },
        };
        let state_cbor = to_cbor_vec(&state);
        let decoded = decode_verified_tip_entries(&state_cbor, &bridge);
        assert_eq!(decoded.len(), 1);
        assert_eq!(decoded[0].height, 940_000);
        assert_eq!(decoded[0].hash, block_hash);

        // Signet entry must be rejected when expecting Bitcoin mainnet
        let mut signet_blocks = BTreeMap::new();
        signet_blocks.insert(940_001, mk_entry(BitcoinNetwork::Signet, 940_001));
        let signet_cbor = to_cbor_vec(&BitcoinTipStateV1 {
            blocks: BlockSummariesV1 {
                blocks: signet_blocks,
            },
        });
        assert!(decode_verified_tip_entries(&signet_cbor, &bridge).is_empty());

        // Delta format decodes and verifies too
        let delta_cbor = to_cbor_vec(&BlockSummariesDelta {
            blocks: vec![mk_entry(BitcoinNetwork::Bitcoin, 940_002)],
        });
        let delta_decoded = decode_verified_tip_entries(&delta_cbor, &bridge);
        assert_eq!(delta_decoded.len(), 1);
        assert_eq!(delta_decoded[0].height, 940_002);
    }

    #[test]
    fn btc_anchor_tag48_packs_and_separates_scope_and_epoch() {
        let block_a = [0xAAu8; 32];
        let block_b = [0xBBu8; 32];
        let salt = pack_btc_anchored_salt(1, 200, &block_a, 0x1234);
        assert_eq!(salt & 0xFFFF, 0x1234);
        assert_eq!(
            extract_salt_tag48(salt),
            compute_btc_anchor_tag48(1, 200, &block_a)
        );
        assert_ne!(
            extract_salt_tag48(salt),
            compute_btc_anchor_tag48(1, 201, &block_a),
            "different epoch must produce a different 48-bit tag"
        );
        assert_ne!(
            extract_salt_tag48(salt),
            compute_btc_anchor_tag48(2, 200, &block_a),
            "different scope must produce a different 48-bit tag"
        );
        assert_ne!(
            extract_salt_tag48(salt),
            compute_btc_anchor_tag48(1, 200, &block_b),
            "different block hash must produce a different 48-bit tag"
        );
    }
}
