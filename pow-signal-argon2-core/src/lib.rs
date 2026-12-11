//! Isolated dormant Argon2id (16 MiB, t=1, p=1) fallback for Fora's 72-hour
//! epoch-sharded `Deboosted / Contested` PoW Signal (`fora-pow-signal-argon2-contract`).
//!
//! Design goals:
//! - Completely isolated from the primary BLAKE3 contract (`fora-pow-signal-contract`)
//!   so dormant Argon2id never alters any existing WASM key and attackers cannot
//!   slow down BLAKE3 nodes with memory-hard ballots.
//! - Fixed, single WASM/mobile-safe Argon2id profile (`m = 16 MiB`, `t = 1`, `p = 1`)
//!   to prevent community fragmentation while remaining memory-hard against ASICs/GPUs.
//! - Pure deterministic CRDT with zero wall-clock dependency inside the contract.

use argon2::{Algorithm, Argon2, Params, Version};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

pub const PROTOCOL_VERSION: u16 = 1;

/// Fixed 72-hour (3-day) UTC epoch duration in milliseconds.
pub const EPOCH_DURATION_MS: u64 = 72 * 3_600 * 1_000;

/// Rolling window of recent epoch shards fetched by clients (`E`, `E-1`, `E-2`, `E-3` = 12 days).
pub const RECENT_EPOCH_WINDOW: u32 = 4;

/// Distinct domain salt for Argon2id fallback shards.
pub const ACTIVE_ARGON2_POW_SIGNAL_SALT: [u8; 16] = *b"fora-powsig-a21\0";

/// Proof-of-Work algorithm identifier: Argon2id (m=16 MiB, t=1, p=1, v0x13).
pub const POW_ALG_ARGON2ID_16M_V1: u8 = 2;

/// Fixed WASM & mobile-safe Argon2id parameters (16 MiB RAM, 1 pass, 1 lane).
pub const ARGON2_MEMORY_KIB: u32 = 16 * 1024;
pub const ARGON2_TIME_COST: u32 = 1;
pub const ARGON2_PARALLELISM: u32 = 1;

/// Minimum leading zero bits required for a valid Argon2id ballot (~64 hashes avg).
pub const MIN_POW_BITS: u8 = 6;

/// Recommended client mining target for a single user click (~64 hashes avg, 1 work unit).
pub const DEFAULT_CLIENT_POW_BITS: u8 = 6;

/// Maximum effective leading zero bits credited to a single ballot (caps weight at 2^10 = 1024 units).
pub const MAX_EFFECTIVE_POW_BITS: u8 = 16;

/// Minimum threshold floor in work units so a single accidental click never contests a peaceful board.
pub const BASE_CONTEST_FLOOR_UNITS: u64 = 6;

/// Conservative CRDT caps keeping Argon2id validation fast and memory-safe on mobile Freenet nodes.
pub const MAX_TARGETS_PER_SHARD: usize = 128;
pub const MAX_BALLOTS_PER_SIDE: usize = 16;
pub const MAX_STATE_BYTES: usize = 128 * 1024;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PowSignalScope {
    ImageboardsDirectory = 1,
    ForumsDirectory = 2,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum PowSignalDirection {
    Deboost = 1,
    Defend = 2,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowSignalArgon2ParamsV1 {
    pub protocol_version: u16,
    pub scope: PowSignalScope,
    pub epoch_id: u32,
    pub salt: [u8; 16],
}

impl PowSignalArgon2ParamsV1 {
    pub fn new(scope: PowSignalScope, epoch_id: u32) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            scope,
            epoch_id,
            salt: ACTIVE_ARGON2_POW_SIGNAL_SALT,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported argon2 pow-signal protocol_version {}",
                self.protocol_version
            ));
        }
        if self.salt == [0u8; 16] {
            return Err("argon2 pow-signal salt cannot be all zeroes".to_string());
        }
        Ok(())
    }
}

pub const fn epoch_id_for_ms(now_ms: u64) -> u32 {
    (now_ms / EPOCH_DURATION_MS) as u32
}

pub fn leading_zero_bits(digest: &[u8; 32]) -> u8 {
    let mut bits = 0u8;
    for &b in digest {
        if b == 0 {
            bits = bits.saturating_add(8);
        } else {
            bits = bits.saturating_add(b.leading_zeros() as u8);
            break;
        }
    }
    bits
}

pub const fn work_units_for_bits(pow_bits: u8) -> u64 {
    if pow_bits < MIN_POW_BITS {
        return 0;
    }
    let clamped = if pow_bits > MAX_EFFECTIVE_POW_BITS {
        MAX_EFFECTIVE_POW_BITS
    } else {
        pow_bits
    };
    1u64 << (clamped - MIN_POW_BITS)
}

fn argon2_instance() -> Result<Argon2<'static>, String> {
    let params = Params::new(
        ARGON2_MEMORY_KIB,
        ARGON2_TIME_COST,
        ARGON2_PARALLELISM,
        Some(32),
    )
    .map_err(|e| format!("invalid argon2 params: {e}"))?;
    Ok(Argon2::new(Algorithm::Argon2id, Version::V0x13, params))
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowSignalArgon2BallotV1 {
    pub target_id: [u8; 32],
    pub direction: PowSignalDirection,
    pub alg: u8,
    pub salt: u64,
    pub nonce: u64,
}

impl PowSignalArgon2BallotV1 {
    pub fn digest(&self, params: &PowSignalArgon2ParamsV1) -> Result<[u8; 32], String> {
        if self.alg != POW_ALG_ARGON2ID_16M_V1 {
            return Err(format!("unsupported argon2 pow algorithm {}", self.alg));
        }
        let mut input = [0u8; 65];
        input[0..17].copy_from_slice(b"fora-powsig-a2-v1");
        input[17..19].copy_from_slice(&params.protocol_version.to_le_bytes());
        input[19] = params.scope as u8;
        input[20..24].copy_from_slice(&params.epoch_id.to_le_bytes());
        input[24..56].copy_from_slice(&self.target_id);
        input[56] = self.direction as u8;
        input[57..65].copy_from_slice(&self.nonce.to_le_bytes());

        let mut salt = [0u8; 24];
        salt[0..16].copy_from_slice(&params.salt);
        salt[16..24].copy_from_slice(&self.salt.to_le_bytes());

        let argon = argon2_instance()?;
        let mut out = [0u8; 32];
        argon
            .hash_password_into(&input, &salt, &mut out)
            .map_err(|e| format!("argon2 hash failed: {e}"))?;
        Ok(out)
    }

    pub fn pow_bits(&self, params: &PowSignalArgon2ParamsV1) -> u8 {
        self.digest(params)
            .map(|d| leading_zero_bits(&d))
            .unwrap_or(0)
    }

    pub fn verify(
        &self,
        params: &PowSignalArgon2ParamsV1,
        expected_target: [u8; 32],
        expected_direction: PowSignalDirection,
    ) -> Result<(u8, [u8; 32]), String> {
        if self.target_id != expected_target {
            return Err("ballot target_id mismatch".to_string());
        }
        if self.direction != expected_direction {
            return Err("ballot direction mismatch".to_string());
        }
        if self.alg != POW_ALG_ARGON2ID_16M_V1 {
            return Err(format!("unsupported argon2 pow algorithm {}", self.alg));
        }
        let d = self.digest(params)?;
        let bits = leading_zero_bits(&d);
        if bits < MIN_POW_BITS {
            return Err(format!(
                "insufficient Argon2id PoW: got {bits} bits, need >= {MIN_POW_BITS}"
            ));
        }
        Ok((bits, d))
    }

    pub fn identity_key(&self) -> (u8, u64, u64) {
        (self.alg, self.salt, self.nonce)
    }
}

/// Mine a valid Argon2id ballot for `(params, target_id, direction)` with at least `target_bits`
/// leading zero bits (clamped to `>= MIN_POW_BITS`).
pub fn mine_ballot(
    params: &PowSignalArgon2ParamsV1,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    salt: u64,
    target_bits: u8,
    start_nonce: u64,
    max_iters: u64,
) -> Option<(PowSignalArgon2BallotV1, u8)> {
    let required = target_bits.max(MIN_POW_BITS);
    let mut ballot = PowSignalArgon2BallotV1 {
        target_id,
        direction,
        alg: POW_ALG_ARGON2ID_16M_V1,
        salt,
        nonce: start_nonce,
    };
    for _ in 0..max_iters {
        let bits = ballot.pow_bits(params);
        if bits >= required {
            return Some((ballot, bits));
        }
        ballot.nonce = ballot.nonce.wrapping_add(1);
    }
    None
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowSignalArgon2TargetBucketV1 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deboost: Vec<PowSignalArgon2BallotV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defend: Vec<PowSignalArgon2BallotV1>,
}

/// Precomputed work summary for one target bucket within one 72h epoch shard,
/// avoiding redundant Argon2id hashing during UI rendering.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PrecomputedBucketSummary {
    pub deboost_work: u64,
    pub defend_work: u64,
    pub deboost_ballots: usize,
    pub defend_ballots: usize,
}

impl PowSignalArgon2TargetBucketV1 {
    pub fn is_empty(&self) -> bool {
        self.deboost.is_empty() && self.defend.is_empty()
    }

    pub fn verify_and_summarize(
        &self,
        params: &PowSignalArgon2ParamsV1,
        target_id: [u8; 32],
    ) -> Result<PrecomputedBucketSummary, String> {
        if self.is_empty() {
            return Err("empty target bucket is not allowed".to_string());
        }
        let deboost_work =
            verify_side(params, target_id, PowSignalDirection::Deboost, &self.deboost)?;
        let defend_work =
            verify_side(params, target_id, PowSignalDirection::Defend, &self.defend)?;
        Ok(PrecomputedBucketSummary {
            deboost_work,
            defend_work,
            deboost_ballots: self.deboost.len(),
            defend_ballots: self.defend.len(),
        })
    }
}

fn verify_side(
    params: &PowSignalArgon2ParamsV1,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    ballots: &[PowSignalArgon2BallotV1],
) -> Result<u64, String> {
    if ballots.len() > MAX_BALLOTS_PER_SIDE {
        return Err(format!(
            "ballot list exceeds max {MAX_BALLOTS_PER_SIDE} entries"
        ));
    }
    let mut seen = BTreeSet::new();
    let mut total_work = 0u64;
    for b in ballots {
        let (bits, _) = b.verify(params, target_id, direction)?;
        if !seen.insert(b.identity_key()) {
            return Err("duplicate ballot in target bucket".to_string());
        }
        total_work = total_work.saturating_add(work_units_for_bits(bits));
    }
    Ok(total_work)
}

fn normalize_side_cached(
    params: &PowSignalArgon2ParamsV1,
    ballots: &mut Vec<PowSignalArgon2BallotV1>,
    cache: &mut BTreeMap<([u8; 32], u8, u8, u64, u64), (u8, [u8; 32])>,
) -> Result<u64, String> {
    let mut dedup: BTreeMap<(u8, u64, u64), PowSignalArgon2BallotV1> = BTreeMap::new();
    for b in ballots.drain(..) {
        dedup.entry(b.identity_key()).or_insert(b);
    }
    let mut ranked: Vec<(u8, [u8; 32], PowSignalArgon2BallotV1)> = Vec::with_capacity(dedup.len());
    for b in dedup.into_values() {
        let ckey = (b.target_id, b.direction as u8, b.alg, b.salt, b.nonce);
        let (bits, d) = if let Some(&cached) = cache.get(&ckey) {
            cached
        } else {
            let d = b.digest(params)?;
            let bits = leading_zero_bits(&d);
            cache.insert(ckey, (bits, d));
            (bits, d)
        };
        ranked.push((bits, d, b));
    }
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    ranked.truncate(MAX_BALLOTS_PER_SIDE);
    let total_work = ranked
        .iter()
        .fold(0u64, |acc, (bits, _, _)| acc.saturating_add(work_units_for_bits(*bits)));
    *ballots = ranked.into_iter().map(|(_, _, b)| b).collect();
    Ok(total_work)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowSignalArgon2StateV1 {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub targets: BTreeMap<[u8; 32], PowSignalArgon2TargetBucketV1>,
}

impl PowSignalArgon2StateV1 {
    pub fn verify(
        &self,
        params: &PowSignalArgon2ParamsV1,
    ) -> Result<BTreeMap<[u8; 32], PrecomputedBucketSummary>, String> {
        params.verify()?;
        if self.targets.len() > MAX_TARGETS_PER_SHARD {
            return Err(format!(
                "shard exceeds max {MAX_TARGETS_PER_SHARD} targets"
            ));
        }
        let mut summaries = BTreeMap::new();
        for (&target_id, bucket) in &self.targets {
            let summary = bucket.verify_and_summarize(params, target_id)?;
            summaries.insert(target_id, summary);
        }
        Ok(summaries)
    }

    pub fn insert_ballot(
        &mut self,
        params: &PowSignalArgon2ParamsV1,
        ballot: PowSignalArgon2BallotV1,
    ) -> Result<(), String> {
        params.verify()?;
        let (bits, d) = ballot.verify(params, ballot.target_id, ballot.direction)?;
        let mut cache = BTreeMap::new();
        cache.insert(
            (
                ballot.target_id,
                ballot.direction as u8,
                ballot.alg,
                ballot.salt,
                ballot.nonce,
            ),
            (bits, d),
        );
        let entry = self.targets.entry(ballot.target_id).or_default();
        match ballot.direction {
            PowSignalDirection::Deboost => entry.deboost.push(ballot),
            PowSignalDirection::Defend => entry.defend.push(ballot),
        }
        let _ = normalize_side_cached(params, &mut entry.deboost, &mut cache)?;
        let _ = normalize_side_cached(params, &mut entry.defend, &mut cache)?;
        self.enforce_target_cap(params, &mut cache)?;
        Ok(())
    }

    pub fn merge(
        &mut self,
        params: &PowSignalArgon2ParamsV1,
        other: &PowSignalArgon2StateV1,
    ) -> Result<BTreeMap<[u8; 32], PrecomputedBucketSummary>, String> {
        params.verify()?;
        if other.targets.len() > MAX_TARGETS_PER_SHARD {
            return Err(format!(
                "incoming shard exceeds max {MAX_TARGETS_PER_SHARD} targets"
            ));
        }
        let mut cache: BTreeMap<([u8; 32], u8, u8, u64, u64), (u8, [u8; 32])> = BTreeMap::new();
        for (&target_id, inc_bucket) in &other.targets {
            if inc_bucket.is_empty() {
                return Err("empty target bucket is not allowed".to_string());
            }
            verify_and_cache_side(
                params,
                target_id,
                PowSignalDirection::Deboost,
                &inc_bucket.deboost,
                &mut cache,
            )?;
            verify_and_cache_side(
                params,
                target_id,
                PowSignalDirection::Defend,
                &inc_bucket.defend,
                &mut cache,
            )?;
        }

        for (&target_id, inc_bucket) in &other.targets {
            let cur = self.targets.entry(target_id).or_default();
            cur.deboost.extend(inc_bucket.deboost.iter().cloned());
            cur.defend.extend(inc_bucket.defend.iter().cloned());
            let _ = normalize_side_cached(params, &mut cur.deboost, &mut cache)?;
            let _ = normalize_side_cached(params, &mut cur.defend, &mut cache)?;
        }
        self.targets.retain(|_, b| !b.is_empty());
        self.enforce_target_cap(params, &mut cache)?;

        let mut summaries = BTreeMap::new();
        for (&target_id, bucket) in &self.targets {
            let dw = sum_cached_work(params, &bucket.deboost, &mut cache)?;
            let fw = sum_cached_work(params, &bucket.defend, &mut cache)?;
            summaries.insert(
                target_id,
                PrecomputedBucketSummary {
                    deboost_work: dw,
                    defend_work: fw,
                    deboost_ballots: bucket.deboost.len(),
                    defend_ballots: bucket.defend.len(),
                },
            );
        }
        Ok(summaries)
    }

    fn enforce_target_cap(
        &mut self,
        params: &PowSignalArgon2ParamsV1,
        cache: &mut BTreeMap<([u8; 32], u8, u8, u64, u64), (u8, [u8; 32])>,
    ) -> Result<(), String> {
        if self.targets.len() <= MAX_TARGETS_PER_SHARD {
            return Ok(());
        }
        let mut ranked: Vec<(u64, [u8; 32])> = Vec::with_capacity(self.targets.len());
        for (&id, bucket) in &self.targets {
            let dw = sum_cached_work(params, &bucket.deboost, cache)?;
            let fw = sum_cached_work(params, &bucket.defend, cache)?;
            ranked.push((dw.saturating_add(fw), id));
        }
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        ranked.truncate(MAX_TARGETS_PER_SHARD);
        let keep: BTreeSet<[u8; 32]> = ranked.into_iter().map(|(_, id)| id).collect();
        self.targets.retain(|id, _| keep.contains(id));
        Ok(())
    }
}

fn verify_and_cache_side(
    params: &PowSignalArgon2ParamsV1,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    ballots: &[PowSignalArgon2BallotV1],
    cache: &mut BTreeMap<([u8; 32], u8, u8, u64, u64), (u8, [u8; 32])>,
) -> Result<(), String> {
    if ballots.len() > MAX_BALLOTS_PER_SIDE {
        return Err(format!(
            "ballot list exceeds max {MAX_BALLOTS_PER_SIDE} entries"
        ));
    }
    let mut seen = BTreeSet::new();
    for b in ballots {
        let (bits, d) = b.verify(params, target_id, direction)?;
        if !seen.insert(b.identity_key()) {
            return Err("duplicate ballot in target bucket".to_string());
        }
        cache.insert((b.target_id, b.direction as u8, b.alg, b.salt, b.nonce), (bits, d));
    }
    Ok(())
}

fn sum_cached_work(
    params: &PowSignalArgon2ParamsV1,
    ballots: &[PowSignalArgon2BallotV1],
    cache: &mut BTreeMap<([u8; 32], u8, u8, u64, u64), (u8, [u8; 32])>,
) -> Result<u64, String> {
    let mut total = 0u64;
    for b in ballots {
        let ckey = (b.target_id, b.direction as u8, b.alg, b.salt, b.nonce);
        let bits = if let Some(&(bits, _)) = cache.get(&ckey) {
            bits
        } else {
            let d = b.digest(params)?;
            let bits = leading_zero_bits(&d);
            cache.insert(ckey, (bits, d));
            bits
        };
        total = total.saturating_add(work_units_for_bits(bits));
    }
    Ok(total)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowSignalStatus {
    Normal,
    Contested,
    Deboosted,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PowSignalEvaluation {
    pub status: PowSignalStatus,
    pub deboost_units: u64,
    pub defend_units: u64,
    pub threshold_units: u64,
    pub deboost_ballots: usize,
    pub defend_ballots: usize,
}

fn decayed_work_at_summaries(
    summaries: &BTreeMap<u32, BTreeMap<[u8; 32], PrecomputedBucketSummary>>,
    ref_epoch: u32,
    target_id: [u8; 32],
) -> (u64, u64, usize, usize) {
    let weights: [(u32, u64); 4] = [(0, 8), (1, 4), (2, 2), (3, 1)];
    let mut deboost_scaled = 0u64;
    let mut defend_scaled = 0u64;
    let mut deboost_ballots = 0usize;
    let mut defend_ballots = 0usize;

    for (age, weight) in weights {
        let Some(ep) = ref_epoch.checked_sub(age) else {
            continue;
        };
        let Some(ep_map) = summaries.get(&ep) else {
            continue;
        };
        let Some(b) = ep_map.get(&target_id) else {
            continue;
        };
        deboost_scaled = deboost_scaled.saturating_add(b.deboost_work.saturating_mul(weight));
        defend_scaled = defend_scaled.saturating_add(b.defend_work.saturating_mul(weight));
        deboost_ballots = deboost_ballots.saturating_add(b.deboost_ballots);
        defend_ballots = defend_ballots.saturating_add(b.defend_ballots);
    }

    (
        deboost_scaled / 8,
        defend_scaled / 8,
        deboost_ballots,
        defend_ballots,
    )
}

pub fn median_recent_deboost_units(
    summaries: &BTreeMap<u32, BTreeMap<[u8; 32], PrecomputedBucketSummary>>,
    current_epoch: u32,
) -> u64 {
    let mut all_targets = BTreeSet::new();
    for age in 0..RECENT_EPOCH_WINDOW {
        if let Some(ep) = current_epoch.checked_sub(age) {
            if let Some(ep_map) = summaries.get(&ep) {
                all_targets.extend(ep_map.keys().copied());
            }
        }
    }
    let mut scores: Vec<u64> = all_targets
        .into_iter()
        .map(|tid| decayed_work_at_summaries(summaries, current_epoch, tid).0)
        .filter(|&w| w > 0)
        .collect();
    if scores.is_empty() {
        return 0;
    }
    scores.sort_unstable();
    scores[scores.len() / 2]
}

pub fn evaluate_target_signal(
    summaries: &BTreeMap<u32, BTreeMap<[u8; 32], PrecomputedBucketSummary>>,
    current_epoch: u32,
    target_id: [u8; 32],
    activity_mass_units: u64,
    median_recent_deboost: u64,
) -> PowSignalEvaluation {
    let threshold_units = BASE_CONTEST_FLOOR_UNITS
        .max(median_recent_deboost / 2)
        .max(activity_mass_units);

    let (deboost_now, defend_now, deboost_ballots, defend_ballots) =
        decayed_work_at_summaries(summaries, current_epoch, target_id);
    let exceeded_now = deboost_now >= threshold_units && defend_now.saturating_mul(2) < deboost_now;

    if !exceeded_now {
        return PowSignalEvaluation {
            status: PowSignalStatus::Normal,
            deboost_units: deboost_now,
            defend_units: defend_now,
            threshold_units,
            deboost_ballots,
            defend_ballots,
        };
    }

    let exceeded_prev_1 = current_epoch.checked_sub(1).is_some_and(|ep| {
        let (d, f, _, _) = decayed_work_at_summaries(summaries, ep, target_id);
        d >= threshold_units && f.saturating_mul(2) < d
    });
    let exceeded_prev_2 = current_epoch.checked_sub(2).is_some_and(|ep| {
        let (d, f, _, _) = decayed_work_at_summaries(summaries, ep, target_id);
        d >= threshold_units && f.saturating_mul(2) < d
    });

    let status = if exceeded_prev_1 && exceeded_prev_2 {
        PowSignalStatus::Deboosted
    } else {
        PowSignalStatus::Contested
    };

    PowSignalEvaluation {
        status,
        deboost_units: deboost_now,
        defend_units: defend_now,
        threshold_units,
        deboost_ballots,
        defend_ballots,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn argon2id_ballot_mining_and_merge_work() {
        let params = PowSignalArgon2ParamsV1::new(PowSignalScope::ImageboardsDirectory, 100);
        let target = [7u8; 32];
        let (b1, bits1) = mine_ballot(
            &params,
            target,
            PowSignalDirection::Deboost,
            11,
            MIN_POW_BITS,
            0,
            2_000,
        )
        .expect("should mine 6-bit argon2id ballot");
        assert!(bits1 >= MIN_POW_BITS);

        let mut st_a = PowSignalArgon2StateV1::default();
        st_a.insert_ballot(&params, b1.clone()).expect("insert b1");

        let mut st_b = PowSignalArgon2StateV1::default();
        let summaries = st_b.merge(&params, &st_a).expect("merge into empty");
        assert_eq!(st_b, st_a);
        assert!(summaries.get(&target).unwrap().deboost_work >= 1);

        // Idempotent merge
        st_b.merge(&params, &st_a).expect("idempotent merge");
        assert_eq!(st_b, st_a);
    }

    #[test]
    fn argon2id_anti_trick_limbo_and_defense_work() {
        let target = [9u8; 32];
        let mut summaries: BTreeMap<u32, BTreeMap<[u8; 32], PrecomputedBucketSummary>> =
            BTreeMap::new();
        // Epoch 200 crosses floor (6 units)
        summaries.entry(200).or_default().insert(
            target,
            PrecomputedBucketSummary {
                deboost_work: 16,
                defend_work: 0,
                deboost_ballots: 2,
                defend_ballots: 0,
            },
        );
        // At 200 and 201 -> Contested (guaranteed 72h limbo)
        assert_eq!(
            evaluate_target_signal(&summaries, 200, target, 0, 0).status,
            PowSignalStatus::Contested
        );
        assert_eq!(
            evaluate_target_signal(&summaries, 201, target, 0, 0).status,
            PowSignalStatus::Contested
        );
        // Add enough deboost at 202 to stay above floor -> Deboosted
        summaries.entry(202).or_default().insert(
            target,
            PrecomputedBucketSummary {
                deboost_work: 8,
                defend_work: 0,
                deboost_ballots: 1,
                defend_ballots: 0,
            },
        );
        assert_eq!(
            evaluate_target_signal(&summaries, 202, target, 0, 0).status,
            PowSignalStatus::Deboosted
        );
        // Defense (2x weight) clears Deboosted immediately
        summaries.entry(202).or_default().get_mut(&target).unwrap().defend_work = 8;
        assert_eq!(
            evaluate_target_signal(&summaries, 202, target, 0, 0).status,
            PowSignalStatus::Normal
        );
    }
}
