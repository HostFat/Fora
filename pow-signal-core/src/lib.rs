//! Shared state, BLAKE3 PoW verification, deterministic CRDT merge, and
//! client-side 72-hour epoch / 2-epoch limbo evaluation for Fora's isolated
//! `Deboosted / Contested` PoW Signal contract (`fora-pow-signal-contract`).
//!
//! Design goals:
//! - Pure deterministic CRDT with zero wall-clock dependency inside the contract.
//! - Time is modeled by sharding one Freenet contract per 72-hour UTC epoch
//!   (`PowSignalParamsV1 { protocol_version, scope, epoch_id, salt }`), so old
//!   epochs naturally age out of the DHT and future-epoch spam cannot evict live
//!   ballots.
//! - Mobile-friendly BLAKE3 verification (< 0.5 ms per shard on smartphone nodes).
//! - Same contract supports both `ImageboardsDirectory` and `ForumsDirectory`.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const PROTOCOL_VERSION: u16 = 1;

/// Fixed 72-hour (3-day) UTC epoch duration in milliseconds.
pub const EPOCH_DURATION_MS: u64 = 72 * 3_600 * 1_000;

/// Rolling window of recent epoch shards fetched by clients (`E`, `E-1`, `E-2`, `E-3` = 12 days).
pub const RECENT_EPOCH_WINDOW: u32 = 4;

/// Default domain salt for the active PoW Signal v1 shards.
pub const ACTIVE_POW_SIGNAL_SALT: [u8; 16] = *b"fora-powsig-v01\0";

/// Proof-of-Work hash algorithm identifier: domain-separated BLAKE3 v1.
pub const POW_ALG_BLAKE3_V1: u8 = 1;

/// Minimum leading zero bits required for a valid ballot (~262k hashes, ~1-2s on mobile WASM).
pub const MIN_POW_BITS: u8 = 18;

/// Recommended client mining target for a single user click (~524k hashes, 2 work units).
pub const DEFAULT_CLIENT_POW_BITS: u8 = 19;

/// Maximum effective leading zero bits credited to a single ballot (caps single-ballot weight at 2^12 = 4096 units).
pub const MAX_EFFECTIVE_POW_BITS: u8 = 30;

/// Minimum threshold floor in work units (6 units = three 19-bit clicks or two 20-bit clicks)
/// so a single accidental click never puts a peaceful board into Contested limbo.
pub const BASE_CONTEST_FLOOR_UNITS: u64 = 6;

/// Hard CRDT caps keeping every 72h epoch shard small and fast to validate on mobile nodes.
pub const MAX_TARGETS_PER_SHARD: usize = 256;
pub const MAX_BALLOTS_PER_SIDE: usize = 48;
pub const MAX_STATE_BYTES: usize = 256 * 1024;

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
pub struct PowSignalParamsV1 {
    pub protocol_version: u16,
    pub scope: PowSignalScope,
    pub epoch_id: u32,
    pub salt: [u8; 16],
}

impl PowSignalParamsV1 {
    pub fn new(scope: PowSignalScope, epoch_id: u32) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            scope,
            epoch_id,
            salt: ACTIVE_POW_SIGNAL_SALT,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err(format!(
                "unsupported pow-signal protocol_version {}",
                self.protocol_version
            ));
        }
        if self.salt == [0u8; 16] {
            return Err("pow-signal salt cannot be all zeroes".to_string());
        }
        Ok(())
    }
}

/// Convert a UTC Unix timestamp in milliseconds to its 72-hour epoch index.
pub const fn epoch_id_for_ms(now_ms: u64) -> u32 {
    (now_ms / EPOCH_DURATION_MS) as u32
}

/// Count leading zero bits in a 32-byte digest.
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

/// Convert verified leading zero bits into additive work units (`1` at `MIN_POW_BITS`,
/// doubling per extra bit, capped at `MAX_EFFECTIVE_POW_BITS`).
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowSignalBallotV1 {
    pub target_id: [u8; 32],
    pub direction: PowSignalDirection,
    pub alg: u8,
    pub salt: u64,
    pub nonce: u64,
}

impl PowSignalBallotV1 {
    pub fn digest(&self, params: &PowSignalParamsV1) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"fora-pow-signal-v1");
        h.update(&params.protocol_version.to_le_bytes());
        h.update(&[params.scope as u8]);
        h.update(&params.epoch_id.to_le_bytes());
        h.update(&params.salt);
        h.update(&self.target_id);
        h.update(&[self.direction as u8]);
        h.update(&[self.alg]);
        h.update(&self.salt.to_le_bytes());
        h.update(&self.nonce.to_le_bytes());
        *h.finalize().as_bytes()
    }

    pub fn pow_bits(&self, params: &PowSignalParamsV1) -> u8 {
        if self.alg != POW_ALG_BLAKE3_V1 {
            return 0;
        }
        leading_zero_bits(&self.digest(params))
    }

    pub fn work_units(&self, params: &PowSignalParamsV1) -> u64 {
        work_units_for_bits(self.pow_bits(params))
    }

    pub fn verify(
        &self,
        params: &PowSignalParamsV1,
        expected_target: [u8; 32],
        expected_direction: PowSignalDirection,
    ) -> Result<u8, String> {
        if self.target_id != expected_target {
            return Err("ballot target_id mismatch".to_string());
        }
        if self.direction != expected_direction {
            return Err("ballot direction mismatch".to_string());
        }
        if self.alg != POW_ALG_BLAKE3_V1 {
            return Err(format!("unsupported pow algorithm {}", self.alg));
        }
        let bits = self.pow_bits(params);
        if bits < MIN_POW_BITS {
            return Err(format!(
                "insufficient PoW: got {bits} bits, need >= {MIN_POW_BITS}"
            ));
        }
        Ok(bits)
    }

    fn identity_key(&self) -> (u8, u64, u64) {
        (self.alg, self.salt, self.nonce)
    }
}

/// Mine a valid BLAKE3 ballot for `(params, target_id, direction)` with at least `target_bits`
/// leading zero bits (clamped to `>= MIN_POW_BITS`).
pub fn mine_ballot(
    params: &PowSignalParamsV1,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    salt: u64,
    target_bits: u8,
    start_nonce: u64,
    max_iters: u64,
) -> Option<PowSignalBallotV1> {
    let required = target_bits.max(MIN_POW_BITS);
    let mut ballot = PowSignalBallotV1 {
        target_id,
        direction,
        alg: POW_ALG_BLAKE3_V1,
        salt,
        nonce: start_nonce,
    };
    for _ in 0..max_iters {
        if ballot.pow_bits(params) >= required {
            return Some(ballot);
        }
        ballot.nonce = ballot.nonce.wrapping_add(1);
    }
    None
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowSignalTargetBucketV1 {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub deboost: Vec<PowSignalBallotV1>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub defend: Vec<PowSignalBallotV1>,
}

impl PowSignalTargetBucketV1 {
    pub fn deboost_work(&self, params: &PowSignalParamsV1) -> u64 {
        self.deboost
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.work_units(params)))
    }

    pub fn defend_work(&self, params: &PowSignalParamsV1) -> u64 {
        self.defend
            .iter()
            .fold(0u64, |acc, b| acc.saturating_add(b.work_units(params)))
    }

    pub fn total_work(&self, params: &PowSignalParamsV1) -> u64 {
        self.deboost_work(params)
            .saturating_add(self.defend_work(params))
    }

    pub fn is_empty(&self) -> bool {
        self.deboost.is_empty() && self.defend.is_empty()
    }

    pub fn verify(
        &self,
        params: &PowSignalParamsV1,
        target_id: [u8; 32],
    ) -> Result<(), String> {
        if self.is_empty() {
            return Err("empty target bucket is not allowed".to_string());
        }
        verify_side(params, target_id, PowSignalDirection::Deboost, &self.deboost)?;
        verify_side(params, target_id, PowSignalDirection::Defend, &self.defend)?;
        Ok(())
    }

    pub fn normalize(&mut self, params: &PowSignalParamsV1) {
        normalize_side(params, &mut self.deboost);
        normalize_side(params, &mut self.defend);
    }
}

fn verify_side(
    params: &PowSignalParamsV1,
    target_id: [u8; 32],
    direction: PowSignalDirection,
    ballots: &[PowSignalBallotV1],
) -> Result<(), String> {
    if ballots.len() > MAX_BALLOTS_PER_SIDE {
        return Err(format!(
            "ballot list exceeds max {MAX_BALLOTS_PER_SIDE} entries"
        ));
    }
    let mut seen = std::collections::BTreeSet::new();
    for b in ballots {
        b.verify(params, target_id, direction)?;
        if !seen.insert(b.identity_key()) {
            return Err("duplicate ballot in target bucket".to_string());
        }
    }
    Ok(())
}

fn normalize_side(params: &PowSignalParamsV1, ballots: &mut Vec<PowSignalBallotV1>) {
    let mut dedup: BTreeMap<(u8, u64, u64), PowSignalBallotV1> = BTreeMap::new();
    for b in ballots.drain(..) {
        dedup.entry(b.identity_key()).or_insert(b);
    }
    let mut ranked: Vec<(u8, [u8; 32], PowSignalBallotV1)> = dedup
        .into_values()
        .map(|b| {
            let d = b.digest(params);
            let bits = leading_zero_bits(&d);
            (bits, d, b)
        })
        .collect();
    ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    ranked.truncate(MAX_BALLOTS_PER_SIDE);
    *ballots = ranked.into_iter().map(|(_, _, b)| b).collect();
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PowSignalStateV1 {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub targets: BTreeMap<[u8; 32], PowSignalTargetBucketV1>,
}

impl PowSignalStateV1 {
    pub fn verify(&self, params: &PowSignalParamsV1) -> Result<(), String> {
        params.verify()?;
        if self.targets.len() > MAX_TARGETS_PER_SHARD {
            return Err(format!(
                "shard exceeds max {MAX_TARGETS_PER_SHARD} targets"
            ));
        }
        for (&target_id, bucket) in &self.targets {
            bucket.verify(params, target_id)?;
        }
        Ok(())
    }

    pub fn insert_ballot(
        &mut self,
        params: &PowSignalParamsV1,
        ballot: PowSignalBallotV1,
    ) -> Result<(), String> {
        params.verify()?;
        ballot.verify(params, ballot.target_id, ballot.direction)?;
        let entry = self.targets.entry(ballot.target_id).or_default();
        match ballot.direction {
            PowSignalDirection::Deboost => entry.deboost.push(ballot),
            PowSignalDirection::Defend => entry.defend.push(ballot),
        }
        entry.normalize(params);
        self.enforce_target_cap(params);
        Ok(())
    }

    pub fn merge(
        &mut self,
        params: &PowSignalParamsV1,
        other: &PowSignalStateV1,
    ) -> Result<(), String> {
        other.verify(params)?;
        for (&target_id, inc_bucket) in &other.targets {
            let cur = self.targets.entry(target_id).or_default();
            cur.deboost.extend(inc_bucket.deboost.iter().cloned());
            cur.defend.extend(inc_bucket.defend.iter().cloned());
            cur.normalize(params);
        }
        self.targets.retain(|_, b| !b.is_empty());
        self.enforce_target_cap(params);
        Ok(())
    }

    fn enforce_target_cap(&mut self, params: &PowSignalParamsV1) {
        if self.targets.len() <= MAX_TARGETS_PER_SHARD {
            return;
        }
        let mut ranked: Vec<(u64, [u8; 32])> = self
            .targets
            .iter()
            .map(|(&id, b)| (b.total_work(params), id))
            .collect();
        ranked.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
        ranked.truncate(MAX_TARGETS_PER_SHARD);
        let keep: std::collections::BTreeSet<[u8; 32]> =
            ranked.into_iter().map(|(_, id)| id).collect();
        self.targets.retain(|id, _| keep.contains(id));
    }
}

/// Client-evaluated moderation signal status for a board or forum.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PowSignalStatus {
    /// No active contest (peace-time default: 0 work required).
    Normal,
    /// Crossed threshold, currently in mandatory guaranteed 72h limbo (`E` or `E+1`).
    Contested,
    /// Remained un-defended across a full guaranteed 72h limbo (`E-2 -> E-1 -> E`).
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

/// Decayed rolling `(deboost_units, defend_units, deboost_ballots, defend_ballots)` at
/// reference epoch `ref_epoch` using half-life weights `(8, 4, 2, 1) / 8` across
/// `[ref_epoch, ref_epoch-1, ref_epoch-2, ref_epoch-3]`.
fn decayed_work_at(
    scope: PowSignalScope,
    shards: &BTreeMap<u32, PowSignalStateV1>,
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
        let Some(state) = shards.get(&ep) else {
            continue;
        };
        let Some(bucket) = state.targets.get(&target_id) else {
            continue;
        };
        let params = PowSignalParamsV1::new(scope, ep);
        deboost_scaled = deboost_scaled
            .saturating_add(bucket.deboost_work(&params).saturating_mul(weight));
        defend_scaled = defend_scaled
            .saturating_add(bucket.defend_work(&params).saturating_mul(weight));
        deboost_ballots = deboost_ballots.saturating_add(bucket.deboost.len());
        defend_ballots = defend_ballots.saturating_add(bucket.defend.len());
    }

    (
        deboost_scaled / 8,
        defend_scaled / 8,
        deboost_ballots,
        defend_ballots,
    )
}

/// Compute the adaptive network median of non-zero recent deboost work across all
/// targets observed in `[current_epoch - 3 ..= current_epoch]`, so thresholds scale
/// automatically with future hardware (Moore's Law).
pub fn median_recent_deboost_units(
    scope: PowSignalScope,
    shards: &BTreeMap<u32, PowSignalStateV1>,
    current_epoch: u32,
) -> u64 {
    let mut all_targets = std::collections::BTreeSet::new();
    for age in 0..RECENT_EPOCH_WINDOW {
        if let Some(ep) = current_epoch.checked_sub(age) {
            if let Some(st) = shards.get(&ep) {
                for &id in st.targets.keys() {
                    all_targets.insert(id);
                }
            }
        }
    }
    let mut nonzero: Vec<u64> = all_targets
        .into_iter()
        .filter_map(|id| {
            let (d, _, _, _) = decayed_work_at(scope, shards, current_epoch, id);
            (d > 0).then_some(d)
        })
        .collect();
    if nonzero.is_empty() {
        return 0;
    }
    nonzero.sort_unstable();
    nonzero[nonzero.len() / 2]
}

/// Evaluate a target board/forum under the anti-trick 3-epoch limbo rule:
/// - `threshold = max(BASE_CONTEST_FLOOR_UNITS, median_recent_deboost / 2, activity_mass_units)`
/// - An epoch `ep` is contested iff `deboost(ep) >= threshold && deboost(ep) > defend(ep) * 2`.
/// - `Normal`: not contested at `current_epoch`.
/// - `Contested`: contested at `current_epoch`, still inside the guaranteed 72h limbo window.
/// - `Deboosted`: contested at `current_epoch - 2`, STILL contested throughout the full
///   guaranteed 72h limbo epoch `current_epoch - 1`, AND still contested at `current_epoch`.
pub fn evaluate_target_signal(
    scope: PowSignalScope,
    shards: &BTreeMap<u32, PowSignalStateV1>,
    current_epoch: u32,
    target_id: [u8; 32],
    activity_mass_units: u64,
    median_recent_deboost: u64,
) -> PowSignalEvaluation {
    let threshold = BASE_CONTEST_FLOOR_UNITS
        .max(median_recent_deboost / 2)
        .max(activity_mass_units);

    let (d_now, k_now, d_ballots, k_ballots) =
        decayed_work_at(scope, shards, current_epoch, target_id);
    let is_contested_at = |ep: u32| -> bool {
        let (d, k, _, _) = decayed_work_at(scope, shards, ep, target_id);
        d >= threshold && d > k.saturating_mul(2)
    };

    let contested_now = d_now >= threshold && d_now > k_now.saturating_mul(2);
    let status = if !contested_now {
        PowSignalStatus::Normal
    } else if current_epoch >= 2
        && is_contested_at(current_epoch - 1)
        && is_contested_at(current_epoch - 2)
    {
        PowSignalStatus::Deboosted
    } else {
        PowSignalStatus::Contested
    };

    PowSignalEvaluation {
        status,
        deboost_units: d_now,
        defend_units: k_now,
        threshold_units: threshold,
        deboost_ballots: d_ballots,
        defend_ballots: k_ballots,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_target(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn ballot_mining_and_verification_work() {
        let params = PowSignalParamsV1::new(PowSignalScope::ImageboardsDirectory, 100);
        let target = test_target(7);
        let b = mine_ballot(
            &params,
            target,
            PowSignalDirection::Deboost,
            42,
            MIN_POW_BITS,
            0,
            2_000_000,
        )
        .expect("should mine 18-bit ballot");
        assert!(b.pow_bits(&params) >= MIN_POW_BITS);
        assert!(b.work_units(&params) >= 1);
        assert!(b.verify(&params, target, PowSignalDirection::Deboost).is_ok());
        // Cross-scope or cross-epoch replay must fail
        let other_epoch = PowSignalParamsV1::new(PowSignalScope::ImageboardsDirectory, 101);
        assert!(b.pow_bits(&other_epoch) < MIN_POW_BITS || b.digest(&other_epoch) != b.digest(&params));
        let other_scope = PowSignalParamsV1::new(PowSignalScope::ForumsDirectory, 100);
        assert_ne!(b.digest(&other_scope), b.digest(&params));
    }

    #[test]
    fn merge_is_commutative_idempotent_and_bounded() {
        let params = PowSignalParamsV1::new(PowSignalScope::ImageboardsDirectory, 200);
        let t1 = test_target(1);
        let t2 = test_target(2);
        let b1 = mine_ballot(&params, t1, PowSignalDirection::Deboost, 1, MIN_POW_BITS, 0, 2_000_000).unwrap();
        let b2 = mine_ballot(&params, t1, PowSignalDirection::Defend, 2, MIN_POW_BITS, 0, 2_000_000).unwrap();
        let b3 = mine_ballot(&params, t2, PowSignalDirection::Deboost, 3, MIN_POW_BITS, 0, 2_000_000).unwrap();

        let mut s_a = PowSignalStateV1::default();
        s_a.insert_ballot(&params, b1.clone()).unwrap();
        s_a.insert_ballot(&params, b2.clone()).unwrap();

        let mut s_b = PowSignalStateV1::default();
        s_b.insert_ballot(&params, b2.clone()).unwrap();
        s_b.insert_ballot(&params, b3.clone()).unwrap();

        let mut ab = s_a.clone();
        ab.merge(&params, &s_b).unwrap();
        let mut ba = s_b.clone();
        ba.merge(&params, &s_a).unwrap();
        assert_eq!(ab, ba, "merge must be commutative");

        let mut ab_again = ab.clone();
        ab_again.merge(&params, &ab).unwrap();
        assert_eq!(ab, ab_again, "merge must be idempotent");
    }

    #[test]
    fn anti_trick_two_epoch_limbo_and_defense_work() {
        let scope = PowSignalScope::ImageboardsDirectory;
        let target = test_target(99);
        let mut shards: BTreeMap<u32, PowSignalStateV1> = BTreeMap::new();

        // Epoch 10: 6 units of Deboost (troll board with activity_mass = 1)
        let p10 = PowSignalParamsV1::new(scope, 10);
        let mut st10 = PowSignalStateV1::default();
        for salt in 0..6u64 {
            let b = mine_ballot(&p10, target, PowSignalDirection::Deboost, salt, MIN_POW_BITS, 0, 2_000_000).unwrap();
            st10.insert_ballot(&p10, b).unwrap();
        }
        shards.insert(10, st10);

        // At epoch 10: enters Contested limbo, NOT immediately Deboosted.
        let med10 = median_recent_deboost_units(scope, &shards, 10);
        let ev10 = evaluate_target_signal(scope, &shards, 10, target, 1, med10);
        assert_eq!(ev10.status, PowSignalStatus::Contested);

        // Epoch 11: reinforced with 4 more units -> STILL in full guaranteed 72h limbo (Contested)!
        let p11 = PowSignalParamsV1::new(scope, 11);
        let mut st11 = PowSignalStateV1::default();
        for salt in 10..14u64 {
            let b = mine_ballot(&p11, target, PowSignalDirection::Deboost, salt, MIN_POW_BITS, 0, 2_000_000).unwrap();
            st11.insert_ballot(&p11, b).unwrap();
        }
        shards.insert(11, st11);
        let med11 = median_recent_deboost_units(scope, &shards, 11);
        let ev11 = evaluate_target_signal(scope, &shards, 11, target, 1, med11);
        assert_eq!(ev11.status, PowSignalStatus::Contested, "must stay in limbo across E+1 even if reinforced right after boundary");

        // Epoch 12: confirmed with 4 units -> now passes into Deboosted!
        let p12 = PowSignalParamsV1::new(scope, 12);
        let mut st12 = PowSignalStateV1::default();
        for salt in 20..24u64 {
            let b = mine_ballot(&p12, target, PowSignalDirection::Deboost, salt, MIN_POW_BITS, 0, 2_000_000).unwrap();
            st12.insert_ballot(&p12, b).unwrap();
        }
        shards.insert(12, st12.clone());
        let med12 = median_recent_deboost_units(scope, &shards, 12);
        let ev12 = evaluate_target_signal(scope, &shards, 12, target, 1, med12);
        assert_eq!(ev12.status, PowSignalStatus::Deboosted);

        // Community defends in Epoch 12 with enough defend_work (2x multiplier for defenders!)
        let mut st12_def = st12;
        for salt in 100..108u64 {
            let b = mine_ballot(&p12, target, PowSignalDirection::Defend, salt, MIN_POW_BITS, 0, 2_000_000).unwrap();
            st12_def.insert_ballot(&p12, b).unwrap();
        }
        shards.insert(12, st12_def);
        let ev12_def = evaluate_target_signal(scope, &shards, 12, target, 1, med12);
        assert_eq!(ev12_def.status, PowSignalStatus::Normal, "defend_work with 2x advantage immediately clears Deboosted");
    }

    #[test]
    fn high_activity_board_resists_low_pow_contest() {
        let scope = PowSignalScope::ForumsDirectory;
        let target = test_target(55);
        let p = PowSignalParamsV1::new(scope, 50);
        let mut st = PowSignalStateV1::default();
        for salt in 0..8u64 {
            let b = mine_ballot(&p, target, PowSignalDirection::Deboost, salt, MIN_POW_BITS, 0, 2_000_000).unwrap();
            st.insert_ballot(&p, b).unwrap();
        }
        let mut shards = BTreeMap::new();
        shards.insert(50, st);
        // Active forum with activity_mass = 40 ignores 8 units of deboost
        let ev = evaluate_target_signal(scope, &shards, 50, target, 40, 0);
        assert_eq!(ev.status, PowSignalStatus::Normal);
    }
}
