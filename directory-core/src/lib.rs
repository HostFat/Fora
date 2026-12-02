//! Permissionless Public Board Directory state, PoW anti-spam, and two-bucket
//! CRDT merge rules for FreeTalk Plaza.
//!
//! Architecture:
//! - Single global (or namespaced) Freenet contract keyed by `DirectoryParametersV1`.
//! - Board owners explicitly opt-in by signing a `DirectoryListingV1` (with 18-bit
//!   BLAKE3 PoW) and can delist at any time via a signed delist tombstone.
//! - Posting users who have not disabled the setting may send lightweight
//!   privacy-preserving `DirectoryActivityPingV1` records (16-bit BLAKE3 PoW)
//!   identifying only a rotating daily salted hash `author_tag` (unlinkable across
//!   boards and across days; zero message text or username).
//! - Deterministic two-bucket eviction retains the union of:
//!     * Bucket 1 (`Active Now`): top `MAX_ACTIVE_BUCKET` (50) boards by latest activity
//!     * Bucket 2 (`Top 30d`): top `MAX_TOP_BUCKET` (50) boards by 30-day unique author-days
//!   yielding at most 100 boards and a guaranteed mathematical fixpoint under merge.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

/// Default Freenet directory namespace for FreeTalk Plaza public boards.
pub const DEFAULT_DIRECTORY_NAMESPACE: &str = "freetalk-plaza:public-directory:v1";

pub const MAX_NAMESPACE_BYTES: usize = 128;
pub const MAX_BOARD_NAME_BYTES: usize = 100;
pub const MAX_DESCRIPTION_BYTES: usize = 160;
pub const MAX_TAG_BYTES: usize = 24;

/// Number of protected slots in the "Active Now" bucket.
pub const MAX_ACTIVE_BUCKET: usize = 50;
/// Number of protected slots in the "Top (30d)" bucket.
pub const MAX_TOP_BUCKET: usize = 50;
/// Maximum boards retained overall (union of the two buckets).
pub const MAX_DIRECTORY_BOARDS: usize = MAX_ACTIVE_BUCKET + MAX_TOP_BUCKET;
/// Maximum retained activity pings per board (rolling 30-day window).
pub const MAX_PINGS_PER_BOARD: usize = 64;
/// Maximum signed delist tombstones retained to prevent stale listing resurrection.
pub const MAX_DELISTED_TOMBSTONES: usize = 128;

/// Hard serialized CBOR byte cap on directory contract state, summaries, and deltas.
pub const MAX_DIRECTORY_STATE_BYTES: usize = 256 * 1024;

/// Rolling activity retention window in UTC days.
pub const ACTIVITY_WINDOW_DAYS: u32 = 30;
/// Short-term rolling window in UTC days (for 7d display & tie-breaking).
pub const ACTIVITY_SHORT_WINDOW_DAYS: u32 = 7;

/// Leading zero bits required for owner listing creation/update PoW (~262k hashes).
pub const LISTING_POW_BITS: u32 = 18;
/// Leading zero bits required for background user activity ping PoW (~65k hashes).
pub const PING_POW_BITS: u32 = 16;

/// Milliseconds in one UTC day.
pub const MS_PER_DAY: i64 = 86_400_000;
/// Upper sanity bound on timestamps (year 3000 UTC in ms).
pub const MAX_TIMESTAMP_MS: i64 = 32_503_680_000_000;

const LISTING_SIG_DOMAIN: &[u8] = b"plaza-dir-listing-v1";
const LISTING_POW_DOMAIN: &[u8] = b"plaza-dir-listing-pow-v1";
const PING_POW_DOMAIN: &[u8] = b"plaza-dir-ping-pow-v1";
const AUTHOR_TAG_DOMAIN: &[u8] = b"plaza-dir-author-v1";

/// Parameters defining a public board directory contract instance.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryParametersV1 {
    pub namespace: String,
}

impl Default for DirectoryParametersV1 {
    fn default() -> Self {
        Self {
            namespace: DEFAULT_DIRECTORY_NAMESPACE.to_string(),
        }
    }
}

impl DirectoryParametersV1 {
    pub fn new(namespace: impl Into<String>) -> Self {
        Self {
            namespace: namespace.into(),
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        let trimmed = self.namespace.trim();
        if trimmed.is_empty() || trimmed.len() != self.namespace.len() {
            return Err("directory namespace must be non-empty without outer whitespace".into());
        }
        if self.namespace.len() > MAX_NAMESPACE_BYTES {
            return Err(format!(
                "directory namespace exceeds {MAX_NAMESPACE_BYTES} bytes"
            ));
        }
        Ok(())
    }
}

/// Count leading zero bits in a 32-byte BLAKE3 digest.
pub fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut total = 0u32;
    for byte in hash {
        if *byte == 0 {
            total += 8;
        } else {
            total += byte.leading_zeros();
            break;
        }
    }
    total
}

/// Convert a millisecond timestamp to its UTC day bucket (`timestamp_ms / 86_400_000`).
pub fn utc_day_from_ms(timestamp_ms: i64) -> Result<u32, String> {
    if !(0..=MAX_TIMESTAMP_MS).contains(&timestamp_ms) {
        return Err("timestamp out of valid range".into());
    }
    Ok((timestamp_ms / MS_PER_DAY) as u32)
}

/// Derive a privacy-preserving, unlinkable daily author tag for `(board, author, day)`.
///
/// The tag is deterministic for the same `(board_owner, author_vk, day)` so
/// multiple posts by the same user on the same board in one UTC day deduplicate
/// to a single ping, while rotating every day and differing across boards so
/// activity cannot be correlated across boards or across days.
pub fn derive_daily_author_tag(
    board_owner: &[u8; 32],
    author_vk: &VerifyingKey,
    day: u32,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AUTHOR_TAG_DOMAIN);
    hasher.update(board_owner);
    hasher.update(author_vk.as_bytes());
    hasher.update(&day.to_le_bytes());
    let digest = hasher.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest.as_bytes()[..16]);
    tag
}

/// Owner-signed public board listing (or delist tombstone).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryListingV1 {
    pub board_owner: [u8; 32],
    pub name: String,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub tag: String,
    pub first_listed_at: i64,
    pub updated_at: i64,
    pub generation: u64,
    #[serde(default)]
    pub delisted: bool,
    pub pow_nonce: u64,
    pub signature: Vec<u8>,
}

impl DirectoryListingV1 {
    fn sig_bytes(&self, namespace: &str) -> Vec<u8> {
        let mut out = Vec::with_capacity(256);
        out.extend_from_slice(LISTING_SIG_DOMAIN);
        out.extend_from_slice(&(namespace.len() as u32).to_le_bytes());
        out.extend_from_slice(namespace.as_bytes());
        out.extend_from_slice(&self.board_owner);
        out.extend_from_slice(&(self.name.len() as u32).to_le_bytes());
        out.extend_from_slice(self.name.as_bytes());
        out.extend_from_slice(&(self.description.len() as u32).to_le_bytes());
        out.extend_from_slice(self.description.as_bytes());
        out.extend_from_slice(&(self.tag.len() as u32).to_le_bytes());
        out.extend_from_slice(self.tag.as_bytes());
        out.extend_from_slice(&self.first_listed_at.to_le_bytes());
        out.extend_from_slice(&self.updated_at.to_le_bytes());
        out.extend_from_slice(&self.generation.to_le_bytes());
        out.push(u8::from(self.delisted));
        out
    }

    fn pow_hash(&self, namespace: &str, nonce: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(LISTING_POW_DOMAIN);
        hasher.update(&(namespace.len() as u32).to_le_bytes());
        hasher.update(namespace.as_bytes());
        hasher.update(&self.board_owner);
        hasher.update(&self.generation.to_le_bytes());
        hasher.update(&self.updated_at.to_le_bytes());
        hasher.update(&[u8::from(self.delisted)]);
        hasher.update(&nonce.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Create, mine PoW (for active listings), and sign a `DirectoryListingV1`.
    /// Delist tombstones (`delisted = true`) require 0-bit PoW so owners can
    /// remove their board instantaneously.
    pub fn new_signed(
        params: &DirectoryParametersV1,
        owner_sk: &SigningKey,
        name: String,
        description: String,
        tag: String,
        first_listed_at: i64,
        updated_at: i64,
        generation: u64,
        delisted: bool,
    ) -> Result<Self, String> {
        let mut listing = Self {
            board_owner: owner_sk.verifying_key().to_bytes(),
            name: name.trim().to_string(),
            description: description.trim().to_string(),
            tag: tag.trim().to_string(),
            first_listed_at,
            updated_at,
            generation,
            delisted,
            pow_nonce: 0,
            signature: Vec::new(),
        };
        if !delisted {
            let mut nonce = 0u64;
            loop {
                let digest = listing.pow_hash(&params.namespace, nonce);
                if leading_zero_bits(&digest) >= LISTING_POW_BITS {
                    listing.pow_nonce = nonce;
                    break;
                }
                nonce = nonce.wrapping_add(1);
            }
        }
        let payload = listing.sig_bytes(&params.namespace);
        let sig: Signature = owner_sk.sign(&payload);
        listing.signature = sig.to_bytes().to_vec();
        listing.verify(params)?;
        Ok(listing)
    }

    pub fn verify(&self, params: &DirectoryParametersV1) -> Result<(), String> {
        if self.generation == 0 {
            return Err("listing generation must be >= 1".into());
        }
        if !(0..=MAX_TIMESTAMP_MS).contains(&self.first_listed_at)
            || !(0..=MAX_TIMESTAMP_MS).contains(&self.updated_at)
        {
            return Err("listing timestamp out of range".into());
        }
        if self.updated_at < self.first_listed_at {
            return Err("listing updated_at cannot precede first_listed_at".into());
        }
        if !self.delisted && self.name.trim().is_empty() {
            return Err("active listing must have a non-empty name".into());
        }
        if self.name.len() > MAX_BOARD_NAME_BYTES {
            return Err(format!(
                "listing name exceeds {MAX_BOARD_NAME_BYTES} bytes"
            ));
        }
        if self.description.len() > MAX_DESCRIPTION_BYTES {
            return Err(format!(
                "listing description exceeds {MAX_DESCRIPTION_BYTES} bytes"
            ));
        }
        if self.tag.len() > MAX_TAG_BYTES {
            return Err(format!("listing tag exceeds {MAX_TAG_BYTES} bytes"));
        }
        if !self.delisted {
            let digest = self.pow_hash(&params.namespace, self.pow_nonce);
            if leading_zero_bits(&digest) < LISTING_POW_BITS {
                return Err("listing PoW does not meet difficulty".into());
            }
        }
        let vk = VerifyingKey::from_bytes(&self.board_owner)
            .map_err(|_| "invalid board_owner verifying key".to_string())?;
        let sig_bytes: [u8; 64] = self
            .signature
            .as_slice()
            .try_into()
            .map_err(|_| "listing signature must be 64 bytes".to_string())?;
        let sig = Signature::from_bytes(&sig_bytes);
        let payload = self.sig_bytes(&params.namespace);
        vk.verify(&payload, &sig)
            .map_err(|_| "listing signature verification failed".to_string())
    }

    /// Strict total ordering for choosing the winning listing for the same board.
    fn version_key(&self) -> (u64, i64, &[u8]) {
        (self.generation, self.updated_at, self.signature.as_slice())
    }
}

/// Lightweight privacy-preserving activity ping for a listed public board.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryActivityPingV1 {
    pub board_owner: [u8; 32],
    pub day: u32,
    pub author_tag: [u8; 16],
    pub timestamp_ms: i64,
    pub pow_nonce: u64,
}

impl DirectoryActivityPingV1 {
    fn pow_hash(&self, namespace: &str, nonce: u64) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(PING_POW_DOMAIN);
        hasher.update(&(namespace.len() as u32).to_le_bytes());
        hasher.update(namespace.as_bytes());
        hasher.update(&self.board_owner);
        hasher.update(&self.day.to_le_bytes());
        hasher.update(&self.author_tag);
        hasher.update(&self.timestamp_ms.to_le_bytes());
        hasher.update(&nonce.to_le_bytes());
        *hasher.finalize().as_bytes()
    }

    /// Mine a 16-bit BLAKE3 PoW activity ping for `(board_owner, author_vk, timestamp_ms)`.
    pub fn mine(
        params: &DirectoryParametersV1,
        board_owner: [u8; 32],
        author_vk: &VerifyingKey,
        timestamp_ms: i64,
    ) -> Result<Self, String> {
        let day = utc_day_from_ms(timestamp_ms)?;
        let author_tag = derive_daily_author_tag(&board_owner, author_vk, day);
        let mut ping = Self {
            board_owner,
            day,
            author_tag,
            timestamp_ms,
            pow_nonce: 0,
        };
        let mut nonce = 0u64;
        loop {
            let digest = ping.pow_hash(&params.namespace, nonce);
            if leading_zero_bits(&digest) >= PING_POW_BITS {
                ping.pow_nonce = nonce;
                break;
            }
            nonce = nonce.wrapping_add(1);
        }
        ping.verify(params)?;
        Ok(ping)
    }

    pub fn verify(&self, params: &DirectoryParametersV1) -> Result<(), String> {
        let expected_day = utc_day_from_ms(self.timestamp_ms)?;
        if self.day != expected_day {
            return Err("ping day does not match timestamp_ms".into());
        }
        VerifyingKey::from_bytes(&self.board_owner)
            .map_err(|_| "invalid ping board_owner key".to_string())?;
        let digest = self.pow_hash(&params.namespace, self.pow_nonce);
        if leading_zero_bits(&digest) < PING_POW_BITS {
            return Err("ping PoW does not meet difficulty".into());
        }
        Ok(())
    }

    pub fn dedupe_key(&self) -> (u32, [u8; 16]) {
        (self.day, self.author_tag)
    }
}

/// Active board entry in the directory state (listing + rolling 30d activity pings).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryBoardEntryV1 {
    pub listing: DirectoryListingV1,
    #[serde(default)]
    pub recent_pings: Vec<DirectoryActivityPingV1>,
}

impl DirectoryBoardEntryV1 {
    /// Most recent activity timestamp across the listing update and recent pings.
    pub fn last_activity_at(&self) -> i64 {
        self.recent_pings
            .iter()
            .map(|p| p.timestamp_ms)
            .fold(self.listing.updated_at, i64::max)
    }

    /// Count of unique `(day, author_tag)` pings within the last 30 days relative to `ref_day`.
    pub fn score_30d(&self, ref_day: u32) -> usize {
        let min_day = ref_day.saturating_sub(ACTIVITY_WINDOW_DAYS.saturating_sub(1));
        self.recent_pings
            .iter()
            .filter(|p| p.day >= min_day)
            .count()
    }

    /// Count of unique `(day, author_tag)` pings within the last 7 days relative to `ref_day`.
    pub fn score_7d(&self, ref_day: u32) -> usize {
        let min_day = ref_day.saturating_sub(ACTIVITY_SHORT_WINDOW_DAYS.saturating_sub(1));
        self.recent_pings
            .iter()
            .filter(|p| p.day >= min_day)
            .count()
    }

    fn max_day(&self) -> u32 {
        let listing_day = utc_day_from_ms(self.listing.updated_at).unwrap_or(0);
        self.recent_pings
            .iter()
            .map(|p| p.day)
            .fold(listing_day, u32::max)
    }
}

/// Full replicated state of the Public Board Directory contract.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryStateV1 {
    #[serde(default)]
    pub entries: Vec<DirectoryBoardEntryV1>,
    #[serde(default)]
    pub delisted: Vec<DirectoryListingV1>,
}

/// Incremental delta carrying new/updated listings, delists, and activity pings.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectoryDeltaV1 {
    #[serde(default)]
    pub listings: Vec<DirectoryListingV1>,
    #[serde(default)]
    pub pings: Vec<DirectoryActivityPingV1>,
}

impl DirectoryDeltaV1 {
    pub fn is_empty(&self) -> bool {
        self.listings.is_empty() && self.pings.is_empty()
    }
}

/// Compact summary for Freenet state synchronization.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectorySummaryV1 {
    /// `(board_owner, generation, updated_at)` for every known active or delisted board.
    #[serde(default)]
    pub listings: Vec<([u8; 32], u64, i64, bool)>,
    /// Compact 16-byte hashes of every known ping `(board_owner, day, author_tag, timestamp_ms)`.
    #[serde(default)]
    pub ping_digests: Vec<[u8; 16]>,
}

fn ping_digest(ping: &DirectoryActivityPingV1) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&ping.board_owner);
    hasher.update(&ping.day.to_le_bytes());
    hasher.update(&ping.author_tag);
    hasher.update(&ping.timestamp_ms.to_le_bytes());
    let d = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_bytes()[..16]);
    out
}

impl DirectoryStateV1 {
    /// Highest UTC day present across all active listings and pings.
    pub fn max_day(&self) -> u32 {
        self.entries
            .iter()
            .map(DirectoryBoardEntryV1::max_day)
            .max()
            .unwrap_or(0)
    }

    /// Return the "Active Now" ranking (up to `MAX_ACTIVE_BUCKET` entries).
    pub fn active_now_ranked(&self) -> Vec<&DirectoryBoardEntryV1> {
        let mut refs: Vec<&DirectoryBoardEntryV1> = self.entries.iter().collect();
        refs.sort_by(|a, b| {
            b.last_activity_at()
                .cmp(&a.last_activity_at())
                .then_with(|| b.listing.updated_at.cmp(&a.listing.updated_at))
                .then_with(|| b.listing.board_owner.cmp(&a.listing.board_owner))
        });
        refs.truncate(MAX_ACTIVE_BUCKET);
        refs
    }

    /// Return the "Top (30d)" ranking (up to `MAX_TOP_BUCKET` entries).
    pub fn top_30d_ranked(&self) -> Vec<&DirectoryBoardEntryV1> {
        let ref_day = self.max_day();
        let mut refs: Vec<&DirectoryBoardEntryV1> = self.entries.iter().collect();
        refs.sort_by(|a, b| {
            b.score_30d(ref_day)
                .cmp(&a.score_30d(ref_day))
                .then_with(|| b.score_7d(ref_day).cmp(&a.score_7d(ref_day)))
                .then_with(|| b.last_activity_at().cmp(&a.last_activity_at()))
                .then_with(|| b.listing.board_owner.cmp(&a.listing.board_owner))
        });
        refs.truncate(MAX_TOP_BUCKET);
        refs
    }

    /// Deterministically prune expired pings, cap per-board pings, cap delist
    /// tombstones, and retain the exact union of the `Active Now` (50) and
    /// `Top (30d)` (50) buckets.
    pub fn compact(&mut self) {
        // 1. Canonicalize delisted tombstones and cap to newest MAX_DELISTED_TOMBSTONES.
        let mut delisted_map: BTreeMap<[u8; 32], DirectoryListingV1> = BTreeMap::new();
        for tomb in self.delisted.drain(..) {
            if !tomb.delisted {
                continue;
            }
            match delisted_map.get(&tomb.board_owner) {
                Some(existing) if existing.version_key() >= tomb.version_key() => {}
                _ => {
                    delisted_map.insert(tomb.board_owner, tomb);
                }
            }
        }

        // 2. Canonicalize active entries and reconcile against delisted tombstones.
        let mut active_map: BTreeMap<[u8; 32], DirectoryBoardEntryV1> = BTreeMap::new();
        for entry in self.entries.drain(..) {
            let owner = entry.listing.board_owner;
            if entry.listing.delisted {
                match delisted_map.get(&owner) {
                    Some(existing) if existing.version_key() >= entry.listing.version_key() => {}
                    _ => {
                        delisted_map.insert(owner, entry.listing);
                    }
                }
                continue;
            }
            if let Some(tomb) = delisted_map.get(&owner) {
                if tomb.version_key() >= entry.listing.version_key() {
                    continue;
                } else {
                    delisted_map.remove(&owner);
                }
            }
            match active_map.get_mut(&owner) {
                Some(existing) => {
                    if entry.listing.version_key() > existing.listing.version_key() {
                        existing.listing = entry.listing;
                    }
                    existing.recent_pings.extend(entry.recent_pings);
                }
                None => {
                    active_map.insert(owner, entry);
                }
            }
        }

        // 3. Determine horizon day across all active boards & pings.
        let max_day = active_map
            .values()
            .map(DirectoryBoardEntryV1::max_day)
            .max()
            .unwrap_or(0);
        let horizon_day = max_day.saturating_sub(ACTIVITY_WINDOW_DAYS.saturating_sub(1));

        // 4. Deduplicate, filter to 30-day window, and cap pings per board.
        for entry in active_map.values_mut() {
            let mut deduped: HashMap<(u32, [u8; 16]), DirectoryActivityPingV1> = HashMap::new();
            for ping in entry.recent_pings.drain(..) {
                if ping.board_owner != entry.listing.board_owner || ping.day < horizon_day {
                    continue;
                }
                let key = ping.dedupe_key();
                match deduped.get(&key) {
                    Some(existing)
                        if (existing.timestamp_ms, existing.pow_nonce)
                            >= (ping.timestamp_ms, ping.pow_nonce) => {}
                    _ => {
                        deduped.insert(key, ping);
                    }
                }
            }
            let mut pings: Vec<DirectoryActivityPingV1> = deduped.into_values().collect();
            pings.sort_by(|a, b| {
                b.day
                    .cmp(&a.day)
                    .then_with(|| b.timestamp_ms.cmp(&a.timestamp_ms))
                    .then_with(|| b.author_tag.cmp(&a.author_tag))
            });
            pings.truncate(MAX_PINGS_PER_BOARD);
            entry.recent_pings = pings;
        }

        // 5. Retain the union of Top-50 Active Now and Top-50 Top (30d).
        let all_entries: Vec<DirectoryBoardEntryV1> = active_map.into_values().collect();
        let mut keep_owners: HashSet<[u8; 32]> = HashSet::new();

        // Bucket 1: Active Now
        let mut active_idx: Vec<usize> = (0..all_entries.len()).collect();
        active_idx.sort_by(|&i, &j| {
            let a = &all_entries[i];
            let b = &all_entries[j];
            b.last_activity_at()
                .cmp(&a.last_activity_at())
                .then_with(|| b.listing.updated_at.cmp(&a.listing.updated_at))
                .then_with(|| b.listing.board_owner.cmp(&a.listing.board_owner))
        });
        for &i in active_idx.iter().take(MAX_ACTIVE_BUCKET) {
            keep_owners.insert(all_entries[i].listing.board_owner);
        }

        // Bucket 2: Top (30d)
        let mut top_idx: Vec<usize> = (0..all_entries.len()).collect();
        top_idx.sort_by(|&i, &j| {
            let a = &all_entries[i];
            let b = &all_entries[j];
            b.score_30d(max_day)
                .cmp(&a.score_30d(max_day))
                .then_with(|| b.score_7d(max_day).cmp(&a.score_7d(max_day)))
                .then_with(|| b.last_activity_at().cmp(&a.last_activity_at()))
                .then_with(|| b.listing.board_owner.cmp(&a.listing.board_owner))
        });
        for &i in top_idx.iter().take(MAX_TOP_BUCKET) {
            keep_owners.insert(all_entries[i].listing.board_owner);
        }

        let mut kept: Vec<DirectoryBoardEntryV1> = all_entries
            .into_iter()
            .filter(|e| keep_owners.contains(&e.listing.board_owner))
            .collect();
        kept.sort_by(|a, b| a.listing.board_owner.cmp(&b.listing.board_owner));
        self.entries = kept;

        // 6. Cap delisted tombstones (keep newest by updated_at, generation, board_owner).
        let mut delisted_vec: Vec<DirectoryListingV1> = delisted_map.into_values().collect();
        delisted_vec.sort_by(|a, b| {
            b.updated_at
                .cmp(&a.updated_at)
                .then_with(|| b.generation.cmp(&a.generation))
                .then_with(|| b.board_owner.cmp(&a.board_owner))
        });
        delisted_vec.truncate(MAX_DELISTED_TOMBSTONES);
        delisted_vec.sort_by(|a, b| a.board_owner.cmp(&b.board_owner));
        self.delisted = delisted_vec;
    }

    /// Apply a verified delta (listings/delists and activity pings) and compact.
    pub fn apply_delta(
        &mut self,
        params: &DirectoryParametersV1,
        delta: &DirectoryDeltaV1,
    ) -> Result<(), String> {
        params.verify()?;
        for listing in &delta.listings {
            listing.verify(params)?;
            if listing.delisted {
                self.delisted.push(listing.clone());
            } else {
                self.entries.push(DirectoryBoardEntryV1 {
                    listing: listing.clone(),
                    recent_pings: Vec::new(),
                });
            }
        }

        // Compact listings/tombstones first so pings only attach to active boards.
        self.compact();

        if !delta.pings.is_empty() {
            let mut by_owner: HashMap<[u8; 32], usize> = self
                .entries
                .iter()
                .enumerate()
                .map(|(idx, e)| (e.listing.board_owner, idx))
                .collect();
            for ping in &delta.pings {
                ping.verify(params)?;
                if let Some(&idx) = by_owner.get(&ping.board_owner) {
                    self.entries[idx].recent_pings.push(ping.clone());
                }
            }
            // Refresh map drop & re-compact to enforce retention, dedupe, and 2-bucket caps.
            by_owner.clear();
            self.compact();
        }
        Ok(())
    }

    /// Merge another full directory state into `self`.
    pub fn merge_state(
        &mut self,
        params: &DirectoryParametersV1,
        other: &DirectoryStateV1,
    ) -> Result<(), String> {
        let mut listings = Vec::with_capacity(other.entries.len() + other.delisted.len());
        let mut pings = Vec::new();
        for entry in &other.entries {
            listings.push(entry.listing.clone());
            pings.extend(entry.recent_pings.iter().cloned());
        }
        for tomb in &other.delisted {
            listings.push(tomb.clone());
        }
        self.apply_delta(params, &DirectoryDeltaV1 { listings, pings })
    }

    /// Verify every signature, PoW, bound, and canonical fixpoint invariant.
    pub fn verify(&self, params: &DirectoryParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.entries.len() > MAX_DIRECTORY_BOARDS {
            return Err(format!(
                "directory exceeds max {MAX_DIRECTORY_BOARDS} boards"
            ));
        }
        if self.delisted.len() > MAX_DELISTED_TOMBSTONES {
            return Err(format!(
                "directory exceeds max {MAX_DELISTED_TOMBSTONES} delisted tombstones"
            ));
        }
        for entry in &self.entries {
            if entry.listing.delisted {
                return Err("delisted board cannot appear in active entries".into());
            }
            entry.listing.verify(params)?;
            if entry.recent_pings.len() > MAX_PINGS_PER_BOARD {
                return Err("board exceeds max pings cap".into());
            }
            for ping in &entry.recent_pings {
                if ping.board_owner != entry.listing.board_owner {
                    return Err("ping board_owner does not match parent entry".into());
                }
                ping.verify(params)?;
            }
        }
        for tomb in &self.delisted {
            if !tomb.delisted {
                return Err("non-delisted listing in delisted tombstones".into());
            }
            tomb.verify(params)?;
        }

        // Fixpoint check: canonical compaction must leave a valid state unchanged.
        let mut canonical = self.clone();
        canonical.compact();
        if &canonical != self {
            return Err("directory state is not canonical/compacted".into());
        }
        Ok(())
    }

    pub fn summarize(&self) -> DirectorySummaryV1 {
        let mut listings = Vec::with_capacity(self.entries.len() + self.delisted.len());
        let mut ping_digests = Vec::new();
        for entry in &self.entries {
            listings.push((
                entry.listing.board_owner,
                entry.listing.generation,
                entry.listing.updated_at,
                false,
            ));
            for ping in &entry.recent_pings {
                ping_digests.push(ping_digest(ping));
            }
        }
        for tomb in &self.delisted {
            listings.push((tomb.board_owner, tomb.generation, tomb.updated_at, true));
        }
        DirectorySummaryV1 {
            listings,
            ping_digests,
        }
    }

    pub fn delta(&self, old: &DirectorySummaryV1) -> Option<DirectoryDeltaV1> {
        let old_listings: HashMap<[u8; 32], (u64, i64, bool)> = old
            .listings
            .iter()
            .map(|&(owner, gen, ts, del)| (owner, (gen, ts, del)))
            .collect();
        let old_pings: HashSet<[u8; 16]> = old.ping_digests.iter().copied().collect();

        let mut listings = Vec::new();
        let mut pings = Vec::new();

        for entry in &self.entries {
            let cur = (entry.listing.generation, entry.listing.updated_at, false);
            if old_listings.get(&entry.listing.board_owner) != Some(&cur) {
                listings.push(entry.listing.clone());
            }
            for ping in &entry.recent_pings {
                if !old_pings.contains(&ping_digest(ping)) {
                    pings.push(ping.clone());
                }
            }
        }
        for tomb in &self.delisted {
            let cur = (tomb.generation, tomb.updated_at, true);
            if old_listings.get(&tomb.board_owner) != Some(&cur) {
                listings.push(tomb.clone());
            }
        }

        let delta = DirectoryDeltaV1 { listings, pings };
        if delta.is_empty() {
            None
        } else {
            Some(delta)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key_from_seed(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn key_from_u16(n: u16) -> SigningKey {
        let mut bytes = [0u8; 32];
        bytes[0..2].copy_from_slice(&n.to_le_bytes());
        bytes[2] = 0x5A;
        SigningKey::from_bytes(&bytes)
    }

    #[test]
    fn listing_and_ping_sign_verify_and_dedupe_per_day() {
        let params = DirectoryParametersV1::default();
        let owner_sk = key_from_seed(1);
        let author_a = key_from_seed(2);
        let author_b = key_from_seed(3);

        let day_100 = 100 * MS_PER_DAY;
        let listing = DirectoryListingV1::new_signed(
            &params,
            &owner_sk,
            "Rust Plaza".into(),
            "Decentralized forum".into(),
            "tech".into(),
            day_100,
            day_100,
            1,
            false,
        )
        .expect("signed listing");

        let p1 = DirectoryActivityPingV1::mine(
            &params,
            listing.board_owner,
            &author_a.verifying_key(),
            day_100 + 1_000,
        )
        .expect("ping 1");
        let p2 = DirectoryActivityPingV1::mine(
            &params,
            listing.board_owner,
            &author_a.verifying_key(),
            day_100 + 5_000,
        )
        .expect("ping 2 same author same day");
        let p3 = DirectoryActivityPingV1::mine(
            &params,
            listing.board_owner,
            &author_b.verifying_key(),
            day_100 + 6_000,
        )
        .expect("ping 3 different author");

        let mut state = DirectoryStateV1::default();
        state
            .apply_delta(
                &params,
                &DirectoryDeltaV1 {
                    listings: vec![listing],
                    pings: vec![p1, p2, p3],
                },
            )
            .expect("apply delta");
        state.verify(&params).expect("state verifies");

        assert_eq!(state.entries.len(), 1);
        // Same author on same day deduplicates to 1; 2 distinct authors => 2 pings.
        assert_eq!(state.entries[0].recent_pings.len(), 2);
        assert_eq!(state.entries[0].score_30d(100), 2);
        assert_eq!(state.entries[0].last_activity_at(), day_100 + 6_000);
    }

    #[test]
    fn delist_tombstone_removes_board_and_blocks_stale_resurrection() {
        let params = DirectoryParametersV1::default();
        let owner_sk = key_from_seed(7);
        let ts = 200 * MS_PER_DAY;

        let listing_v1 = DirectoryListingV1::new_signed(
            &params,
            &owner_sk,
            "Board One".into(),
            String::new(),
            "en".into(),
            ts,
            ts,
            1,
            false,
        )
        .unwrap();
        let delist_v2 = DirectoryListingV1::new_signed(
            &params,
            &owner_sk,
            String::new(),
            String::new(),
            String::new(),
            ts,
            ts + 1_000,
            2,
            true,
        )
        .unwrap();

        let mut state = DirectoryStateV1::default();
        state
            .apply_delta(
                &params,
                &DirectoryDeltaV1 {
                    listings: vec![listing_v1.clone()],
                    pings: vec![],
                },
            )
            .unwrap();
        assert_eq!(state.entries.len(), 1);

        state
            .apply_delta(
                &params,
                &DirectoryDeltaV1 {
                    listings: vec![delist_v2],
                    pings: vec![],
                },
            )
            .unwrap();
        state.verify(&params).unwrap();
        assert!(state.entries.is_empty());
        assert_eq!(state.delisted.len(), 1);

        // Stale v1 must not resurrect the delisted board.
        state
            .apply_delta(
                &params,
                &DirectoryDeltaV1 {
                    listings: vec![listing_v1],
                    pings: vec![],
                },
            )
            .unwrap();
        assert!(state.entries.is_empty());
    }

    #[test]
    fn two_bucket_eviction_preserves_both_active_and_top_and_is_fixpoint() {
        let params = DirectoryParametersV1::default();
        let base_day = 500i64;
        let base_ms = base_day * MS_PER_DAY;

        // Build 115 boards directly (bypassing PoW mining 115 times by testing compact directly
        // on synthetic entries, while keeping full PoW verification tested in the other tests).
        let mut state = DirectoryStateV1::default();

        // 50 "Top" boards: older activity (day 495), but 10 unique authors each.
        let mut top_owners = HashSet::new();
        for i in 0..50u16 {
            let sk = key_from_u16(i + 1);
            let owner = sk.verifying_key().to_bytes();
            top_owners.insert(owner);
            let mut pings = Vec::new();
            for a in 0..10u8 {
                let mut tag = [0u8; 16];
                tag[0] = a;
                tag[1] = i as u8;
                pings.push(DirectoryActivityPingV1 {
                    board_owner: owner,
                    day: 495,
                    author_tag: tag,
                    timestamp_ms: 495 * MS_PER_DAY + i as i64,
                    pow_nonce: 0,
                });
            }
            state.entries.push(DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: owner,
                    name: format!("Top {i}"),
                    description: String::new(),
                    tag: "en".into(),
                    first_listed_at: 490 * MS_PER_DAY,
                    updated_at: 495 * MS_PER_DAY,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    signature: vec![0u8; 64],
                },
                recent_pings: pings,
            });
        }

        // 50 "Active Now" boards: newest activity (day 500), 0 pings.
        let mut active_owners = HashSet::new();
        for i in 0..50u16 {
            let sk = key_from_u16(100 + i);
            let owner = sk.verifying_key().to_bytes();
            active_owners.insert(owner);
            state.entries.push(DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: owner,
                    name: format!("Active {i}"),
                    description: String::new(),
                    tag: "it".into(),
                    first_listed_at: base_ms,
                    updated_at: base_ms + i as i64,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    signature: vec![0u8; 64],
                },
                recent_pings: vec![],
            });
        }

        // 15 "Cold" boards: older (day 492) and 0 pings -> must be evicted!
        let mut cold_owners = HashSet::new();
        for i in 0..15u16 {
            let sk = key_from_u16(200 + i);
            let owner = sk.verifying_key().to_bytes();
            cold_owners.insert(owner);
            state.entries.push(DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: owner,
                    name: format!("Cold {i}"),
                    description: String::new(),
                    tag: String::new(),
                    first_listed_at: 492 * MS_PER_DAY,
                    updated_at: 492 * MS_PER_DAY,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    signature: vec![0u8; 64],
                },
                recent_pings: vec![],
            });
        }

        state.compact();
        assert_eq!(state.entries.len(), 100);
        for owner in &top_owners {
            assert!(
                state.entries.iter().any(|e| &e.listing.board_owner == owner),
                "top board was unexpectedly evicted"
            );
        }
        for owner in &active_owners {
            assert!(
                state.entries.iter().any(|e| &e.listing.board_owner == owner),
                "active board was unexpectedly evicted"
            );
        }
        for owner in &cold_owners {
            assert!(
                !state.entries.iter().any(|e| &e.listing.board_owner == owner),
                "cold board should have been evicted"
            );
        }

        // Fixpoint check: compacting again changes nothing.
        let snapshot = state.clone();
        state.compact();
        assert_eq!(state, snapshot);
        let _ = params;
    }

    #[test]
    fn summary_and_delta_sync_converge_commutatively() {
        let params = DirectoryParametersV1::default();
        let sk_a = key_from_seed(11);
        let sk_b = key_from_seed(12);
        let ts = 300 * MS_PER_DAY;

        let la = DirectoryListingV1::new_signed(
            &params,
            &sk_a,
            "Board A".into(),
            "Desc A".into(),
            "en".into(),
            ts,
            ts,
            1,
            false,
        )
        .unwrap();
        let lb = DirectoryListingV1::new_signed(
            &params,
            &sk_b,
            "Board B".into(),
            "Desc B".into(),
            "it".into(),
            ts,
            ts + 100,
            1,
            false,
        )
        .unwrap();
        let ping_a =
            DirectoryActivityPingV1::mine(&params, la.board_owner, &sk_b.verifying_key(), ts + 50)
                .unwrap();

        let mut s1 = DirectoryStateV1::default();
        s1.apply_delta(
            &params,
            &DirectoryDeltaV1 {
                listings: vec![la.clone()],
                pings: vec![ping_a.clone()],
            },
        )
        .unwrap();

        let mut s2 = DirectoryStateV1::default();
        s2.apply_delta(
            &params,
            &DirectoryDeltaV1 {
                listings: vec![lb.clone()],
                pings: vec![],
            },
        )
        .unwrap();

        let delta_for_s2 = s1.delta(&s2.summarize()).expect("non-empty delta");
        let delta_for_s1 = s2.delta(&s1.summarize()).expect("non-empty delta");

        s2.apply_delta(&params, &delta_for_s2).unwrap();
        s1.apply_delta(&params, &delta_for_s1).unwrap();

        s1.verify(&params).unwrap();
        s2.verify(&params).unwrap();
        assert_eq!(s1, s2);
        assert!(s1.delta(&s2.summarize()).is_none());
    }
}
