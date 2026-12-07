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
//!
//!   Yielding at most 100 boards and a guaranteed mathematical fixpoint under merge.

pub use freenet_crypto::{
    key_set_id, AlgId, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use ed25519_dalek::{Signature as Ed25519Signature, VerifyingKey as Ed25519VerifyingKey};
use ghostkey_lib::armorable::Armorable;
use ghostkey_lib::ghost_key_certificate::GhostkeyCertificateV1;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

#[cfg(all(target_arch = "wasm32", feature = "contract-wasm"))]
fn contract_getrandom_unsupported(_buf: &mut [u8]) -> Result<(), getrandom::Error> {
    Err(getrandom::Error::UNSUPPORTED)
}

#[cfg(all(target_arch = "wasm32", feature = "contract-wasm"))]
getrandom::register_custom_getrandom!(contract_getrandom_unsupported);

/// Default Freenet directory namespace for FreeTalk Plaza public boards.
pub const DEFAULT_DIRECTORY_NAMESPACE: &str = "fora:public-directory:v1";

/// Domain for deriving a board owner's 32-byte KeySetId (matches `common::crypto::IDENTITY_KEY_DOMAIN`).
pub const BOARD_OWNER_KEY_DOMAIN: &[u8] = b"fora-v2-identity";

pub const MAX_NAMESPACE_BYTES: usize = 128;
pub const MAX_BOARD_NAME_BYTES: usize = 100;
pub const MAX_DESCRIPTION_BYTES: usize = 160;
pub const MAX_TAG_BYTES: usize = 24;

/// Number of protected slots in the "Active Now" bucket.
pub const MAX_ACTIVE_BUCKET: usize = 50;
/// Number of protected slots in the "Top (30d)" bucket.
pub const MAX_TOP_BUCKET: usize = 50;
/// Reserved slots inside each 50-board bucket for GhostKey-attested or high-PoW
/// boards so minimum-PoW Year-3000 Sybils cannot evict legitimate communities.
pub const MAX_PROTECTED_PER_BUCKET: usize = 25;
/// Listing PoW difficulty (22 bits = 16x baseline) qualifying an unattested
/// board for the protected directory tier alongside GhostKey-attested boards.
pub const PROTECTED_LISTING_POW_BITS: u32 = LISTING_POW_BITS + 4;
/// Maximum boards retained overall (union of the two buckets).
pub const MAX_DIRECTORY_BOARDS: usize = MAX_ACTIVE_BUCKET + MAX_TOP_BUCKET;
/// Maximum retained activity pings per board (rolling 30-day window).
pub const MAX_PINGS_PER_BOARD: usize = 64;
/// Maximum retained GhostKey-attested activity pings per board (caps serialized
/// certificate overhead while retaining full 64-ping PoW history).
pub const MAX_GHOSTKEY_PINGS_PER_BOARD: usize = 12;
/// On-chain anti-DoS cap on active listings sharing the same GhostKey fingerprint.
/// Users can choose a stricter display cap (default 3) in Explore settings.
pub const MAX_LISTINGS_PER_GHOSTKEY_ONCHAIN: usize = 10;
/// Maximum signed delist tombstones retained to prevent stale listing resurrection.
pub const MAX_DELISTED_TOMBSTONES: usize = 64;

/// Hard serialized CBOR byte cap on directory contract state, summaries, and deltas (2 MiB).
pub const MAX_DIRECTORY_STATE_BYTES: usize = 2 * 1024 * 1024;
/// Size caps for embedded GhostKey credentials.
pub const MAX_GHOSTKEY_CERT_BYTES: usize = 8 * 1024;
/// Bound on CBOR-encoded GhostKey `ScopedPayload` (WebApp requestor + directory
/// binding payload <= ~334 bytes even with a max 128-byte namespace).
pub const MAX_GHOSTKEY_SCOPED_PAYLOAD_BYTES: usize = 512;

/// Rolling activity retention window in UTC days.
pub const ACTIVITY_WINDOW_DAYS: u32 = 30;
/// Short-term rolling window in UTC days (for 7d display & tie-breaking).
pub const ACTIVITY_SHORT_WINDOW_DAYS: u32 = 7;
/// Maximum UTC days a ping may be dated ahead of its parent listing's `updated_at`
/// (~5 years), rejecting Year-3000 ping attacks targeting real listings.
pub const MAX_PING_AHEAD_OF_LISTING_DAYS: u32 = 365 * 5;

/// Minimum leading zero bits required for owner listing creation/update PoW (~262k hashes).
pub const LISTING_POW_BITS: u32 = 18;
/// Maximum selectable listing PoW difficulty in UI helpers.
pub const MAX_LISTING_POW_BITS: u32 = 28;
/// Minimum leading zero bits required for background user activity ping PoW (~65k hashes).
pub const PING_POW_BITS: u32 = 16;
/// Maximum selectable activity ping PoW difficulty in UI helpers.
pub const MAX_PING_POW_BITS: u32 = 24;

/// Milliseconds in one UTC day.
pub const MS_PER_DAY: i64 = 86_400_000;
/// Upper sanity bound on timestamps (year 3000 UTC in ms).
pub const MAX_TIMESTAMP_MS: i64 = 32_503_680_000_000;

/// Signing domain for owner-signed directory listings and delist tombstones.
pub const LISTING_SIG_DOMAIN: &[u8] = b"fora-dir-listing-v2";
const LISTING_POW_DOMAIN: &[u8] = b"fora-dir-listing-pow-v1";
const PING_POW_DOMAIN: &[u8] = b"fora-dir-ping-pow-v1";
const AUTHOR_TAG_DOMAIN: &[u8] = b"fora-dir-author-v1";
const GHOSTKEY_LISTING_BIND_DOMAIN: &[u8] = b"fora-dir-gk-listing-v1\0";
const GHOSTKEY_PING_BIND_DOMAIN: &[u8] = b"fora-dir-gk-ping-v1\0";

/// Derive the 32-byte KeySetId for a board owner's [`VerifyingKeySet`] under [`BOARD_OWNER_KEY_DOMAIN`].
pub fn board_owner_key_set_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(BOARD_OWNER_KEY_DOMAIN, keys).expect("non-empty static domain")
}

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
/// The tag is deterministic for the same `(board_owner, author_id, day)` so
/// multiple posts by the same user on the same board in one UTC day deduplicate
/// to a single ping, while rotating every day and differing across boards so
/// activity cannot be correlated across boards or across days.
pub fn derive_daily_author_tag(
    board_owner: &[u8; 32],
    author_id: &[u8; 32],
    day: u32,
) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(AUTHOR_TAG_DOMAIN);
    hasher.update(board_owner);
    hasher.update(author_id);
    hasher.update(&day.to_le_bytes());
    let digest = hasher.finalize();
    let mut tag = [0u8; 16];
    tag.copy_from_slice(&digest.as_bytes()[..16]);
    tag
}

/// Domain-separated payload signed inside GhostKeys `ScopedPayload` to attest
/// a directory listing for `(namespace, board_owner)`.
pub fn ghostkey_listing_bind_message(namespace: &str, board_owner: &[u8; 32]) -> Vec<u8> {
    let mut out =
        Vec::with_capacity(GHOSTKEY_LISTING_BIND_DOMAIN.len() + 4 + namespace.len() + 32);
    out.extend_from_slice(GHOSTKEY_LISTING_BIND_DOMAIN);
    out.extend_from_slice(&(namespace.len() as u32).to_le_bytes());
    out.extend_from_slice(namespace.as_bytes());
    out.extend_from_slice(board_owner);
    out
}

/// Domain-separated payload signed inside GhostKeys `ScopedPayload` to attest
/// a daily activity ping for `(namespace, board_owner, day, author_tag, timestamp_ms, pow_nonce)`.
pub fn ghostkey_ping_bind_message(
    namespace: &str,
    board_owner: &[u8; 32],
    day: u32,
    author_tag: &[u8; 16],
    timestamp_ms: i64,
    pow_nonce: u64,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        GHOSTKEY_PING_BIND_DOMAIN.len() + 4 + namespace.len() + 32 + 4 + 16 + 8 + 8,
    );
    out.extend_from_slice(GHOSTKEY_PING_BIND_DOMAIN);
    out.extend_from_slice(&(namespace.len() as u32).to_le_bytes());
    out.extend_from_slice(namespace.as_bytes());
    out.extend_from_slice(board_owner);
    out.extend_from_slice(&day.to_le_bytes());
    out.extend_from_slice(author_tag);
    out.extend_from_slice(&timestamp_ms.to_le_bytes());
    out.extend_from_slice(&pow_nonce.to_le_bytes());
    out
}

/// Exponential weight for PoW difficulty used by optional client-side weighted ranking:
/// `16b = 1`, `18b = 2`, `20b = 4`, `22b = 8`, `24b+ = 16`.
pub fn pow_weight(pow_bits: u32) -> u64 {
    let steps = (pow_bits.saturating_sub(PING_POW_BITS) / 2).min(4);
    1u64 << steps
}

/// Linear USD weight for a verified GhostKey (capped at $100 so a single donor
/// cannot monopolize rankings).
pub fn ghostkey_weight(amount_usd: u32) -> u64 {
    u64::from(amount_usd.min(100))
}

/// Combined weight for a listing or activity ping when weighted ranking is enabled.
pub fn combined_weight(pow_bits: u32, ghostkey_usd: Option<u32>) -> u64 {
    pow_weight(pow_bits).saturating_add(ghostkey_usd.map(ghostkey_weight).unwrap_or(0))
}

/// Wire-compatible subset of `ghostkey_common::ScopedPayload` (frozen 0.3.0 CBOR layout).
#[derive(Deserialize)]
struct GhostkeyScopedPayloadWire {
    requestor: GhostkeyRequestorWire,
    #[serde(with = "serde_bytes")]
    payload: Vec<u8>,
}

#[derive(Deserialize)]
enum GhostkeyRequestorWire {
    WebApp(#[allow(dead_code)] serde::de::IgnoredAny),
    Delegate(#[allow(dead_code)] serde::de::IgnoredAny),
}

/// Cryptographic proof binding a Freenet GhostKey certificate to a directory
/// listing or activity ping.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DirectoryGhostKeyProofV1 {
    #[serde(with = "serde_bytes")]
    pub scoped_payload: Vec<u8>,
    pub signature: Ed25519Signature,
    pub certificate_pem: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDirectoryGhostKey {
    pub fingerprint: [u8; 8],
    pub fingerprint_b58: String,
    pub amount_usd: u32,
}

fn extract_ghostkey_donation_usd(info: &str) -> Option<u32> {
    let trimmed = info.trim();
    if trimmed.starts_with('{') {
        let key_pos = trimmed.find("\"amount\"")?;
        let after_key = &trimmed[key_pos + "\"amount\"".len()..];
        let colon = after_key.find(':')?;
        let after_colon = after_key[colon + 1..].trim_start();
        let digits: String = after_colon
            .chars()
            .take_while(|c| c.is_ascii_digit())
            .collect();
        if digits.is_empty() {
            None
        } else {
            digits.parse().ok()
        }
    } else {
        trimmed
            .strip_prefix("donation_amount:")
            .and_then(|s| s.trim().parse().ok())
    }
}

fn ghostkey_fingerprint_bytes(vk: &Ed25519VerifyingKey) -> [u8; 8] {
    let hash = blake3::hash(vk.as_bytes());
    let mut fp = [0u8; 8];
    fp.copy_from_slice(&hash.as_bytes()[..8]);
    fp
}

impl DirectoryGhostKeyProofV1 {
    /// Deterministic 32-byte digest committed to by the listing owner's signature.
    pub fn proof_digest(&self) -> [u8; 32] {
        let mut h = blake3::Hasher::new();
        h.update(b"fora-dir-gk-digest-v1\0");
        h.update(&(self.scoped_payload.len() as u32).to_le_bytes());
        h.update(&self.scoped_payload);
        h.update(&self.signature.to_bytes());
        h.update(&(self.certificate_pem.len() as u32).to_le_bytes());
        h.update(self.certificate_pem.as_bytes());
        *h.finalize().as_bytes()
    }

    /// Lightweight parse of `(fingerprint, amount_usd)` for deterministic
    /// compaction on states whose certificates were already verified.
    pub fn unverified_fingerprint_and_usd(&self) -> Option<([u8; 8], u32)> {
        let cert = GhostkeyCertificateV1::from_armored_string(&self.certificate_pem).ok()?;
        let fp = ghostkey_fingerprint_bytes(&cert.verifying_key);
        let usd = extract_ghostkey_donation_usd(&cert.notary.payload.info).unwrap_or(0);
        Some((fp, usd))
    }

    /// Verify against Freenet's built-in production GhostKey master key.
    pub fn verify_for_payload(
        &self,
        expected_payload: &[u8],
    ) -> Result<VerifiedDirectoryGhostKey, String> {
        self.verify_for_payload_with_master_key(expected_payload, &None)
    }

    /// Verify with an optional synthetic master key (for deterministic unit tests).
    pub fn verify_for_payload_with_master_key(
        &self,
        expected_payload: &[u8],
        master_key: &Option<Ed25519VerifyingKey>,
    ) -> Result<VerifiedDirectoryGhostKey, String> {
        if self.certificate_pem.is_empty() || self.certificate_pem.len() > MAX_GHOSTKEY_CERT_BYTES {
            return Err("GhostKey certificate exceeds maximum size".to_string());
        }
        if self.scoped_payload.is_empty()
            || self.scoped_payload.len() > MAX_GHOSTKEY_SCOPED_PAYLOAD_BYTES
        {
            return Err("GhostKey scoped payload exceeds maximum size".to_string());
        }
        let pem_trimmed = self.certificate_pem.trim_end_matches(['\r', '\n']);
        if !pem_trimmed.starts_with("-----BEGIN ")
            || !pem_trimmed.ends_with("-----")
            || pem_trimmed.matches("-----BEGIN ").count() != 1
            || pem_trimmed.matches("-----END ").count() != 1
            || self.certificate_pem.len() > pem_trimmed.len() + 2
            || !pem_trimmed
                .lines()
                .last()
                .is_some_and(|line| line.starts_with("-----END ") && line.ends_with("-----"))
        {
            return Err(
                "GhostKey certificate PEM contains unexpected text or extra blocks".to_string(),
            );
        }

        let cert = GhostkeyCertificateV1::from_armored_string(&self.certificate_pem)
            .map_err(|e| format!("invalid GhostKey certificate PEM: {e}"))?;
        let notary_info = cert
            .verify(master_key)
            .map_err(|e| format!("GhostKey certificate chain failed verification: {e}"))?;

        cert.verifying_key
            .verify_strict(&self.scoped_payload, &self.signature)
            .map_err(|_| "invalid GhostKey signature over scoped payload".to_string())?;

        let mut cursor = self.scoped_payload.as_slice();
        let scoped: GhostkeyScopedPayloadWire = ciborium::de::from_reader(&mut cursor)
            .map_err(|e| format!("invalid GhostKey scoped payload CBOR: {e}"))?;
        if !cursor.is_empty() {
            return Err("GhostKey scoped payload contains trailing bytes".to_string());
        }
        if !matches!(scoped.requestor, GhostkeyRequestorWire::WebApp(_)) {
            return Err("GhostKey signature must be scoped to a Freenet WebApp".to_string());
        }
        if scoped.payload != expected_payload {
            return Err("GhostKey signed payload does not match directory binding".to_string());
        }

        let fingerprint = ghostkey_fingerprint_bytes(&cert.verifying_key);
        let fingerprint_b58 = bs58::encode(&fingerprint).into_string();
        let amount_usd = extract_ghostkey_donation_usd(&notary_info).unwrap_or(0);

        Ok(VerifiedDirectoryGhostKey {
            fingerprint,
            fingerprint_b58,
            amount_usd,
        })
    }
}

/// Owner-signed public board listing (or delist tombstone).
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct DirectoryListingV1 {
    /// 32-byte `KeySetId` derived via `board_owner_key_set_id(&board_owner_keys)`
    /// (`BOARD_OWNER_KEY_DOMAIN` = `b"fora-v2-identity"`).
    pub board_owner: [u8; 32],
    /// Full board owner [`VerifyingKeySet`] (typically `[ED25519, ML_DSA_65, SLH_DSA_SHA2_128S]`).
    pub board_owner_keys: VerifyingKeySet,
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
    /// Optional GhostKey attestation bound to `(namespace, board_owner)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey_proof: Option<DirectoryGhostKeyProofV1>,
    /// Hybrid signature (`HYBRID_DEFAULT`) verified with `verify_exact`.
    pub signature: SignatureSet,
}

#[allow(clippy::too_many_arguments)]
fn listing_sig_bytes(
    namespace: &str,
    board_owner: &[u8; 32],
    name: &str,
    description: &str,
    tag: &str,
    first_listed_at: i64,
    updated_at: i64,
    generation: u64,
    delisted: bool,
    pow_nonce: u64,
    ghostkey_proof: Option<&DirectoryGhostKeyProofV1>,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(296);
    out.extend_from_slice(LISTING_SIG_DOMAIN);
    out.extend_from_slice(&(namespace.len() as u32).to_le_bytes());
    out.extend_from_slice(namespace.as_bytes());
    out.extend_from_slice(board_owner);
    out.extend_from_slice(&(name.len() as u32).to_le_bytes());
    out.extend_from_slice(name.as_bytes());
    out.extend_from_slice(&(description.len() as u32).to_le_bytes());
    out.extend_from_slice(description.as_bytes());
    out.extend_from_slice(&(tag.len() as u32).to_le_bytes());
    out.extend_from_slice(tag.as_bytes());
    out.extend_from_slice(&first_listed_at.to_le_bytes());
    out.extend_from_slice(&updated_at.to_le_bytes());
    out.extend_from_slice(&generation.to_le_bytes());
    out.push(u8::from(delisted));
    out.extend_from_slice(&pow_nonce.to_le_bytes());
    if let Some(gk) = ghostkey_proof {
        out.push(1);
        out.extend_from_slice(&gk.proof_digest());
    } else {
        out.push(0);
    }
    out
}

fn listing_pow_hash(
    namespace: &str,
    board_owner: &[u8; 32],
    generation: u64,
    updated_at: i64,
    delisted: bool,
    nonce: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(LISTING_POW_DOMAIN);
    hasher.update(&(namespace.len() as u32).to_le_bytes());
    hasher.update(namespace.as_bytes());
    hasher.update(board_owner);
    hasher.update(&generation.to_le_bytes());
    hasher.update(&updated_at.to_le_bytes());
    hasher.update(&[u8::from(delisted)]);
    hasher.update(&nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

impl DirectoryListingV1 {
    fn sig_bytes(&self, namespace: &str) -> Vec<u8> {
        listing_sig_bytes(
            namespace,
            &self.board_owner,
            &self.name,
            &self.description,
            &self.tag,
            self.first_listed_at,
            self.updated_at,
            self.generation,
            self.delisted,
            self.pow_nonce,
            self.ghostkey_proof.as_ref(),
        )
    }

    fn pow_hash(&self, namespace: &str, nonce: u64) -> [u8; 32] {
        listing_pow_hash(
            namespace,
            &self.board_owner,
            self.generation,
            self.updated_at,
            self.delisted,
            nonce,
        )
    }

    /// Leading zero bits achieved by `self.pow_nonce` for this listing or delist tombstone.
    pub fn pow_bits(&self, params: &DirectoryParametersV1) -> u32 {
        leading_zero_bits(&self.pow_hash(&params.namespace, self.pow_nonce))
    }

    /// Verify and return the attached GhostKey details (if present and valid).
    pub fn verified_ghostkey(
        &self,
        params: &DirectoryParametersV1,
    ) -> Option<VerifiedDirectoryGhostKey> {
        let proof = self.ghostkey_proof.as_ref()?;
        let expected = ghostkey_listing_bind_message(&params.namespace, &self.board_owner);
        proof.verify_for_payload(&expected).ok()
    }

    /// Search `chunk_size` sequential nonces for non-blocking async UI mining.
    #[allow(clippy::too_many_arguments)]
    pub fn grind_pow_chunk(
        namespace: &str,
        board_owner: &[u8; 32],
        generation: u64,
        updated_at: i64,
        delisted: bool,
        min_bits: u32,
        start_nonce: u64,
        chunk_size: u64,
    ) -> Option<(u64, u32)> {
        let target = min_bits.clamp(LISTING_POW_BITS, MAX_LISTING_POW_BITS);
        let mut nonce = start_nonce;
        for _ in 0..chunk_size {
            let digest = listing_pow_hash(
                namespace,
                board_owner,
                generation,
                updated_at,
                delisted,
                nonce,
            );
            let bits = leading_zero_bits(&digest);
            if bits >= target {
                return Some((nonce, bits));
            }
            nonce = nonce.wrapping_add(1);
        }
        None
    }

    /// Create, mine PoW (at `LISTING_POW_BITS`), and sign a `DirectoryListingV1`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed(
        params: &DirectoryParametersV1,
        owner_keys: VerifyingKeySet,
        owner_sk: &SigningKeySet,
        name: String,
        description: String,
        tag: String,
        first_listed_at: i64,
        updated_at: i64,
        generation: u64,
        delisted: bool,
    ) -> Result<Self, String> {
        Self::new_signed_with_options(
            params,
            owner_keys,
            owner_sk,
            name,
            description,
            tag,
            first_listed_at,
            updated_at,
            generation,
            delisted,
            LISTING_POW_BITS,
            None,
            None,
        )
    }
}

const ALLOWED_OWNER_ALGS: &[AlgId] = &[
    AlgId::ED25519,
    AlgId::ML_DSA_65,
    AlgId::SLH_DSA_SHA2_128S,
];

fn validate_owner_keys(keys: &VerifyingKeySet) -> Result<(), String> {
    let entries = keys.keys();
    if entries.len() > ALLOWED_OWNER_ALGS.len() {
        return Err("board_owner_keys contains too many algorithm keys".into());
    }
    for key in entries {
        if !ALLOWED_OWNER_ALGS.contains(&key.alg()) {
            return Err(format!(
                "board_owner_keys contains unsupported algorithm {:?}",
                key.alg()
            ));
        }
    }
    for &alg in HYBRID_DEFAULT {
        if keys.get(alg).is_none() {
            return Err(format!(
                "board_owner_keys missing required algorithm {alg:?}"
            ));
        }
    }
    Ok(())
}

fn validate_listing_fields(
    name: &str,
    description: &str,
    tag: &str,
    first_listed_at: i64,
    updated_at: i64,
    generation: u64,
    delisted: bool,
) -> Result<(), String> {
    if generation == 0 || generation == u64::MAX {
        return Err("listing generation is out of range".into());
    }
    if !(0..=MAX_TIMESTAMP_MS).contains(&first_listed_at)
        || !(0..=MAX_TIMESTAMP_MS).contains(&updated_at)
    {
        return Err("listing timestamp out of range".into());
    }
    if updated_at < first_listed_at {
        return Err("listing updated_at cannot precede first_listed_at".into());
    }
    if !delisted && name.trim().is_empty() {
        return Err("active listing must have a non-empty name".into());
    }
    if name.len() > MAX_BOARD_NAME_BYTES {
        return Err(format!(
            "listing name exceeds {MAX_BOARD_NAME_BYTES} bytes"
        ));
    }
    if description.len() > MAX_DESCRIPTION_BYTES {
        return Err(format!(
            "listing description exceeds {MAX_DESCRIPTION_BYTES} bytes"
        ));
    }
    if tag.len() > MAX_TAG_BYTES {
        return Err(format!("listing tag exceeds {MAX_TAG_BYTES} bytes"));
    }
    Ok(())
}

impl DirectoryListingV1 {
    /// Create and sign a `DirectoryListingV1` with configurable PoW difficulty
    /// (or pre-mined `pow_nonce_override` from async chunked UI grinding) and
    /// optional verified `ghostkey_proof`.
    #[allow(clippy::too_many_arguments)]
    pub fn new_signed_with_options(
        params: &DirectoryParametersV1,
        owner_keys: VerifyingKeySet,
        owner_sk: &SigningKeySet,
        name: String,
        description: String,
        tag: String,
        first_listed_at: i64,
        updated_at: i64,
        generation: u64,
        delisted: bool,
        min_pow_bits: u32,
        pow_nonce_override: Option<u64>,
        ghostkey_proof: Option<DirectoryGhostKeyProofV1>,
    ) -> Result<Self, String> {
        params.verify()?;
        validate_owner_keys(&owner_keys)?;
        let board_owner = board_owner_key_set_id(&owner_keys);
        let name = name.trim().to_string();
        let description = description.trim().to_string();
        let tag = tag.trim().to_string();
        validate_listing_fields(
            &name,
            &description,
            &tag,
            first_listed_at,
            updated_at,
            generation,
            delisted,
        )?;
        let ghostkey_proof = if delisted { None } else { ghostkey_proof };
        if let Some(ref gk) = ghostkey_proof {
            let expected = ghostkey_listing_bind_message(&params.namespace, &board_owner);
            gk.verify_for_payload(&expected)?;
        }
        let target_bits = min_pow_bits.clamp(LISTING_POW_BITS, MAX_LISTING_POW_BITS);
        let pow_nonce = if let Some(premined) = pow_nonce_override {
            premined
        } else {
            let mut nonce = 0u64;
            loop {
                let digest = listing_pow_hash(
                    &params.namespace,
                    &board_owner,
                    generation,
                    updated_at,
                    delisted,
                    nonce,
                );
                if leading_zero_bits(&digest) >= target_bits {
                    break nonce;
                }
                nonce = nonce.wrapping_add(1);
            }
        };
        let payload = listing_sig_bytes(
            &params.namespace,
            &board_owner,
            &name,
            &description,
            &tag,
            first_listed_at,
            updated_at,
            generation,
            delisted,
            pow_nonce,
            ghostkey_proof.as_ref(),
        );
        let signature = owner_sk
            .sign(LISTING_SIG_DOMAIN, &payload)
            .map_err(|e| format!("failed to sign directory listing: {e}"))?;
        let listing = Self {
            board_owner,
            board_owner_keys: owner_keys,
            name,
            description,
            tag,
            first_listed_at,
            updated_at,
            generation,
            delisted,
            pow_nonce,
            ghostkey_proof,
            signature,
        };
        listing.verify(params)?;
        Ok(listing)
    }

    pub fn verify(&self, params: &DirectoryParametersV1) -> Result<(), String> {
        self.verify_with_master_key(params, &None)
    }

    pub fn verify_with_master_key(
        &self,
        params: &DirectoryParametersV1,
        master_key: &Option<Ed25519VerifyingKey>,
    ) -> Result<(), String> {
        validate_listing_fields(
            &self.name,
            &self.description,
            &self.tag,
            self.first_listed_at,
            self.updated_at,
            self.generation,
            self.delisted,
        )?;
        if self.delisted && self.ghostkey_proof.is_some() {
            return Err("delist tombstone must not carry ghostkey_proof".into());
        }
        validate_owner_keys(&self.board_owner_keys)?;
        let digest = self.pow_hash(&params.namespace, self.pow_nonce);
        if leading_zero_bits(&digest) < LISTING_POW_BITS {
            return Err("listing PoW does not meet difficulty".into());
        }
        if !self.delisted {
            if let Some(ref gk) = self.ghostkey_proof {
                let expected = ghostkey_listing_bind_message(&params.namespace, &self.board_owner);
                gk.verify_for_payload_with_master_key(&expected, master_key)?;
            }
        }
        if board_owner_key_set_id(&self.board_owner_keys) != self.board_owner {
            return Err("listing board_owner_keys does not match board_owner key set id".into());
        }
        let payload = self.sig_bytes(&params.namespace);
        self.board_owner_keys
            .verify_exact(HYBRID_DEFAULT, LISTING_SIG_DOMAIN, &payload, &self.signature)
            .map_err(|e| format!("listing signature verification failed: {e}"))
    }

    /// Full 32-byte BLAKE3 digest of the canonical `SignatureSet` bytes
    /// (safe for tie-breaking post-`verify_exact`).
    pub fn sig_digest(&self) -> [u8; 32] {
        *blake3::hash(&self.signature.to_bytes()).as_bytes()
    }

    /// Compact 8-byte BLAKE3 prefix of the signature for deterministic summary tie-breaking.
    pub fn sig_hash(&self) -> [u8; 8] {
        let digest = self.sig_digest();
        let mut out = [0u8; 8];
        out.copy_from_slice(&digest[..8]);
        out
    }

    /// Strict total ordering for choosing the winning listing for the same board.
    fn version_key(&self) -> (u64, i64, bool, [u8; 8], u64, [u8; 32]) {
        (
            self.generation,
            self.updated_at,
            self.delisted,
            self.sig_hash(),
            self.pow_nonce,
            self.sig_digest(),
        )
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
    /// Optional opt-in GhostKey attestation bound to `(namespace, board_owner, day, author_tag)`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey_proof: Option<DirectoryGhostKeyProofV1>,
}

fn ping_pow_hash_raw(
    namespace: &str,
    board_owner: &[u8; 32],
    day: u32,
    author_tag: &[u8; 16],
    timestamp_ms: i64,
    nonce: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(PING_POW_DOMAIN);
    hasher.update(&(namespace.len() as u32).to_le_bytes());
    hasher.update(namespace.as_bytes());
    hasher.update(board_owner);
    hasher.update(&day.to_le_bytes());
    hasher.update(author_tag);
    hasher.update(&timestamp_ms.to_le_bytes());
    hasher.update(&nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

impl DirectoryActivityPingV1 {
    fn pow_hash(&self, namespace: &str, nonce: u64) -> [u8; 32] {
        ping_pow_hash_raw(
            namespace,
            &self.board_owner,
            self.day,
            &self.author_tag,
            self.timestamp_ms,
            nonce,
        )
    }

    /// Leading zero bits achieved by `self.pow_nonce` for this ping.
    pub fn pow_bits(&self, params: &DirectoryParametersV1) -> u32 {
        leading_zero_bits(&self.pow_hash(&params.namespace, self.pow_nonce))
    }

    /// Verify and return the attached GhostKey details (if present and valid).
    pub fn verified_ghostkey(
        &self,
        params: &DirectoryParametersV1,
    ) -> Option<VerifiedDirectoryGhostKey> {
        let proof = self.ghostkey_proof.as_ref()?;
        let expected = ghostkey_ping_bind_message(
            &params.namespace,
            &self.board_owner,
            self.day,
            &self.author_tag,
            self.timestamp_ms,
            self.pow_nonce,
        );
        proof.verify_for_payload(&expected).ok()
    }

    /// Search `chunk_size` sequential nonces for non-blocking async UI mining.
    #[allow(clippy::too_many_arguments)]
    pub fn grind_pow_chunk(
        namespace: &str,
        board_owner: &[u8; 32],
        day: u32,
        author_tag: &[u8; 16],
        timestamp_ms: i64,
        min_bits: u32,
        start_nonce: u64,
        chunk_size: u64,
    ) -> Option<(u64, u32)> {
        let target = min_bits.clamp(PING_POW_BITS, MAX_PING_POW_BITS);
        let mut nonce = start_nonce;
        for _ in 0..chunk_size {
            let digest = ping_pow_hash_raw(
                namespace,
                board_owner,
                day,
                author_tag,
                timestamp_ms,
                nonce,
            );
            let bits = leading_zero_bits(&digest);
            if bits >= target {
                return Some((nonce, bits));
            }
            nonce = nonce.wrapping_add(1);
        }
        None
    }

    /// Mine a 16-bit BLAKE3 PoW activity ping for `(board_owner, author_id, timestamp_ms)`.
    pub fn mine(
        params: &DirectoryParametersV1,
        board_owner: [u8; 32],
        author_id: &[u8; 32],
        timestamp_ms: i64,
    ) -> Result<Self, String> {
        Self::new_with_options(
            params,
            board_owner,
            author_id,
            timestamp_ms,
            PING_POW_BITS,
            None,
            None,
        )
    }

    /// Create an activity ping with configurable PoW difficulty (or pre-mined
    /// `pow_nonce_override` from async chunked UI grinding) and optional GhostKey proof.
    #[allow(clippy::too_many_arguments)]
    pub fn new_with_options(
        params: &DirectoryParametersV1,
        board_owner: [u8; 32],
        author_id: &[u8; 32],
        timestamp_ms: i64,
        min_pow_bits: u32,
        pow_nonce_override: Option<u64>,
        ghostkey_proof: Option<DirectoryGhostKeyProofV1>,
    ) -> Result<Self, String> {
        params.verify()?;
        if board_owner == [0u8; 32] {
            return Err("invalid ping board_owner key set id".into());
        }
        let day = utc_day_from_ms(timestamp_ms)?;
        let author_tag = derive_daily_author_tag(&board_owner, author_id, day);
        let target_bits = min_pow_bits.clamp(PING_POW_BITS, MAX_PING_POW_BITS);
        let mut ping = Self {
            board_owner,
            day,
            author_tag,
            timestamp_ms,
            pow_nonce: 0,
            ghostkey_proof,
        };
        if let Some(premined) = pow_nonce_override {
            ping.pow_nonce = premined;
        } else {
            let mut nonce = 0u64;
            loop {
                let digest = ping.pow_hash(&params.namespace, nonce);
                if leading_zero_bits(&digest) >= target_bits {
                    ping.pow_nonce = nonce;
                    break;
                }
                nonce = nonce.wrapping_add(1);
            }
        }
        ping.verify(params)?;
        Ok(ping)
    }

    pub fn verify(&self, params: &DirectoryParametersV1) -> Result<(), String> {
        self.verify_with_master_key(params, &None)
    }

    pub fn verify_with_master_key(
        &self,
        params: &DirectoryParametersV1,
        master_key: &Option<Ed25519VerifyingKey>,
    ) -> Result<(), String> {
        let expected_day = utc_day_from_ms(self.timestamp_ms)?;
        if self.day != expected_day {
            return Err("ping day does not match timestamp_ms".into());
        }
        if self.board_owner == [0u8; 32] {
            return Err("invalid ping board_owner key set id".into());
        }
        let digest = self.pow_hash(&params.namespace, self.pow_nonce);
        if leading_zero_bits(&digest) < PING_POW_BITS {
            return Err("ping PoW does not meet difficulty".into());
        }
        if let Some(ref gk) = self.ghostkey_proof {
            let expected = ghostkey_ping_bind_message(
                &params.namespace,
                &self.board_owner,
                self.day,
                &self.author_tag,
                self.timestamp_ms,
                self.pow_nonce,
            );
            gk.verify_for_payload_with_master_key(&expected, master_key)?;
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

/// Ranking key for `Active Now`: `(has_multi_day, has_any_ping, last_activity_in_window, active_days, listing.updated_at, board_owner)`.
pub type ActiveNowRankKey = (bool, bool, i64, usize, i64, [u8; 32]);
/// Ranking key for `Top (30d)`: `(score_30d, active_days, score_7d, last_activity_in_window, board_owner)`.
pub type Top30dRankKey = (usize, usize, usize, i64, [u8; 32]);
/// Ranking key for delist tombstones: `(has_ghostkey, pow_bits, updated_at, generation, board_owner, sig_digest)`.
pub type TombstoneRankKey = (bool, u32, i64, u64, [u8; 32], [u8; 32]);
/// Retention key for per-board activity pings: `(has_gk, gk_usd, pow_bits, day, timestamp_ms, author_tag)`.
pub type PingRetentionKey = (bool, u32, u32, u32, i64, [u8; 16]);

impl DirectoryBoardEntryV1 {
    /// Compute `(best_window_end, score_30d, active_days, score_7d, last_activity_at)`
    /// in a single O(P log P) pass over `recent_pings`.
    fn best_30d_window_metrics(&self) -> (u32, usize, usize, usize, i64) {
        if self.recent_pings.is_empty() {
            return (0, 0, 0, 0, self.listing.updated_at);
        }
        // Group pings by UTC day in sorted ascending order.
        let mut per_day: BTreeMap<u32, (usize, i64)> = BTreeMap::new();
        for ping in &self.recent_pings {
            per_day
                .entry(ping.day)
                .and_modify(|(cnt, max_ts)| {
                    *cnt += 1;
                    if ping.timestamp_ms > *max_ts {
                        *max_ts = ping.timestamp_ms;
                    }
                })
                .or_insert((1, ping.timestamp_ms));
        }
        let days: Vec<(u32, usize, i64)> = per_day
            .into_iter()
            .map(|(day, (cnt, max_ts))| (day, cnt, max_ts))
            .collect();

        // Two-pointer sliding 30-day window `[end - 29, end]`.
        let mut left = 0usize;
        let mut window_count = 0usize;
        let mut best: (usize, usize, u32, usize) = (0, 0, 0, 0); // (count, active_days, end_day, right_idx)
        for (right, &(end_day, cnt, _)) in days.iter().enumerate() {
            window_count += cnt;
            let min_day = end_day.saturating_sub(ACTIVITY_WINDOW_DAYS.saturating_sub(1));
            while days[left].0 < min_day {
                window_count -= days[left].1;
                left += 1;
            }
            let active_days = right - left + 1;
            let cand = (window_count, active_days, end_day);
            if cand > (best.0, best.1, best.2) {
                best = (cand.0, cand.1, cand.2, right);
            }
        }

        let (score_30d, active_days, end_day, best_right) = best;
        let min_30 = end_day.saturating_sub(ACTIVITY_WINDOW_DAYS.saturating_sub(1));
        let min_7 = end_day.saturating_sub(ACTIVITY_SHORT_WINDOW_DAYS.saturating_sub(1));
        let mut score_7d = 0usize;
        let mut last_activity_at = self.listing.updated_at;
        for &(day, cnt, max_ts) in days[..=best_right].iter().rev() {
            if day < min_30 {
                break;
            }
            if day >= min_7 {
                score_7d += cnt;
            }
            if max_ts > last_activity_at {
                last_activity_at = max_ts;
            }
        }
        (end_day, score_30d, active_days, score_7d, last_activity_at)
    }

    /// Most recent activity timestamp across the listing update and pings inside
    /// this board's best 30-day window (ignoring isolated future outlier pings).
    pub fn last_activity_at(&self) -> i64 {
        self.best_30d_window_metrics().4
    }

    /// Count of unique `(day, author_tag)` pings within `[ref_day - 29, ref_day]`.
    pub fn score_30d(&self, ref_day: u32) -> usize {
        let min_day = ref_day.saturating_sub(ACTIVITY_WINDOW_DAYS.saturating_sub(1));
        self.recent_pings
            .iter()
            .filter(|p| p.day >= min_day && p.day <= ref_day)
            .count()
    }

    /// Count of unique `(day, author_tag)` pings within `[ref_day - 6, ref_day]`.
    pub fn score_7d(&self, ref_day: u32) -> usize {
        let min_day = ref_day.saturating_sub(ACTIVITY_SHORT_WINDOW_DAYS.saturating_sub(1));
        self.recent_pings
            .iter()
            .filter(|p| p.day >= min_day && p.day <= ref_day)
            .count()
    }

    /// End day of the highest-scoring 30-day window `[end - 29, end]` across
    /// `recent_pings` (tie-breaking on more active days, then latest `end`),
    /// so a single isolated future-dated ping can never zero out a board's
    /// honest activity.
    pub fn best_30d_window_end(&self) -> u32 {
        self.best_30d_window_metrics().0
    }

    /// Number of distinct UTC days with at least one recorded activity ping
    /// within this board's best 30-day window.
    pub fn active_days(&self) -> usize {
        self.best_30d_window_metrics().2
    }

    /// Count of unique `(day, author_tag)` pings within this board's best 30-day window.
    pub fn own_score_30d(&self) -> usize {
        self.best_30d_window_metrics().1
    }

    /// Count of unique `(day, author_tag)` pings within the trailing 7 days of
    /// this board's best 30-day window.
    pub fn own_score_7d(&self) -> usize {
        self.best_30d_window_metrics().3
    }

    /// Compute `(top_30d_rank_key, active_now_rank_key)` in a single pass.
    fn rank_keys(&self) -> (Top30dRankKey, ActiveNowRankKey) {
        let (_end, score_30d, active_days, score_7d, last_activity_at) =
            self.best_30d_window_metrics();
        let top = (
            score_30d,
            active_days,
            score_7d,
            last_activity_at,
            self.listing.board_owner,
        );
        let active = (
            active_days >= 2,
            score_30d > 0,
            last_activity_at,
            active_days,
            self.listing.updated_at,
            self.listing.board_owner,
        );
        (top, active)
    }

    /// Pure per-entry ranking key for `Active Now` (prioritizes multi-day and
    /// ping-backed communities using only in-window timestamps so isolated
    /// future-dated pings or 0-ping Year-3000 listings cannot hijack #1).
    fn active_now_rank_key(&self) -> ActiveNowRankKey {
        self.rank_keys().1
    }

    /// Pure per-entry ranking key for `Top (30d)` computed solely from this
    /// board's own 30-day ping window so another board's future timestamp
    /// can never zero out this board's score.
    fn top_30d_rank_key(&self) -> Top30dRankKey {
        self.rank_keys().0
    }

    /// Whether this board qualifies for the protected anti-Sybil tier (GhostKey-attested
    /// listing or high listing PoW >= `PROTECTED_LISTING_POW_BITS`).
    pub fn is_protected_tier(&self, params: Option<&DirectoryParametersV1>) -> bool {
        self.listing.ghostkey_proof.is_some()
            || params.is_some_and(|p| self.listing.pow_bits(p) >= PROTECTED_LISTING_POW_BITS)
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

/// `(board_owner, generation, updated_at, delisted, sig_hash)` summary entry for one board.
pub type DirectoryListingSummaryEntry = ([u8; 32], u64, i64, bool, [u8; 8]);

/// Compact summary for Freenet state synchronization.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct DirectorySummaryV1 {
    /// `(board_owner, generation, updated_at, delisted, sig_hash)` for every known active or delisted board.
    #[serde(default)]
    pub listings: Vec<DirectoryListingSummaryEntry>,
    /// Compact 16-byte hashes of every known ping `(board_owner, day, author_tag, timestamp_ms, pow_nonce, gk)`.
    #[serde(default)]
    pub ping_digests: Vec<[u8; 16]>,
    /// Eviction floor of the `Top (30d)` bucket when at `MAX_DIRECTORY_BOARDS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub top_30d_floor: Option<Top30dRankKey>,
    /// Eviction floor of the `Active Now` bucket when at `MAX_DIRECTORY_BOARDS`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_now_floor: Option<ActiveNowRankKey>,
    /// Eviction floor of the protected `Top (30d)` sub-bucket when saturated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_top_30d_floor: Option<Top30dRankKey>,
    /// Eviction floor of the protected `Active Now` sub-bucket when saturated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protected_active_now_floor: Option<ActiveNowRankKey>,
    /// Eviction floor of delist tombstones when at `MAX_DELISTED_TOMBSTONES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tombstone_floor: Option<TombstoneRankKey>,
    /// Per-board minimum ping retention key for boards currently at `MAX_PINGS_PER_BOARD`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ping_floors: Vec<([u8; 32], PingRetentionKey)>,
}

struct CountingWriter(usize);

impl std::io::Write for CountingWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0 = self.0.saturating_add(buf.len());
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn cbor_encoded_len<T: Serialize>(value: &T) -> usize {
    let mut counter = CountingWriter(0);
    ciborium::ser::into_writer(value, &mut counter).expect("CBOR length measurement");
    counter.0
}

fn ping_digest(ping: &DirectoryActivityPingV1) -> [u8; 16] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(&ping.board_owner);
    hasher.update(&ping.day.to_le_bytes());
    hasher.update(&ping.author_tag);
    hasher.update(&ping.timestamp_ms.to_le_bytes());
    hasher.update(&ping.pow_nonce.to_le_bytes());
    match &ping.ghostkey_proof {
        Some(gk) => {
            hasher.update(&[1u8]);
            hasher.update(&gk.proof_digest());
        }
        None => {
            hasher.update(&[0u8]);
        }
    }
    let d = hasher.finalize();
    let mut out = [0u8; 16];
    out.copy_from_slice(&d.as_bytes()[..16]);
    out
}

fn ping_retention_key(
    ping: &DirectoryActivityPingV1,
    params: Option<&DirectoryParametersV1>,
) -> PingRetentionKey {
    let gk_usd = ping
        .ghostkey_proof
        .as_ref()
        .and_then(|g| g.unverified_fingerprint_and_usd())
        .map(|(_, u)| u)
        .unwrap_or(0);
    let pow = params.map(|pr| ping.pow_bits(pr)).unwrap_or(0);
    (
        ping.ghostkey_proof.is_some(),
        gk_usd,
        pow,
        ping.day,
        ping.timestamp_ms,
        ping.author_tag,
    )
}

fn tombstone_rank_key(
    listing: &DirectoryListingV1,
    params: Option<&DirectoryParametersV1>,
) -> TombstoneRankKey {
    let pow = params.map(|p| listing.pow_bits(p)).unwrap_or(0);
    (
        listing.ghostkey_proof.is_some(),
        pow,
        listing.updated_at,
        listing.generation,
        listing.board_owner,
        listing.sig_digest(),
    )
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
        let mut keyed: Vec<(ActiveNowRankKey, &DirectoryBoardEntryV1)> = self
            .entries
            .iter()
            .map(|entry| (entry.active_now_rank_key(), entry))
            .collect();
        keyed.sort_by(|a, b| b.0.cmp(&a.0));
        keyed
            .into_iter()
            .take(MAX_ACTIVE_BUCKET)
            .map(|(_, entry)| entry)
            .collect()
    }

    /// Return the "Top (30d)" ranking (up to `MAX_TOP_BUCKET` entries).
    pub fn top_30d_ranked(&self) -> Vec<&DirectoryBoardEntryV1> {
        let mut keyed: Vec<(Top30dRankKey, &DirectoryBoardEntryV1)> = self
            .entries
            .iter()
            .map(|entry| (entry.top_30d_rank_key(), entry))
            .collect();
        keyed.sort_by(|a, b| b.0.cmp(&a.0));
        keyed
            .into_iter()
            .take(MAX_TOP_BUCKET)
            .map(|(_, entry)| entry)
            .collect()
    }

    /// Deterministically prune out-of-range pings, cap per-board pings, cap delist
    /// tombstones, and retain the exact union of the `Active Now` (50) and
    /// `Top (30d)` (50) buckets.
    pub fn compact(&mut self) {
        self.compact_with_params(None);
    }

    /// Deterministically compact directory state using `params` (when available)
    /// to prioritize higher-PoW pings and delist tombstones during eviction.
    pub fn compact_with_params(&mut self, params: Option<&DirectoryParametersV1>) {
        type PingDedupRank = (bool, u32, i64, u64, Option<[u8; 32]>);
        type PingGkRankKey = (u32, i64, u32, [u8; 16], [u8; 32]);
        type PingTruncRank = (PingRetentionKey, Option<[u8; 32]>);
        type ByteBudgetPingGk = ((u32, i64, u32, [u8; 16], [u8; 32], [u8; 32]), usize, usize);
        type TombstoneOrderKey = (TombstoneRankKey, [u8; 32]);
        type EntryOrderKey = ((std::cmp::Reverse<usize>, bool, [u8; 32]), [u8; 32]);

        // 1. Collect all delisted tombstones and all active entries independently
        //    so reconciliation against tombstones never depends on iteration order.
        let mut delisted_map: BTreeMap<[u8; 32], DirectoryListingV1> = BTreeMap::new();
        for tomb in self.delisted.drain(..) {
            if !tomb.delisted {
                continue;
            }
            let incoming_vk = tomb.version_key();
            match delisted_map.get(&tomb.board_owner) {
                Some(existing) if existing.version_key() >= incoming_vk => {}
                _ => {
                    delisted_map.insert(tomb.board_owner, tomb);
                }
            }
        }

        let mut active_map: BTreeMap<[u8; 32], DirectoryBoardEntryV1> = BTreeMap::new();
        for entry in self.entries.drain(..) {
            let owner = entry.listing.board_owner;
            if entry.listing.delisted {
                let incoming_vk = entry.listing.version_key();
                match delisted_map.get(&owner) {
                    Some(existing) if existing.version_key() >= incoming_vk => {}
                    _ => {
                        delisted_map.insert(owner, entry.listing);
                    }
                }
                continue;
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

        // 2. Reconcile active entries against delisted tombstones in a single
        //    order-independent pass per owner.
        let delisted_owners: Vec<[u8; 32]> = delisted_map.keys().copied().collect();
        for owner in delisted_owners {
            if let Some(active) = active_map.get(&owner) {
                let tomb_wins = delisted_map
                    .get(&owner)
                    .is_some_and(|tomb| tomb.version_key() >= active.listing.version_key());
                if tomb_wins {
                    active_map.remove(&owner);
                } else {
                    delisted_map.remove(&owner);
                }
            }
        }

        // 3. Reject pings dated too far ahead of their parent listing, deduplicate
        //    per `(day, author_tag)` commutatively (preferring GhostKey-attested,
        //    then higher PoW difficulty, then newest timestamp), and cap per-board
        //    GhostKey proofs + total pings with precomputed sort keys.
        for entry in active_map.values_mut() {
            let listing_day = utc_day_from_ms(entry.listing.updated_at).unwrap_or(0);
            let max_allowed_ping_day = listing_day.saturating_add(MAX_PING_AHEAD_OF_LISTING_DAYS);
            let mut deduped: HashMap<(u32, [u8; 16]), (PingDedupRank, DirectoryActivityPingV1)> =
                HashMap::new();
            for ping in entry.recent_pings.drain(..) {
                if ping.board_owner != entry.listing.board_owner
                    || ping.day > max_allowed_ping_day
                {
                    continue;
                }
                let key = ping.dedupe_key();
                let incoming_pow = params.map(|pr| ping.pow_bits(pr)).unwrap_or(0);
                let incoming_rank: PingDedupRank = (
                    ping.ghostkey_proof.is_some(),
                    incoming_pow,
                    ping.timestamp_ms,
                    ping.pow_nonce,
                    ping.ghostkey_proof
                        .as_ref()
                        .map(DirectoryGhostKeyProofV1::proof_digest),
                );
                match deduped.get(&key) {
                    Some((existing_rank, _)) if *existing_rank >= incoming_rank => {}
                    _ => {
                        deduped.insert(key, (incoming_rank, ping));
                    }
                }
            }
            let mut pings: Vec<DirectoryActivityPingV1> =
                deduped.into_values().map(|(_, p)| p).collect();
            // Bound embedded GhostKey certificates per board to MAX_GHOSTKEY_PINGS_PER_BOARD
            // BEFORE truncating to MAX_PINGS_PER_BOARD so ping compaction is associative
            // (`compact(compact(S1) ∪ S2) == compact(S1 ∪ S2)`).
            let gk_indices: Vec<usize> = pings
                .iter()
                .enumerate()
                .filter_map(|(idx, p)| p.ghostkey_proof.as_ref().map(|_| idx))
                .collect();
            if gk_indices.len() > MAX_GHOSTKEY_PINGS_PER_BOARD {
                let mut ranked_gk: Vec<(usize, PingGkRankKey)> = gk_indices
                    .into_iter()
                    .map(|idx| {
                        let p = &pings[idx];
                        let usd = p
                            .ghostkey_proof
                            .as_ref()
                            .and_then(|g| g.unverified_fingerprint_and_usd())
                            .map(|(_, u)| u)
                            .unwrap_or(0);
                        let digest = p
                            .ghostkey_proof
                            .as_ref()
                            .map(DirectoryGhostKeyProofV1::proof_digest)
                            .unwrap_or([0u8; 32]);
                        (idx, (p.day, p.timestamp_ms, usd, p.author_tag, digest))
                    })
                    .collect();
                ranked_gk.sort_by(|a, b| b.1.cmp(&a.1));
                for &(idx, _) in ranked_gk.iter().skip(MAX_GHOSTKEY_PINGS_PER_BOARD) {
                    pings[idx].ghostkey_proof = None;
                }
            }
            if pings.len() > MAX_PINGS_PER_BOARD {
                // Day-representative protection: reserve the #1 highest-ranked ping
                // from each of up to ACTIVITY_WINDOW_DAYS (30) distinct UTC days so
                // a single-day spam burst can never wipe out a board's 30-day
                // multi-day history, then fill remaining slots up to MAX_PINGS_PER_BOARD
                // by PingTruncRank descending. Strictly associative and deterministic.
                let mut ranked: Vec<(PingTruncRank, DirectoryActivityPingV1)> = pings
                    .into_iter()
                    .map(|p| {
                        let rank: PingTruncRank = (
                            ping_retention_key(&p, params),
                            p.ghostkey_proof
                                .as_ref()
                                .map(DirectoryGhostKeyProofV1::proof_digest),
                        );
                        (rank, p)
                    })
                    .collect();
                ranked.sort_by(|a, b| b.0.cmp(&a.0));

                let mut best_by_day: HashMap<u32, usize> = HashMap::new();
                for (idx, (_, p)) in ranked.iter().enumerate() {
                    best_by_day.entry(p.day).or_insert(idx);
                }
                let mut day_rep_indices: Vec<usize> = best_by_day.into_values().collect();
                day_rep_indices.sort_unstable();
                day_rep_indices.truncate(ACTIVITY_WINDOW_DAYS as usize);
                let mut keep_mask = vec![false; ranked.len()];
                let mut kept_count = 0usize;
                for idx in day_rep_indices {
                    keep_mask[idx] = true;
                    kept_count += 1;
                }
                for flag in &mut keep_mask {
                    if kept_count >= MAX_PINGS_PER_BOARD {
                        break;
                    }
                    if !*flag {
                        *flag = true;
                        kept_count += 1;
                    }
                }
                pings = ranked
                    .into_iter()
                    .enumerate()
                    .filter_map(|(idx, (_, p))| keep_mask[idx].then_some(p))
                    .collect();
            }
            // Canonical deterministic storage order.
            pings.sort_by(|a, b| {
                b.day
                    .cmp(&a.day)
                    .then_with(|| b.timestamp_ms.cmp(&a.timestamp_ms))
                    .then_with(|| b.author_tag.cmp(&a.author_tag))
            });
            entry.recent_pings = pings;
        }

        // Precompute `(Top30dRankKey, ActiveNowRankKey)` once per active board for Steps 3.5 & 4.
        let mut entry_ranks: HashMap<[u8; 32], (Top30dRankKey, ActiveNowRankKey)> =
            HashMap::with_capacity(active_map.len());
        for (&owner, entry) in &active_map {
            entry_ranks.insert(owner, entry.rank_keys());
        }

        // 3.5. Enforce on-chain anti-DoS cap per GhostKey fingerprint (MAX_LISTINGS_PER_GHOSTKEY_ONCHAIN).
        //      Retain the top entries per fingerprint deterministically by precomputed (top_30d, active_now) rank keys.
        let mut by_gk_fp: BTreeMap<[u8; 8], Vec<[u8; 32]>> = BTreeMap::new();
        for (owner, entry) in &active_map {
            if let Some((fp, _)) = entry
                .listing
                .ghostkey_proof
                .as_ref()
                .and_then(|g| g.unverified_fingerprint_and_usd())
            {
                by_gk_fp.entry(fp).or_default().push(*owner);
            }
        }
        let mut evicted_by_gk: Vec<[u8; 32]> = Vec::new();
        for owners in by_gk_fp.values() {
            if owners.len() <= MAX_LISTINGS_PER_GHOSTKEY_ONCHAIN {
                continue;
            }
            let mut ranked: Vec<[u8; 32]> = owners.clone();
            ranked.sort_by(|a, b| entry_ranks[b].cmp(&entry_ranks[a]));
            evicted_by_gk.extend(ranked.into_iter().skip(MAX_LISTINGS_PER_GHOSTKEY_ONCHAIN));
        }
        for owner in evicted_by_gk {
            active_map.remove(&owner);
            entry_ranks.remove(&owner);
        }

        // 4. Retain Top-50 `Top (30d)` plus Top-50 remaining `Active Now` (up to 100 boards),
        //    reserving up to `MAX_PROTECTED_PER_BUCKET` (25) slots in each bucket for
        //    GhostKey-attested or high-PoW boards so minimum-PoW Year-3000 Sybils cannot
        //    evict legitimate communities. Purely per-entry, associative, and fixpoint-stable.
        let all_entries: Vec<DirectoryBoardEntryV1> = active_map.into_values().collect();
        let all_ranks: Vec<(Top30dRankKey, ActiveNowRankKey)> = all_entries
            .iter()
            .map(|e| entry_ranks[&e.listing.board_owner])
            .collect();
        let all_protected: Vec<bool> = all_entries
            .iter()
            .map(|e| e.is_protected_tier(params))
            .collect();
        let mut keep_owners: HashSet<[u8; 32]> = HashSet::new();
        let mut bucket_rank: HashMap<[u8; 32], (usize, bool)> = HashMap::new();

        // Bucket 2: Top (30d) — up to 25 protected first, then best remaining up to 50.
        let mut top_idx: Vec<usize> = (0..all_entries.len()).collect();
        top_idx.sort_by(|&i, &j| all_ranks[j].0.cmp(&all_ranks[i].0));
        let mut top_selected: Vec<usize> = Vec::with_capacity(MAX_TOP_BUCKET);
        for &i in &top_idx {
            if top_selected.len() >= MAX_PROTECTED_PER_BUCKET {
                break;
            }
            if all_protected[i] {
                top_selected.push(i);
                keep_owners.insert(all_entries[i].listing.board_owner);
            }
        }
        for &i in &top_idx {
            if top_selected.len() >= MAX_TOP_BUCKET {
                break;
            }
            let owner = all_entries[i].listing.board_owner;
            if keep_owners.insert(owner) {
                top_selected.push(i);
            }
        }
        for (pos, i) in top_selected.into_iter().enumerate() {
            bucket_rank.insert(all_entries[i].listing.board_owner, (pos, true));
        }

        // Bucket 1: Active Now — up to 25 protected remaining first, then best remaining up to 50.
        let mut active_idx: Vec<usize> = (0..all_entries.len())
            .filter(|&i| !keep_owners.contains(&all_entries[i].listing.board_owner))
            .collect();
        active_idx.sort_by(|&i, &j| all_ranks[j].1.cmp(&all_ranks[i].1));
        let mut active_selected: Vec<usize> = Vec::with_capacity(MAX_ACTIVE_BUCKET);
        for &i in &active_idx {
            if active_selected.len() >= MAX_PROTECTED_PER_BUCKET {
                break;
            }
            if all_protected[i] {
                active_selected.push(i);
                keep_owners.insert(all_entries[i].listing.board_owner);
            }
        }
        for &i in &active_idx {
            if active_selected.len() >= MAX_ACTIVE_BUCKET {
                break;
            }
            let owner = all_entries[i].listing.board_owner;
            if keep_owners.insert(owner) {
                active_selected.push(i);
            }
        }
        for (pos, i) in active_selected.into_iter().enumerate() {
            bucket_rank.insert(all_entries[i].listing.board_owner, (pos, false));
        }

        let mut kept: Vec<DirectoryBoardEntryV1> = all_entries
            .into_iter()
            .filter(|e| keep_owners.contains(&e.listing.board_owner))
            .collect();
        kept.sort_by(|a, b| a.listing.board_owner.cmp(&b.listing.board_owner));
        self.entries = kept;

        // 6. Cap delisted tombstones (precomputed rank: prefer higher PoW difficulty,
        //    then newest updated_at, generation, board_owner, sig_digest so low-PoW
        //    Year-3000 tombstones cannot permanently squat slots).
        let mut delisted_vec: Vec<DirectoryListingV1> = delisted_map.into_values().collect();
        if delisted_vec.len() > MAX_DELISTED_TOMBSTONES {
            let mut ranked_tombs: Vec<(TombstoneRankKey, DirectoryListingV1)> = delisted_vec
                .into_iter()
                .map(|l| (tombstone_rank_key(&l, params), l))
                .collect();
            ranked_tombs.sort_by(|a, b| b.0.cmp(&a.0));
            ranked_tombs.truncate(MAX_DELISTED_TOMBSTONES);
            delisted_vec = ranked_tombs.into_iter().map(|(_, l)| l).collect();
        }
        delisted_vec.sort_by(|a, b| a.board_owner.cmp(&b.board_owner));
        self.delisted = delisted_vec;

        // 7. Exact deterministic byte-budget compaction so worst-case valid states
        //    never exceed MAX_DIRECTORY_STATE_BYTES (2 MiB) and never over-evict
        //    due to batch-size approximations.
        let mut cur_len = cbor_encoded_len(self);
        if cur_len > MAX_DIRECTORY_STATE_BYTES {
            // Stage A: strip lowest-ranked ping GhostKey proofs first (pings remain intact as
            // lightweight PoW records, preserving all board rankings).
            let mut ping_gks: Vec<ByteBudgetPingGk> = Vec::new();
            for (e_idx, entry) in self.entries.iter().enumerate() {
                for (p_idx, ping) in entry.recent_pings.iter().enumerate() {
                    if let Some(ref gk) = ping.ghostkey_proof {
                        let usd = gk
                            .unverified_fingerprint_and_usd()
                            .map(|(_, u)| u)
                            .unwrap_or(0);
                        let digest = gk.proof_digest();
                        ping_gks.push((
                            (
                                ping.day,
                                ping.timestamp_ms,
                                usd,
                                ping.author_tag,
                                entry.listing.board_owner,
                                digest,
                            ),
                            e_idx,
                            p_idx,
                        ));
                    }
                }
            }
            ping_gks.sort_by(|a, b| a.0.cmp(&b.0));
            let mut lower_bound = cur_len;
            for &(_, e_idx, p_idx) in &ping_gks {
                if cur_len <= MAX_DIRECTORY_STATE_BYTES {
                    break;
                }
                if let Some(proof) = self.entries[e_idx].recent_pings[p_idx]
                    .ghostkey_proof
                    .take()
                {
                    // Removing `"ghostkey_proof"` + value saves at most 19 + encoded(proof) bytes
                    // (15-byte key + value + at most 4 bytes CBOR container header shrinkage).
                    let max_saved = cbor_encoded_len(&proof).saturating_add(19);
                    lower_bound = lower_bound.saturating_sub(max_saved);
                    if lower_bound <= MAX_DIRECTORY_STATE_BYTES {
                        cur_len = cbor_encoded_len(self);
                        lower_bound = cur_len;
                    }
                }
            }
            if cur_len > MAX_DIRECTORY_STATE_BYTES {
                cur_len = cbor_encoded_len(self);
            }

            // Stage B: if still over budget, evict lowest-ranked delisted tombstones
            // without ever over-evicting past the exact byte threshold.
            if cur_len > MAX_DIRECTORY_STATE_BYTES && !self.delisted.is_empty() {
                let mut tomb_order: Vec<TombstoneOrderKey> = self
                    .delisted
                    .iter()
                    .map(|l| (tombstone_rank_key(l, params), l.board_owner))
                    .collect();
                tomb_order.sort_by(|a, b| a.0.cmp(&b.0));
                let tomb_lens: HashMap<[u8; 32], usize> = self
                    .delisted
                    .iter()
                    .map(|t| (t.board_owner, cbor_encoded_len(t)))
                    .collect();
                let mut tomb_cursor = 0usize;
                while cur_len > MAX_DIRECTORY_STATE_BYTES && tomb_cursor < tomb_order.len() {
                    let mut lower_bound = cur_len;
                    let mut drop_owners: HashSet<[u8; 32]> = HashSet::new();
                    while tomb_cursor < tomb_order.len() {
                        let owner = tomb_order[tomb_cursor].1;
                        let item_max_saved =
                            tomb_lens.get(&owner).copied().unwrap_or(0).saturating_add(4);
                        if !drop_owners.is_empty()
                            && lower_bound.saturating_sub(item_max_saved)
                                <= MAX_DIRECTORY_STATE_BYTES
                        {
                            // Flush already-guaranteed drops and re-measure exact length before
                            // deciding whether this boundary item is needed.
                            break;
                        }
                        tomb_cursor += 1;
                        drop_owners.insert(owner);
                        lower_bound = lower_bound.saturating_sub(item_max_saved);
                        if lower_bound <= MAX_DIRECTORY_STATE_BYTES {
                            break;
                        }
                    }
                    self.delisted
                        .retain(|t| !drop_owners.contains(&t.board_owner));
                    cur_len = cbor_encoded_len(self);
                }
            }

            // Stage C: if still over budget (e.g. 100 boards all carrying max 8 KiB listing
            // certificates), trim lowest-ranked boards evenly from the bottom of both buckets
            // using exact boundary re-measurement so eviction is minimal and fixpoint-stable.
            if cur_len > MAX_DIRECTORY_STATE_BYTES && !self.entries.is_empty() {
                let mut entry_order: Vec<EntryOrderKey> =
                    self.entries
                        .iter()
                        .map(|e| {
                            let (pos, in_top) = bucket_rank
                                .get(&e.listing.board_owner)
                                .copied()
                                .unwrap_or((usize::MAX, false));
                            (
                                (std::cmp::Reverse(pos), in_top, e.listing.board_owner),
                                e.listing.board_owner,
                            )
                        })
                        .collect();
                entry_order.sort_by(|a, b| a.0.cmp(&b.0));
                let entry_lens: HashMap<[u8; 32], usize> = self
                    .entries
                    .iter()
                    .map(|e| (e.listing.board_owner, cbor_encoded_len(e)))
                    .collect();
                let mut entry_cursor = 0usize;
                while cur_len > MAX_DIRECTORY_STATE_BYTES && entry_cursor < entry_order.len() {
                    let mut lower_bound = cur_len;
                    let mut drop_owners: HashSet<[u8; 32]> = HashSet::new();
                    while entry_cursor < entry_order.len() {
                        let owner = entry_order[entry_cursor].1;
                        let item_max_saved =
                            entry_lens.get(&owner).copied().unwrap_or(0).saturating_add(4);
                        if !drop_owners.is_empty()
                            && lower_bound.saturating_sub(item_max_saved)
                                <= MAX_DIRECTORY_STATE_BYTES
                        {
                            break;
                        }
                        entry_cursor += 1;
                        drop_owners.insert(owner);
                        lower_bound = lower_bound.saturating_sub(item_max_saved);
                        if lower_bound <= MAX_DIRECTORY_STATE_BYTES {
                            break;
                        }
                    }
                    self.entries
                        .retain(|e| !drop_owners.contains(&e.listing.board_owner));
                    cur_len = cbor_encoded_len(self);
                }
            }
        }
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
        }
        for ping in &delta.pings {
            ping.verify(params)?;
        }

        for listing in &delta.listings {
            if listing.delisted {
                self.delisted.push(listing.clone());
            } else {
                self.entries.push(DirectoryBoardEntryV1 {
                    listing: listing.clone(),
                    recent_pings: Vec::new(),
                });
            }
        }

        // Attach incoming pings BEFORE compacting so newly added boards are
        // ranked with their actual pings even at 100-board capacity (CRDT
        // commutativity). Delisted boards and their pings are pruned inside compact().
        if !delta.pings.is_empty() {
            let mut pings_by_owner: HashMap<[u8; 32], Vec<DirectoryActivityPingV1>> =
                HashMap::new();
            for ping in &delta.pings {
                pings_by_owner
                    .entry(ping.board_owner)
                    .or_default()
                    .push(ping.clone());
            }
            for entry in &mut self.entries {
                if let Some(incoming) = pings_by_owner.remove(&entry.listing.board_owner) {
                    entry.recent_pings.extend(incoming);
                }
            }
        }

        self.compact_with_params(Some(params));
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
            let listing_day = utc_day_from_ms(entry.listing.updated_at)?;
            let max_allowed_ping_day = listing_day.saturating_add(MAX_PING_AHEAD_OF_LISTING_DAYS);
            if entry.recent_pings.len() > MAX_PINGS_PER_BOARD {
                return Err("board exceeds max pings cap".into());
            }
            for ping in &entry.recent_pings {
                if ping.board_owner != entry.listing.board_owner {
                    return Err("ping board_owner does not match parent entry".into());
                }
                if ping.day > max_allowed_ping_day {
                    return Err("ping day exceeds max allowed offset ahead of listing".into());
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
        if cbor_encoded_len(self) > MAX_DIRECTORY_STATE_BYTES {
            return Err(format!(
                "directory state exceeds {MAX_DIRECTORY_STATE_BYTES} bytes"
            ));
        }
        let mut canonical = self.clone();
        canonical.compact_with_params(Some(params));
        if &canonical != self {
            return Err("directory state is not canonical/compacted".into());
        }
        Ok(())
    }

    fn summarize_inner(&self, params: Option<&DirectoryParametersV1>) -> DirectorySummaryV1 {
        let mut listings = Vec::with_capacity(self.entries.len() + self.delisted.len());
        let mut ping_digests = Vec::new();
        let mut ping_floors = Vec::new();
        for entry in &self.entries {
            listings.push((
                entry.listing.board_owner,
                entry.listing.generation,
                entry.listing.updated_at,
                false,
                entry.listing.sig_hash(),
            ));
            for ping in &entry.recent_pings {
                ping_digests.push(ping_digest(ping));
            }
            if params.is_some() && entry.recent_pings.len() >= MAX_PINGS_PER_BOARD {
                if let Some(floor) = entry
                    .recent_pings
                    .iter()
                    .map(|p| ping_retention_key(p, params))
                    .min()
                {
                    ping_floors.push((entry.listing.board_owner, floor));
                }
            }
        }
        for tomb in &self.delisted {
            listings.push((
                tomb.board_owner,
                tomb.generation,
                tomb.updated_at,
                true,
                tomb.sig_hash(),
            ));
        }

        let (
            top_30d_floor,
            active_now_floor,
            protected_top_30d_floor,
            protected_active_now_floor,
        ) = if self.entries.len() >= MAX_DIRECTORY_BOARDS {
            let ranks: Vec<(Top30dRankKey, ActiveNowRankKey)> = self
                .entries
                .iter()
                .map(DirectoryBoardEntryV1::rank_keys)
                .collect();
            let protected: Vec<bool> = self
                .entries
                .iter()
                .map(|e| e.is_protected_tier(params))
                .collect();
            let mut top_idx: Vec<usize> = (0..self.entries.len()).collect();
            top_idx.sort_by(|&i, &j| ranks[j].0.cmp(&ranks[i].0));
            let mut top_set: HashSet<usize> = HashSet::with_capacity(MAX_TOP_BUCKET);
            let mut top_prot: Vec<usize> = Vec::new();
            for &i in &top_idx {
                if top_prot.len() >= MAX_PROTECTED_PER_BUCKET {
                    break;
                }
                if protected[i] {
                    top_prot.push(i);
                    top_set.insert(i);
                }
            }
            let mut top_all: Vec<usize> = top_prot.clone();
            for &i in &top_idx {
                if top_all.len() >= MAX_TOP_BUCKET {
                    break;
                }
                if top_set.insert(i) {
                    top_all.push(i);
                }
            }
            let top_floor = top_all.iter().map(|&i| ranks[i].0).min();
            let prot_top_floor = if top_prot.len() >= MAX_PROTECTED_PER_BUCKET {
                top_prot.last().map(|&i| ranks[i].0)
            } else {
                None
            };

            let mut active_idx: Vec<usize> = (0..self.entries.len())
                .filter(|i| !top_set.contains(i))
                .collect();
            active_idx.sort_by(|&i, &j| ranks[j].1.cmp(&ranks[i].1));
            let mut active_set: HashSet<usize> = HashSet::with_capacity(MAX_ACTIVE_BUCKET);
            let mut active_prot: Vec<usize> = Vec::new();
            for &i in &active_idx {
                if active_prot.len() >= MAX_PROTECTED_PER_BUCKET {
                    break;
                }
                if protected[i] {
                    active_prot.push(i);
                    active_set.insert(i);
                }
            }
            let mut active_all: Vec<usize> = active_prot.clone();
            for &i in &active_idx {
                if active_all.len() >= MAX_ACTIVE_BUCKET {
                    break;
                }
                if active_set.insert(i) {
                    active_all.push(i);
                }
            }
            let active_floor = active_all.iter().map(|&i| ranks[i].1).min();
            let prot_active_floor = if active_prot.len() >= MAX_PROTECTED_PER_BUCKET {
                active_prot.last().map(|&i| ranks[i].1)
            } else {
                None
            };
            (top_floor, active_floor, prot_top_floor, prot_active_floor)
        } else {
            (None, None, None, None)
        };

        let tombstone_floor =
            if params.is_some() && self.delisted.len() >= MAX_DELISTED_TOMBSTONES {
                self.delisted
                    .iter()
                    .map(|t| tombstone_rank_key(t, params))
                    .min()
            } else {
                None
            };

        DirectorySummaryV1 {
            listings,
            ping_digests,
            top_30d_floor,
            active_now_floor,
            protected_top_30d_floor,
            protected_active_now_floor,
            tombstone_floor,
            ping_floors,
        }
    }

    pub fn summarize(&self) -> DirectorySummaryV1 {
        self.summarize_inner(None)
    }

    pub fn summarize_with_params(&self, params: &DirectoryParametersV1) -> DirectorySummaryV1 {
        self.summarize_inner(Some(params))
    }

    fn delta_inner(
        &self,
        params: Option<&DirectoryParametersV1>,
        old: &DirectorySummaryV1,
    ) -> Option<DirectoryDeltaV1> {
        let mut old_listings: HashMap<[u8; 32], (u64, i64, bool, [u8; 8])> = HashMap::new();
        for &(owner, gen, ts, del, sig_hash) in &old.listings {
            let key = (gen, ts, del, sig_hash);
            old_listings
                .entry(owner)
                .and_modify(|existing| {
                    if key > *existing {
                        *existing = key;
                    }
                })
                .or_insert(key);
        }
        let old_pings: HashSet<[u8; 16]> = old.ping_digests.iter().copied().collect();
        let old_ping_floors: HashMap<[u8; 32], PingRetentionKey> =
            old.ping_floors.iter().copied().collect();

        let mut listings = Vec::new();
        let mut pings = Vec::new();

        for entry in &self.entries {
            let cur = (
                entry.listing.generation,
                entry.listing.updated_at,
                false,
                entry.listing.sig_hash(),
            );
            let existing_peer = old_listings.get(&entry.listing.board_owner).copied();
            if existing_peer.is_none() {
                // Skip boards strictly below BOTH bucket eviction horizons on a full peer
                // to prevent anti-entropy spin at 100-board capacity, while never filtering
                // out protected-tier boards unless the peer's protected sub-buckets are also
                // full and strictly higher-ranked.
                if let (Some(top_floor), Some(active_floor)) =
                    (old.top_30d_floor, old.active_now_floor)
                {
                    let (top_k, active_k) = entry.rank_keys();
                    let below_general = top_k < top_floor && active_k < active_floor;
                    let below_protected = if entry.is_protected_tier(params) {
                        match (old.protected_top_30d_floor, old.protected_active_now_floor) {
                            (Some(ptf), Some(paf)) => top_k < ptf && active_k < paf,
                            _ => false,
                        }
                    } else {
                        true
                    };
                    if below_general && below_protected {
                        continue;
                    }
                }
            }
            let should_send_listing = match existing_peer {
                None => true,
                Some(prev) => cur > prev,
            };
            if should_send_listing {
                listings.push(entry.listing.clone());
            }
            let peer_delisted_newer = existing_peer.is_some_and(|prev| prev.2 && prev > cur);
            if !peer_delisted_newer {
                let board_ping_floor = params
                    .and_then(|_| old_ping_floors.get(&entry.listing.board_owner).copied());
                for ping in &entry.recent_pings {
                    if old_pings.contains(&ping_digest(ping)) {
                        continue;
                    }
                    if let Some(floor) = board_ping_floor {
                        if ping_retention_key(ping, params) < floor {
                            continue;
                        }
                    }
                    pings.push(ping.clone());
                }
            }
        }
        for tomb in &self.delisted {
            let cur = (tomb.generation, tomb.updated_at, true, tomb.sig_hash());
            let existing_peer = old_listings.get(&tomb.board_owner).copied();
            if existing_peer.is_none() {
                if let (Some(_), Some(tomb_floor)) = (params, old.tombstone_floor) {
                    if tombstone_rank_key(tomb, params) < tomb_floor {
                        continue;
                    }
                }
            }
            let should_send_listing = match existing_peer {
                None => true,
                Some(prev) => cur > prev,
            };
            if should_send_listing {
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

    pub fn delta(&self, old: &DirectorySummaryV1) -> Option<DirectoryDeltaV1> {
        self.delta_inner(None, old)
    }

    pub fn delta_with_params(
        &self,
        params: &DirectoryParametersV1,
        old: &DirectorySummaryV1,
    ) -> Option<DirectoryDeltaV1> {
        self.delta_inner(Some(params), old)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OWNER_ALGS: &[AlgId] = &[
        AlgId::ED25519,
        AlgId::ML_DSA_65,
        AlgId::SLH_DSA_SHA2_128S,
    ];

    struct OwnerIdentity {
        seed: [u8; 32],
        vks: VerifyingKeySet,
        hybrid_sk: SigningKeySet,
    }

    fn owner_from_seed(seed_byte: u8) -> OwnerIdentity {
        let seed = [seed_byte; 32];
        let vks = SigningKeySet::from_seed(&seed, OWNER_ALGS)
            .expect("owner full sk")
            .verifying_keys();
        let hybrid_sk = SigningKeySet::from_seed(&seed, HYBRID_DEFAULT).expect("owner hybrid sk");
        OwnerIdentity {
            seed,
            vks,
            hybrid_sk,
        }
    }

    fn author_id_from_seed(seed_byte: u8) -> [u8; 32] {
        let vks = SigningKeySet::from_seed(&[seed_byte; 32], HYBRID_DEFAULT)
            .expect("member sk")
            .verifying_keys();
        key_set_id(b"fora-v2-member", &vks).expect("member id")
    }

    fn synthetic_owner_id(n: u16) -> [u8; 32] {
        let mut bytes = [0u8; 32];
        bytes[0..2].copy_from_slice(&n.to_le_bytes());
        bytes[2] = 0x5A;
        bytes
    }

    fn dummy_keys_and_sig() -> (VerifyingKeySet, SignatureSet) {
        let sk = SigningKeySet::from_seed(&[0xEE; 32], HYBRID_DEFAULT).expect("dummy sk");
        let sig = sk.sign(LISTING_SIG_DOMAIN, b"dummy").expect("dummy sig");
        (sk.verifying_keys(), sig)
    }

    #[test]
    fn listing_and_ping_sign_verify_and_dedupe_per_day() {
        let params = DirectoryParametersV1::default();
        let owner = owner_from_seed(1);
        let author_a = author_id_from_seed(2);
        let author_b = author_id_from_seed(3);

        let day_100 = 100 * MS_PER_DAY;
        let listing = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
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
            &author_a,
            day_100 + 1_000,
        )
        .expect("ping 1");
        let p2 = DirectoryActivityPingV1::mine(
            &params,
            listing.board_owner,
            &author_a,
            day_100 + 5_000,
        )
        .expect("ping 2 same author same day");
        let p3 = DirectoryActivityPingV1::mine(
            &params,
            listing.board_owner,
            &author_b,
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
    fn listing_verify_enforces_key_set_id_and_verify_exact() {
        let params = DirectoryParametersV1::default();
        let owner = owner_from_seed(77);
        let other = owner_from_seed(78);
        let ts = 150 * MS_PER_DAY;

        let listing = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "Verified Board".into(),
            "PQ verified".into(),
            "en".into(),
            ts,
            ts,
            1,
            false,
        )
        .expect("valid listing");
        listing.verify(&params).expect("passes");

        // Swapping board_owner ID fails key_set_id binding check.
        let mut wrong_id = listing.clone();
        wrong_id.board_owner = board_owner_key_set_id(&other.vks);
        assert!(wrong_id.verify(&params).is_err());

        // Swapping board_owner_keys fails key_set_id binding check.
        let mut wrong_keys = listing.clone();
        wrong_keys.board_owner_keys = other.vks.clone();
        assert!(wrong_keys.verify(&params).is_err());

        // Ed25519-only signature is rejected (missing ML-DSA-65).
        let ed_only_sk =
            SigningKeySet::from_seed(&owner.seed, &[AlgId::ED25519]).expect("ed only");
        let payload = listing.sig_bytes(&params.namespace);
        let mut ed_only = listing.clone();
        ed_only.signature = ed_only_sk.sign(LISTING_SIG_DOMAIN, &payload).unwrap();
        assert!(ed_only.verify(&params).is_err());

        // 3-algorithm signature with extra SLH-DSA is rejected by verify_exact(HYBRID_DEFAULT).
        let full_sk = SigningKeySet::from_seed(&owner.seed, OWNER_ALGS).expect("full sk");
        let mut extra_alg = listing.clone();
        extra_alg.signature = full_sk.sign(LISTING_SIG_DOMAIN, &payload).unwrap();
        assert!(extra_alg.verify(&params).is_err());

        // Zero board_owner on a ping is rejected.
        let zero_ping = DirectoryActivityPingV1 {
            board_owner: [0u8; 32],
            day: 150,
            author_tag: [1u8; 16],
            timestamp_ms: ts,
            pow_nonce: 0,
            ghostkey_proof: None,
        };
        assert!(zero_ping.verify(&params).is_err());
    }

    #[test]
    fn delist_tombstone_removes_board_blocks_resurrection_and_caps_at_64() {
        let params = DirectoryParametersV1::default();
        let owner = owner_from_seed(7);
        let ts = 200 * MS_PER_DAY;

        let listing_v1 = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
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
            owner.vks.clone(),
            &owner.hybrid_sk,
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

        // Delist tombstone cap is enforced at MAX_DELISTED_TOMBSTONES (64).
        assert_eq!(MAX_DELISTED_TOMBSTONES, 64);
        let (dummy_vks, dummy_sig) = dummy_keys_and_sig();
        let mut cap_state = DirectoryStateV1::default();
        for i in 0..80u16 {
            cap_state.delisted.push(DirectoryListingV1 {
                board_owner: synthetic_owner_id(1000 + i),
                board_owner_keys: dummy_vks.clone(),
                name: String::new(),
                description: String::new(),
                tag: String::new(),
                first_listed_at: ts,
                updated_at: ts + i as i64,
                generation: 2,
                delisted: true,
                pow_nonce: 0,
                ghostkey_proof: None,
                signature: dummy_sig.clone(),
            });
        }
        cap_state.compact();
        assert_eq!(cap_state.delisted.len(), MAX_DELISTED_TOMBSTONES);
    }

    #[test]
    fn two_bucket_eviction_preserves_both_active_and_top_and_is_fixpoint() {
        let params = DirectoryParametersV1::default();
        let base_day = 500i64;
        let base_ms = base_day * MS_PER_DAY;
        let (dummy_vks, dummy_sig) = dummy_keys_and_sig();

        // Build 115 boards directly (bypassing PoW mining 115 times by testing compact directly
        // on synthetic entries, while keeping full PoW verification tested in the other tests).
        let mut state = DirectoryStateV1::default();

        // 50 "Top" boards: older activity (day 495), but 10 unique authors each.
        let mut top_owners = HashSet::new();
        for i in 0..50u16 {
            let owner = synthetic_owner_id(i + 1);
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
                    ghostkey_proof: None,
                });
            }
            state.entries.push(DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: owner,
                    board_owner_keys: dummy_vks.clone(),
                    name: format!("Top {i}"),
                    description: String::new(),
                    tag: "en".into(),
                    first_listed_at: 490 * MS_PER_DAY,
                    updated_at: 495 * MS_PER_DAY,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    ghostkey_proof: None,
                    signature: dummy_sig.clone(),
                },
                recent_pings: pings,
            });
        }

        // 50 "Active Now" boards: newest activity (day 500), 0 pings.
        let mut active_owners = HashSet::new();
        for i in 0..50u16 {
            let owner = synthetic_owner_id(100 + i);
            active_owners.insert(owner);
            state.entries.push(DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: owner,
                    board_owner_keys: dummy_vks.clone(),
                    name: format!("Active {i}"),
                    description: String::new(),
                    tag: "it".into(),
                    first_listed_at: base_ms,
                    updated_at: base_ms + i as i64,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    ghostkey_proof: None,
                    signature: dummy_sig.clone(),
                },
                recent_pings: vec![],
            });
        }

        // 15 "Cold" boards: older (day 492) and 0 pings -> must be evicted!
        let mut cold_owners = HashSet::new();
        for i in 0..15u16 {
            let owner = synthetic_owner_id(200 + i);
            cold_owners.insert(owner);
            state.entries.push(DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: owner,
                    board_owner_keys: dummy_vks.clone(),
                    name: format!("Cold {i}"),
                    description: String::new(),
                    tag: String::new(),
                    first_listed_at: 492 * MS_PER_DAY,
                    updated_at: 492 * MS_PER_DAY,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    ghostkey_proof: None,
                    signature: dummy_sig.clone(),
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
        let owner_a = owner_from_seed(11);
        let owner_b = owner_from_seed(12);
        let author_b = author_id_from_seed(12);
        let ts = 300 * MS_PER_DAY;

        let la = DirectoryListingV1::new_signed(
            &params,
            owner_a.vks.clone(),
            &owner_a.hybrid_sk,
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
            owner_b.vks.clone(),
            &owner_b.hybrid_sk,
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
            DirectoryActivityPingV1::mine(&params, la.board_owner, &author_b, ts + 50).unwrap();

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

    #[test]
    fn year_3000_attacker_ping_does_not_wipe_other_boards_or_hijack_top_slot() {
        let params = DirectoryParametersV1::default();
        let honest = owner_from_seed(21);
        let attacker = owner_from_seed(22);
        let user_a = author_id_from_seed(23);
        let user_b = author_id_from_seed(24);
        let attacker_author = author_id_from_seed(22);

        let day_20000 = 20_000 * MS_PER_DAY;
        let honest_listing = DirectoryListingV1::new_signed(
            &params,
            honest.vks.clone(),
            &honest.hybrid_sk,
            "Honest Forum".into(),
            "Active community".into(),
            "tech".into(),
            day_20000,
            day_20000,
            1,
            false,
        )
        .unwrap();

        // Honest board has real multi-day activity across 3 distinct days.
        let h_p1 = DirectoryActivityPingV1::mine(
            &params,
            honest_listing.board_owner,
            &user_a,
            day_20000 + 1_000,
        )
        .unwrap();
        let h_p2 = DirectoryActivityPingV1::mine(
            &params,
            honest_listing.board_owner,
            &user_b,
            day_20000 + MS_PER_DAY + 1_000,
        )
        .unwrap();
        let h_p3 = DirectoryActivityPingV1::mine(
            &params,
            honest_listing.board_owner,
            &user_a,
            day_20000 + 2 * MS_PER_DAY + 1_000,
        )
        .unwrap();

        // Attacker creates a board with a single year-3000 ping (MAX_TIMESTAMP_MS).
        let attacker_listing = DirectoryListingV1::new_signed(
            &params,
            attacker.vks.clone(),
            &attacker.hybrid_sk,
            "Year 3000 Spam".into(),
            String::new(),
            String::new(),
            MAX_TIMESTAMP_MS,
            MAX_TIMESTAMP_MS,
            1,
            false,
        )
        .unwrap();
        let attacker_ping = DirectoryActivityPingV1::mine(
            &params,
            attacker_listing.board_owner,
            &attacker_author,
            MAX_TIMESTAMP_MS,
        )
        .unwrap();

        let mut state = DirectoryStateV1::default();
        state
            .apply_delta(
                &params,
                &DirectoryDeltaV1 {
                    listings: vec![honest_listing.clone(), attacker_listing.clone()],
                    pings: vec![h_p1, h_p2, h_p3, attacker_ping],
                },
            )
            .unwrap();
        state.verify(&params).unwrap();

        // Honest board's 3 pings MUST NOT be wiped by the attacker's year-3000 ping.
        let honest_entry = state
            .entries
            .iter()
            .find(|e| e.listing.board_owner == honest_listing.board_owner)
            .expect("honest board present");
        assert_eq!(honest_entry.recent_pings.len(), 3);
        assert_eq!(honest_entry.active_days(), 3);
        assert_eq!(honest_entry.own_score_30d(), 3);

        // Honest multi-day board MUST remain #1 in BOTH Top (30d) and Active Now!
        let top = state.top_30d_ranked();
        assert_eq!(top[0].listing.board_owner, honest_listing.board_owner);
        let active = state.active_now_ranked();
        assert_eq!(active[0].listing.board_owner, honest_listing.board_owner);
    }

    #[test]
    fn merge_is_commutative_at_100_board_capacity_with_pings() {
        let params = DirectoryParametersV1::default();
        let base_day = 600i64;
        let base_ms = base_day * MS_PER_DAY;
        let (dummy_vks, dummy_sig) = dummy_keys_and_sig();

        // Build 99 shared baseline boards (50 Top with 2 pings each on 2 days,
        // 49 Active with newer timestamps and 0 pings).
        let mut baseline = DirectoryStateV1::default();
        for i in 0..50u16 {
            let owner = synthetic_owner_id(300 + i);
            let mut pings = Vec::new();
            for d in 0..2u32 {
                let mut tag = [0u8; 16];
                tag[0] = d as u8;
                tag[1] = i as u8;
                pings.push(DirectoryActivityPingV1 {
                    board_owner: owner,
                    day: (base_day as u32) - 5 + d,
                    author_tag: tag,
                    timestamp_ms: (base_day - 5 + d as i64) * MS_PER_DAY + i as i64,
                    pow_nonce: 0,
                    ghostkey_proof: None,
                });
            }
            baseline.entries.push(DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: owner,
                    board_owner_keys: dummy_vks.clone(),
                    name: format!("BaseTop {i}"),
                    description: String::new(),
                    tag: "en".into(),
                    first_listed_at: base_ms - 10 * MS_PER_DAY,
                    updated_at: base_ms - 5 * MS_PER_DAY,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    ghostkey_proof: None,
                    signature: dummy_sig.clone(),
                },
                recent_pings: pings,
            });
        }
        for i in 0..49u16 {
            let owner = synthetic_owner_id(400 + i);
            baseline.entries.push(DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: owner,
                    board_owner_keys: dummy_vks.clone(),
                    name: format!("BaseActive {i}"),
                    description: String::new(),
                    tag: "en".into(),
                    first_listed_at: base_ms,
                    updated_at: base_ms + 1_000 + i as i64,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    ghostkey_proof: None,
                    signature: dummy_sig.clone(),
                },
                recent_pings: Vec::new(),
            });
        }
        baseline.compact();
        assert_eq!(baseline.entries.len(), 99);

        // Board A: newer listing timestamp, 0 pings (takes slot #100 in peer A).
        let owner_a = owner_from_seed(41);
        let listing_a = DirectoryListingV1::new_signed(
            &params,
            owner_a.vks.clone(),
            &owner_a.hybrid_sk,
            "Board A".into(),
            String::new(),
            String::new(),
            base_ms,
            base_ms + 5_000,
            1,
            false,
        )
        .unwrap();

        // Board B: older listing timestamp (would be evicted if pings weren't
        // attached before compact!), but has 4 real pings across 3 days so it
        // MUST win a Top-50 slot over the 2-ping BaseTop boards!
        let owner_b = owner_from_seed(42);
        let listing_b = DirectoryListingV1::new_signed(
            &params,
            owner_b.vks.clone(),
            &owner_b.hybrid_sk,
            "Board B High Activity".into(),
            String::new(),
            String::new(),
            base_ms - 20 * MS_PER_DAY,
            base_ms - 20 * MS_PER_DAY,
            1,
            false,
        )
        .unwrap();
        let u1 = author_id_from_seed(43);
        let u2 = author_id_from_seed(44);
        let pings_b = vec![
            DirectoryActivityPingV1::mine(
                &params,
                listing_b.board_owner,
                &u1,
                base_ms - 19 * MS_PER_DAY,
            )
            .unwrap(),
            DirectoryActivityPingV1::mine(
                &params,
                listing_b.board_owner,
                &u2,
                base_ms - 19 * MS_PER_DAY + 100,
            )
            .unwrap(),
            DirectoryActivityPingV1::mine(
                &params,
                listing_b.board_owner,
                &u1,
                base_ms - 18 * MS_PER_DAY,
            )
            .unwrap(),
            DirectoryActivityPingV1::mine(
                &params,
                listing_b.board_owner,
                &u1,
                base_ms - 17 * MS_PER_DAY,
            )
            .unwrap(),
        ];

        let delta_a = DirectoryDeltaV1 {
            listings: vec![listing_a.clone()],
            pings: vec![],
        };
        let delta_b = DirectoryDeltaV1 {
            listings: vec![listing_b.clone()],
            pings: pings_b,
        };

        // Apply A first (reaching 100 boards), then apply B.
        let mut ab = baseline.clone();
        ab.apply_delta(&params, &delta_a).unwrap();
        assert_eq!(ab.entries.len(), 100);
        ab.apply_delta(&params, &delta_b).unwrap();

        // Apply B first (reaching 100 boards), then apply A.
        let mut ba = baseline;
        ba.apply_delta(&params, &delta_b).unwrap();
        assert_eq!(ba.entries.len(), 100);
        ba.apply_delta(&params, &delta_a).unwrap();

        assert_eq!(ab.entries.len(), 100);
        assert_eq!(ab, ba, "apply_delta at 100-board capacity must be commutative");
        assert!(
            ab.entries
                .iter()
                .any(|e| e.listing.board_owner == listing_b.board_owner && e.recent_pings.len() == 4),
            "incoming Board B with 4 pings must be retained and keep its pings"
        );
    }

    #[test]
    fn equal_generation_and_timestamp_listings_converge_via_delta_and_skip_older() {
        let params = DirectoryParametersV1::default();
        let owner = owner_from_seed(51);
        let ts = 700 * MS_PER_DAY;

        // Two concurrent listings with identical (generation=1, updated_at=ts, delisted=false)
        // but different names -> different signatures and sig_hashes.
        let l1 = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "Concurrent Name Alpha".into(),
            "Desc 1".into(),
            "en".into(),
            ts,
            ts,
            1,
            false,
        )
        .unwrap();
        let l2 = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "Concurrent Name Beta".into(),
            "Desc 2".into(),
            "en".into(),
            ts,
            ts,
            1,
            false,
        )
        .unwrap();
        assert_ne!(l1.sig_hash(), l2.sig_hash());

        let mut s1 = DirectoryStateV1::default();
        s1.apply_delta(
            &params,
            &DirectoryDeltaV1 {
                listings: vec![l1.clone()],
                pings: vec![],
            },
        )
        .unwrap();

        let mut s2 = DirectoryStateV1::default();
        s2.apply_delta(
            &params,
            &DirectoryDeltaV1 {
                listings: vec![l2.clone()],
                pings: vec![],
            },
        )
        .unwrap();

        // Exactly one side has the winning sig_hash and produces a non-empty delta;
        // the losing side produces None (does not resend a losing/older listing).
        let d12 = s1.delta(&s2.summarize());
        let d21 = s2.delta(&s1.summarize());
        assert!(
            d12.is_some() ^ d21.is_some(),
            "exactly the winning peer should emit a delta"
        );
        if let Some(d) = d12 {
            s2.apply_delta(&params, &d).unwrap();
        }
        if let Some(d) = d21 {
            s1.apply_delta(&params, &d).unwrap();
        }
        assert_eq!(s1, s2);
        assert!(s1.delta(&s2.summarize()).is_none());
        assert!(s2.delta(&s1.summarize()).is_none());

        // Now advance s2 to generation=2 and verify s1 (strictly older gen=1) emits NO listing delta.
        let l_gen2 = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "Updated Gen 2".into(),
            "Desc 3".into(),
            "en".into(),
            ts,
            ts + 1_000,
            2,
            false,
        )
        .unwrap();
        s2.apply_delta(
            &params,
            &DirectoryDeltaV1 {
                listings: vec![l_gen2],
                pings: vec![],
            },
        )
        .unwrap();
        assert!(
            s1.delta(&s2.summarize()).is_none(),
            "older listing must not be resent when summary already has newer generation"
        );
        let upgrade = s2
            .delta(&s1.summarize())
            .expect("newer generation must emit delta");
        s1.apply_delta(&params, &upgrade).unwrap();
        assert_eq!(s1, s2);
    }

    #[test]
    fn weights_and_variable_pow_work() {
        assert_eq!(pow_weight(16), 1);
        assert_eq!(pow_weight(18), 2);
        assert_eq!(pow_weight(20), 4);
        assert_eq!(pow_weight(22), 8);
        assert_eq!(pow_weight(24), 16);
        assert_eq!(pow_weight(28), 16);
        assert_eq!(ghostkey_weight(5), 5);
        assert_eq!(ghostkey_weight(250), 100);
        assert_eq!(combined_weight(20, Some(5)), 9);
        assert_eq!(combined_weight(18, None), 2);

        let params = DirectoryParametersV1::default();
        let owner = owner_from_seed(90);
        let ts = 1_750_000_000_000i64;
        let listing = DirectoryListingV1::new_signed_with_options(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "High PoW Board".into(),
            "Strong listing".into(),
            "tech".into(),
            ts,
            ts,
            1,
            false,
            20,
            None,
            None,
        )
        .unwrap();
        assert!(listing.pow_bits(&params) >= 20);

        let author = [42u8; 32];
        let owner_id = board_owner_key_set_id(&owner.vks);
        let ping = DirectoryActivityPingV1::new_with_options(
            &params,
            owner_id,
            &author,
            ts,
            18,
            None,
            None,
        )
        .unwrap();
        assert!(ping.pow_bits(&params) >= 18);
    }

    #[test]
    fn ghostkey_proof_verifies_and_caps_listings_and_pings_deterministically() {
        use ed25519_dalek::{Signer, SigningKey};
        use ghostkey_lib::notary_certificate::NotaryCertificateV1;

        #[derive(Serialize)]
        struct TestScopedPayload {
            requestor: TestRequestor,
            #[serde(with = "serde_bytes")]
            payload: Vec<u8>,
        }
        #[derive(Serialize)]
        enum TestRequestor {
            WebApp(Vec<u8>),
        }

        let master_sk = SigningKey::from_bytes(&[1u8; 32]);
        let master_vk = master_sk.verifying_key();
        let info = r#"{"action":"freenet-donation","amount":5}"#.to_string();
        let (notary_cert, notary_rsa_sk) =
            NotaryCertificateV1::new(&master_sk, &info).expect("notary cert");
        let (gk_cert, gk_sk) = GhostkeyCertificateV1::new(&notary_cert, &notary_rsa_sk);
        let cert_pem = gk_cert.to_armored_string().expect("armor cert");

        let make_proof = |expected_payload: Vec<u8>| -> DirectoryGhostKeyProofV1 {
            let mut scoped_payload = Vec::new();
            ciborium::ser::into_writer(
                &TestScopedPayload {
                    requestor: TestRequestor::WebApp(vec![9u8; 32]),
                    payload: expected_payload,
                },
                &mut scoped_payload,
            )
            .unwrap();
            let signature = gk_sk.sign(&scoped_payload);
            DirectoryGhostKeyProofV1 {
                scoped_payload,
                signature,
                certificate_pem: cert_pem.clone(),
            }
        };

        let params = DirectoryParametersV1::default();
        let owner = owner_from_seed(91);
        let owner_id = board_owner_key_set_id(&owner.vks);
        let ts = 1_750_000_000_000i64;
        let bind_msg = ghostkey_listing_bind_message(&params.namespace, &owner_id);
        let proof = make_proof(bind_msg.clone());
        let verified = proof
            .verify_for_payload_with_master_key(&bind_msg, &Some(master_vk))
            .expect("valid synthetic ghostkey");
        assert_eq!(verified.amount_usd, 5);
        assert_eq!(
            proof.unverified_fingerprint_and_usd(),
            Some((verified.fingerprint, 5))
        );

        // Replay against a different board must fail verification.
        let other_owner = owner_from_seed(92);
        let other_id = board_owner_key_set_id(&other_owner.vks);
        let wrong_bind = ghostkey_listing_bind_message(&params.namespace, &other_id);
        assert!(proof
            .verify_for_payload_with_master_key(&wrong_bind, &Some(master_vk))
            .is_err());

        // PEM extra padding outside markers and trailing CBOR bytes in scoped_payload must fail.
        let mut padded_pem = proof.clone();
        padded_pem.certificate_pem = format!("JUNK\n{}", padded_pem.certificate_pem);
        assert!(padded_pem
            .verify_for_payload_with_master_key(&bind_msg, &Some(master_vk))
            .is_err());
        let mut trailing_cbor = proof.clone();
        trailing_cbor.scoped_payload.push(0x00);
        trailing_cbor.signature = gk_sk.sign(&trailing_cbor.scoped_payload);
        assert!(trailing_cbor
            .verify_for_payload_with_master_key(&bind_msg, &Some(master_vk))
            .is_err());

        // Test on-chain MAX_LISTINGS_PER_GHOSTKEY_ONCHAIN (10) cap + CRDT idempotence.
        let mut state = DirectoryStateV1::default();
        for i in 0..(MAX_LISTINGS_PER_GHOSTKEY_ONCHAIN + 3) {
            let o = owner_from_seed(100 + i as u8);
            let oid = board_owner_key_set_id(&o.vks);
            let o_proof = make_proof(ghostkey_listing_bind_message(&params.namespace, &oid));
            let mut l = DirectoryListingV1::new_signed(
                &params,
                o.vks.clone(),
                &o.hybrid_sk,
                format!("GK Forum {i}"),
                String::new(),
                String::new(),
                ts + (i as i64) * 1_000,
                ts + (i as i64) * 1_000,
                1,
                false,
            )
            .unwrap();
            l.ghostkey_proof = Some(o_proof);
            state.entries.push(DirectoryBoardEntryV1 {
                listing: l,
                recent_pings: Vec::new(),
            });
        }
        state.compact();
        assert_eq!(state.entries.len(), MAX_LISTINGS_PER_GHOSTKEY_ONCHAIN);
        let once = state.clone();
        state.compact();
        assert_eq!(state, once, "compact must be idempotent");

        // Test MAX_GHOSTKEY_PINGS_PER_BOARD (12) cap preserves all pings while stripping excess certs.
        let mut ping_state = DirectoryStateV1::default();
        let base_listing = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "Ping Cap Forum".into(),
            String::new(),
            String::new(),
            ts,
            ts,
            1,
            false,
        )
        .unwrap();
        let mut pings = Vec::new();
        for i in 0..(MAX_GHOSTKEY_PINGS_PER_BOARD + 5) {
            let author = [i as u8 + 1; 32];
            let p_ts = ts + (i as i64) * 10_000;
            let day = utc_day_from_ms(p_ts).unwrap();
            let tag = derive_daily_author_tag(&owner_id, &author, day);
            let mut ping = DirectoryActivityPingV1::mine(&params, owner_id, &author, p_ts).unwrap();
            let p_proof = make_proof(ghostkey_ping_bind_message(
                &params.namespace,
                &owner_id,
                day,
                &tag,
                ping.timestamp_ms,
                ping.pow_nonce,
            ));
            ping.ghostkey_proof = Some(p_proof);
            ping.verify_with_master_key(&params, &Some(master_vk))
                .expect("ping with bound timestamp_ms and pow_nonce must verify");
            if i == 0 {
                // Replaying the same GhostKey proof with a modified timestamp_ms must fail.
                let mut replayed = ping.clone();
                replayed.timestamp_ms += 1;
                assert!(replayed
                    .verify_with_master_key(&params, &Some(master_vk))
                    .is_err());
            }
            pings.push(ping);
        }
        ping_state.entries.push(DirectoryBoardEntryV1 {
            listing: base_listing,
            recent_pings: pings,
        });
        ping_state.compact();
        assert_eq!(
            ping_state.entries[0].recent_pings.len(),
            MAX_GHOSTKEY_PINGS_PER_BOARD + 5
        );
        let kept_gk = ping_state.entries[0]
            .recent_pings
            .iter()
            .filter(|p| p.ghostkey_proof.is_some())
            .count();
        assert_eq!(kept_gk, MAX_GHOSTKEY_PINGS_PER_BOARD);
    }

    #[test]
    fn year_3000_and_three_year_future_pings_cannot_wipe_board_activity() {
        let params = DirectoryParametersV1::default();
        let honest = owner_from_seed(140);
        let u1 = author_id_from_seed(141);
        let u2 = author_id_from_seed(142);
        let u3 = author_id_from_seed(143);
        let attacker = author_id_from_seed(144);

        let base_day = 20_000i64;
        let base_ms = base_day * MS_PER_DAY;
        let listing = DirectoryListingV1::new_signed(
            &params,
            honest.vks.clone(),
            &honest.hybrid_sk,
            "Honest Community".into(),
            "Active board".into(),
            "tech".into(),
            base_ms,
            base_ms,
            1,
            false,
        )
        .unwrap();

        let honest_pings = vec![
            DirectoryActivityPingV1::mine(&params, listing.board_owner, &u1, base_ms + 1_000)
                .unwrap(),
            DirectoryActivityPingV1::mine(
                &params,
                listing.board_owner,
                &u2,
                base_ms + MS_PER_DAY + 1_000,
            )
            .unwrap(),
            DirectoryActivityPingV1::mine(
                &params,
                listing.board_owner,
                &u3,
                base_ms + 2 * MS_PER_DAY + 1_000,
            )
            .unwrap(),
        ];

        // 1. Year-3000 ping targeting the honest listing is dropped during compact/apply_delta
        //    and explicitly rejected by verify().
        let y3k_ping = DirectoryActivityPingV1::mine(
            &params,
            listing.board_owner,
            &attacker,
            MAX_TIMESTAMP_MS,
        )
        .unwrap();

        let mut direct_bad = DirectoryStateV1 {
            entries: vec![DirectoryBoardEntryV1 {
                listing: listing.clone(),
                recent_pings: vec![y3k_ping.clone()],
            }],
            delisted: Vec::new(),
        };
        assert!(
            direct_bad.verify(&params).is_err(),
            "verify() must reject a Year-3000 ping ahead of listing.updated_at"
        );
        direct_bad.compact_with_params(Some(&params));
        assert!(
            direct_bad.entries[0].recent_pings.is_empty(),
            "compact must drop Year-3000 ping targeting honest listing"
        );

        let mut state = DirectoryStateV1::default();
        state
            .apply_delta(
                &params,
                &DirectoryDeltaV1 {
                    listings: vec![listing.clone()],
                    pings: [honest_pings.clone(), vec![y3k_ping]].concat(),
                },
            )
            .unwrap();
        state.verify(&params).unwrap();
        assert_eq!(state.entries[0].recent_pings.len(), 3);
        assert_eq!(state.entries[0].own_score_30d(), 3);
        assert_eq!(state.entries[0].active_days(), 3);

        // 2. A +3-year ping (within MAX_PING_AHEAD_OF_LISTING_DAYS) MUST NOT wipe older pings
        //    or zero out the board's honest 30-day window / active_days.
        let plus_3y_ms = base_ms + (365 * 3) * MS_PER_DAY;
        let plus_3y_ping =
            DirectoryActivityPingV1::mine(&params, listing.board_owner, &attacker, plus_3y_ms)
                .unwrap();
        state
            .apply_delta(
                &params,
                &DirectoryDeltaV1 {
                    listings: Vec::new(),
                    pings: vec![plus_3y_ping],
                },
            )
            .unwrap();
        state.verify(&params).unwrap();
        assert_eq!(
            state.entries[0].recent_pings.len(),
            4,
            "honest pings must remain retained alongside a single +3y outlier ping"
        );
        assert_eq!(
            state.entries[0].own_score_30d(),
            3,
            "best 30d window must reflect the 3 honest pings, not the single +3y outlier"
        );
        assert_eq!(state.entries[0].active_days(), 3);
    }

    #[test]
    fn delist_tombstone_requires_pow_and_higher_pow_evicts_year_3000_squatters() {
        let params = DirectoryParametersV1::default();
        let owner = owner_from_seed(150);
        let ts = 20_000 * MS_PER_DAY;

        let valid_delist = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            String::new(),
            String::new(),
            String::new(),
            ts,
            ts + 1_000,
            2,
            true,
        )
        .expect("delist with mined PoW succeeds");
        assert!(valid_delist.pow_bits(&params) >= LISTING_POW_BITS);
        valid_delist.verify(&params).expect("valid delist verifies");

        // Zero-PoW delist tombstone (even with valid owner signature over pow_nonce=0) must fail.
        let mut zero_pow_nonce = 0u64;
        while leading_zero_bits(&listing_pow_hash(
            &params.namespace,
            &valid_delist.board_owner,
            2,
            MAX_TIMESTAMP_MS,
            true,
            zero_pow_nonce,
        )) >= LISTING_POW_BITS
        {
            zero_pow_nonce += 1;
        }
        let payload = listing_sig_bytes(
            &params.namespace,
            &valid_delist.board_owner,
            "",
            "",
            "",
            ts,
            MAX_TIMESTAMP_MS,
            2,
            true,
            zero_pow_nonce,
            None,
        );
        let zero_pow_sig = owner.hybrid_sk.sign(LISTING_SIG_DOMAIN, &payload).unwrap();
        let zero_pow_tomb = DirectoryListingV1 {
            board_owner: valid_delist.board_owner,
            board_owner_keys: owner.vks.clone(),
            name: String::new(),
            description: String::new(),
            tag: String::new(),
            first_listed_at: ts,
            updated_at: MAX_TIMESTAMP_MS,
            generation: 2,
            delisted: true,
            pow_nonce: zero_pow_nonce,
            ghostkey_proof: None,
            signature: zero_pow_sig,
        };
        assert!(
            zero_pow_tomb.verify(&params).is_err(),
            "zero-PoW Year-3000 delist tombstone must be rejected"
        );

        // Higher-PoW delist tombstone beats low-PoW Year-3000 squatters at MAX_DELISTED_TOMBSTONES.
        let (dummy_vks, dummy_sig) = dummy_keys_and_sig();
        let mut state = DirectoryStateV1::default();
        for i in 0..MAX_DELISTED_TOMBSTONES {
            let sq_owner = synthetic_owner_id(2000 + i as u16);
            // Pick a nonce with < 18 leading zero bits (synthetic squatter with low PoW).
            let mut low_nonce = 0u64;
            while leading_zero_bits(&listing_pow_hash(
                &params.namespace,
                &sq_owner,
                1,
                MAX_TIMESTAMP_MS,
                true,
                low_nonce,
            )) >= LISTING_POW_BITS
            {
                low_nonce += 1;
            }
            state.delisted.push(DirectoryListingV1 {
                board_owner: sq_owner,
                board_owner_keys: dummy_vks.clone(),
                name: String::new(),
                description: String::new(),
                tag: String::new(),
                first_listed_at: MAX_TIMESTAMP_MS,
                updated_at: MAX_TIMESTAMP_MS,
                generation: 1,
                delisted: true,
                pow_nonce: low_nonce,
                ghostkey_proof: None,
                signature: dummy_sig.clone(),
            });
        }
        state.delisted.push(valid_delist.clone());
        state.compact_with_params(Some(&params));
        assert_eq!(state.delisted.len(), MAX_DELISTED_TOMBSTONES);
        assert!(
            state
                .delisted
                .iter()
                .any(|t| t.board_owner == valid_delist.board_owner),
            "higher-PoW tombstone must evict a lower-PoW Year-3000 squatter"
        );
    }

    #[test]
    fn listing_signature_binds_pow_nonce() {
        let params = DirectoryParametersV1::default();
        let owner = owner_from_seed(160);
        let ts = 21_000 * MS_PER_DAY;
        let listing = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "PoW Bound Board".into(),
            "Desc".into(),
            "tech".into(),
            ts,
            ts,
            1,
            false,
        )
        .unwrap();
        listing.verify(&params).expect("original listing verifies");

        // Find a DIFFERENT valid PoW nonce for the same listing metadata.
        let (alt_nonce, _) = DirectoryListingV1::grind_pow_chunk(
            &params.namespace,
            &listing.board_owner,
            listing.generation,
            listing.updated_at,
            listing.delisted,
            LISTING_POW_BITS,
            listing.pow_nonce.wrapping_add(1),
            10_000_000,
        )
        .expect("find alternate valid PoW nonce");
        assert_ne!(alt_nonce, listing.pow_nonce);

        let mut swapped = listing.clone();
        swapped.pow_nonce = alt_nonce;
        assert!(
            swapped.verify(&params).is_err(),
            "swapping pow_nonce without re-signing must fail verification"
        );
    }

    #[test]
    fn ping_dedup_and_digest_are_commutative_across_distinct_ghostkey_proofs() {
        let params = DirectoryParametersV1::default();
        let owner = owner_from_seed(170);
        let author = author_id_from_seed(171);
        let ts = 22_000 * MS_PER_DAY;

        let listing = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "Commutative Ping Board".into(),
            String::new(),
            String::new(),
            ts,
            ts,
            1,
            false,
        )
        .unwrap();
        let base_ping =
            DirectoryActivityPingV1::mine(&params, listing.board_owner, &author, ts + 5_000)
                .unwrap();

        let proof_a = DirectoryGhostKeyProofV1 {
            scoped_payload: vec![1u8; 8],
            signature: Ed25519Signature::from_bytes(&[0x11u8; 64]),
            certificate_pem: "cert-a".to_string(),
        };
        let proof_b = DirectoryGhostKeyProofV1 {
            scoped_payload: vec![2u8; 8],
            signature: Ed25519Signature::from_bytes(&[0x22u8; 64]),
            certificate_pem: "cert-b".to_string(),
        };

        let mut ping_a = base_ping.clone();
        ping_a.ghostkey_proof = Some(proof_a);
        let mut ping_b = base_ping;
        ping_b.ghostkey_proof = Some(proof_b);

        assert_ne!(
            ping_digest(&ping_a),
            ping_digest(&ping_b),
            "ping_digest must distinguish distinct ghostkey_proof payloads"
        );

        let mut ab = DirectoryStateV1 {
            entries: vec![DirectoryBoardEntryV1 {
                listing: listing.clone(),
                recent_pings: vec![ping_a.clone(), ping_b.clone()],
            }],
            delisted: Vec::new(),
        };
        ab.compact_with_params(Some(&params));

        let mut ba = DirectoryStateV1 {
            entries: vec![DirectoryBoardEntryV1 {
                listing,
                recent_pings: vec![ping_b, ping_a],
            }],
            delisted: Vec::new(),
        };
        ba.compact_with_params(Some(&params));

        assert_eq!(
            ab, ba,
            "ping deduplication with distinct ghostkey proofs must be commutative"
        );
    }

    #[test]
    fn worst_case_directory_state_compacts_under_two_mib_and_is_idempotent() {
        let params = DirectoryParametersV1::default();
        let (dummy_vks, dummy_sig) = dummy_keys_and_sig();
        let base_ts = 25_000 * MS_PER_DAY;
        let big_cert = "A".repeat(MAX_GHOSTKEY_CERT_BYTES);
        let big_scoped = vec![0x42u8; MAX_GHOSTKEY_SCOPED_PAYLOAD_BYTES];

        let mut state = DirectoryStateV1::default();
        for i in 0..MAX_DIRECTORY_BOARDS {
            let owner = synthetic_owner_id(3000 + i as u16);
            let listing_proof = DirectoryGhostKeyProofV1 {
                scoped_payload: big_scoped.clone(),
                signature: Ed25519Signature::from_bytes(&[(i as u8); 64]),
                certificate_pem: big_cert.clone(),
            };
            let listing = DirectoryListingV1 {
                board_owner: owner,
                board_owner_keys: dummy_vks.clone(),
                name: "N".repeat(MAX_BOARD_NAME_BYTES),
                description: "D".repeat(MAX_DESCRIPTION_BYTES),
                tag: "t".repeat(MAX_TAG_BYTES),
                first_listed_at: base_ts,
                updated_at: base_ts + (i as i64) * 1_000,
                generation: 1,
                delisted: false,
                pow_nonce: i as u64,
                ghostkey_proof: Some(listing_proof),
                signature: dummy_sig.clone(),
            };
            let mut pings = Vec::with_capacity(MAX_PINGS_PER_BOARD);
            for p in 0..MAX_PINGS_PER_BOARD {
                let p_ts = base_ts + (p as i64) * MS_PER_DAY;
                let day = utc_day_from_ms(p_ts).unwrap();
                let mut author_tag = [0u8; 16];
                author_tag[0] = i as u8;
                author_tag[1] = p as u8;
                let gk = if p < MAX_GHOSTKEY_PINGS_PER_BOARD {
                    Some(DirectoryGhostKeyProofV1 {
                        scoped_payload: big_scoped.clone(),
                        signature: Ed25519Signature::from_bytes(&[(p as u8); 64]),
                        certificate_pem: big_cert.clone(),
                    })
                } else {
                    None
                };
                pings.push(DirectoryActivityPingV1 {
                    board_owner: owner,
                    day,
                    author_tag,
                    timestamp_ms: p_ts,
                    pow_nonce: p as u64,
                    ghostkey_proof: gk,
                });
            }
            state.entries.push(DirectoryBoardEntryV1 {
                listing,
                recent_pings: pings,
            });
        }
        for i in 0..MAX_DELISTED_TOMBSTONES {
            let owner = synthetic_owner_id(4000 + i as u16);
            state.delisted.push(DirectoryListingV1 {
                board_owner: owner,
                board_owner_keys: dummy_vks.clone(),
                name: String::new(),
                description: String::new(),
                tag: String::new(),
                first_listed_at: base_ts,
                updated_at: base_ts + (i as i64) * 1_000,
                generation: 1,
                delisted: true,
                pow_nonce: i as u64,
                ghostkey_proof: None,
                signature: dummy_sig.clone(),
            });
        }

        let before_len = cbor_encoded_len(&state);
        assert!(
            before_len > MAX_DIRECTORY_STATE_BYTES,
            "uncompacted worst-case state ({before_len} bytes) should exceed 2 MiB"
        );

        state.compact_with_params(Some(&params));
        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&state, &mut encoded).expect("cbor encode");
        assert!(
            encoded.len() <= MAX_DIRECTORY_STATE_BYTES,
            "compacted worst-case state ({} bytes) must fit within MAX_DIRECTORY_STATE_BYTES ({MAX_DIRECTORY_STATE_BYTES})",
            encoded.len()
        );
        assert!(!state.entries.is_empty());

        // Fixpoint / idempotence: compacting again leaves state byte-for-byte identical.
        let once = state.clone();
        state.compact_with_params(Some(&params));
        assert_eq!(state, once, "byte-budget compaction must be an exact fixpoint");
    }

    #[test]
    fn ping_compaction_is_associative_across_ghostkey_stripping_and_truncation() {
        let params = DirectoryParametersV1::default();
        let (dummy_vks, dummy_sig) = dummy_keys_and_sig();
        let owner = synthetic_owner_id(5001);
        let base_ts = 26_000 * MS_PER_DAY;
        let listing = DirectoryListingV1 {
            board_owner: owner,
            board_owner_keys: dummy_vks,
            name: "Associativity Board".into(),
            description: String::new(),
            tag: String::new(),
            first_listed_at: base_ts,
            updated_at: base_ts,
            generation: 1,
            delisted: false,
            pow_nonce: 0,
            ghostkey_proof: None,
            signature: dummy_sig,
        };

        // S1: 15 GhostKey pings on day +1 (exceeds MAX_GHOSTKEY_PINGS_PER_BOARD = 12).
        let mut s1_pings = Vec::new();
        for i in 0..(MAX_GHOSTKEY_PINGS_PER_BOARD + 3) {
            let p_ts = base_ts + MS_PER_DAY + (i as i64) * 1_000;
            let day = utc_day_from_ms(p_ts).unwrap();
            let mut author_tag = [0u8; 16];
            author_tag[0] = 1;
            author_tag[1] = i as u8;
            s1_pings.push(DirectoryActivityPingV1 {
                board_owner: owner,
                day,
                author_tag,
                timestamp_ms: p_ts,
                pow_nonce: i as u64,
                ghostkey_proof: Some(DirectoryGhostKeyProofV1 {
                    scoped_payload: vec![i as u8; 16],
                    signature: Ed25519Signature::from_bytes(&[i as u8; 64]),
                    certificate_pem: format!("cert-{i}"),
                }),
            });
        }

        // S2: 60 non-GhostKey pings on day +20 (newer & higher day than S1).
        let mut s2_pings = Vec::new();
        for i in 0..60 {
            let p_ts = base_ts + 20 * MS_PER_DAY + (i as i64) * 1_000;
            let day = utc_day_from_ms(p_ts).unwrap();
            let mut author_tag = [0u8; 16];
            author_tag[0] = 2;
            author_tag[1] = i as u8;
            s2_pings.push(DirectoryActivityPingV1 {
                board_owner: owner,
                day,
                author_tag,
                timestamp_ms: p_ts,
                pow_nonce: i as u64,
                ghostkey_proof: None,
            });
        }

        // Direct: compact(S1 ∪ S2)
        let mut direct = DirectoryStateV1 {
            entries: vec![DirectoryBoardEntryV1 {
                listing: listing.clone(),
                recent_pings: [s1_pings.clone(), s2_pings.clone()].concat(),
            }],
            delisted: Vec::new(),
        };
        direct.compact_with_params(Some(&params));

        // Left-nested: compact(compact(S1) ∪ S2)
        let mut left = DirectoryStateV1 {
            entries: vec![DirectoryBoardEntryV1 {
                listing: listing.clone(),
                recent_pings: s1_pings.clone(),
            }],
            delisted: Vec::new(),
        };
        left.compact_with_params(Some(&params));
        left.entries[0].recent_pings.extend(s2_pings.clone());
        left.compact_with_params(Some(&params));

        // Right-nested: compact(S1 ∪ compact(S2))
        let mut right = DirectoryStateV1 {
            entries: vec![DirectoryBoardEntryV1 {
                listing,
                recent_pings: s2_pings,
            }],
            delisted: Vec::new(),
        };
        right.compact_with_params(Some(&params));
        right.entries[0].recent_pings.extend(s1_pings);
        right.compact_with_params(Some(&params));

        assert_eq!(
            left, direct,
            "compact(compact(S1) ∪ S2) must equal compact(S1 ∪ S2)"
        );
        assert_eq!(
            right, direct,
            "compact(S1 ∪ compact(S2)) must equal compact(S1 ∪ S2)"
        );
        assert_eq!(direct.entries[0].recent_pings.len(), MAX_PINGS_PER_BOARD);
        assert_eq!(
            direct.entries[0]
                .recent_pings
                .iter()
                .filter(|p| p.ghostkey_proof.is_some())
                .count(),
            MAX_GHOSTKEY_PINGS_PER_BOARD
        );
    }

    #[test]
    fn direct_delisted_listing_after_active_in_entries_reconciles_commutatively() {
        let params = DirectoryParametersV1::default();
        let (dummy_vks, dummy_sig) = dummy_keys_and_sig();
        let owner = synthetic_owner_id(5002);
        let ts = 27_000 * MS_PER_DAY;

        let make = |generation: u64, delisted: bool| DirectoryBoardEntryV1 {
            listing: DirectoryListingV1 {
                board_owner: owner,
                board_owner_keys: dummy_vks.clone(),
                name: if delisted { String::new() } else { "Board".into() },
                description: String::new(),
                tag: String::new(),
                first_listed_at: ts,
                updated_at: ts + (generation as i64) * 1_000,
                generation,
                delisted,
                pow_nonce: generation,
                ghostkey_proof: None,
                signature: dummy_sig.clone(),
            },
            recent_pings: Vec::new(),
        };

        // Case 1: newer delisted arrives AFTER active in `entries`.
        let mut active_then_delist = DirectoryStateV1 {
            entries: vec![make(1, false), make(2, true)],
            delisted: Vec::new(),
        };
        active_then_delist.compact_with_params(Some(&params));
        let mut delist_then_active = DirectoryStateV1 {
            entries: vec![make(2, true), make(1, false)],
            delisted: Vec::new(),
        };
        delist_then_active.compact_with_params(Some(&params));
        assert_eq!(active_then_delist, delist_then_active);
        assert!(active_then_delist.entries.is_empty());
        assert_eq!(active_then_delist.delisted.len(), 1);
        assert_eq!(active_then_delist.delisted[0].generation, 2);

        // Case 2: older delisted arrives AFTER newer active in `entries`.
        let mut newer_active_then_old_delist = DirectoryStateV1 {
            entries: vec![make(3, false), make(2, true)],
            delisted: Vec::new(),
        };
        newer_active_then_old_delist.compact_with_params(Some(&params));
        let mut old_delist_then_newer_active = DirectoryStateV1 {
            entries: vec![make(2, true), make(3, false)],
            delisted: Vec::new(),
        };
        old_delist_then_newer_active.compact_with_params(Some(&params));
        assert_eq!(newer_active_then_old_delist, old_delist_then_newer_active);
        assert_eq!(newer_active_then_old_delist.entries.len(), 1);
        assert_eq!(newer_active_then_old_delist.entries[0].listing.generation, 3);
        assert!(newer_active_then_old_delist.delisted.is_empty());

        // Case 3: relisted active (gen 3) + older active with ping (gen 1) alongside
        // an intermediate delist tombstone (gen 2) must retain the ping identically
        // regardless of entry order.
        let sample_ping = DirectoryActivityPingV1 {
            board_owner: owner,
            day: 500,
            author_tag: [7u8; 16],
            timestamp_ms: ts + 5_000,
            pow_nonce: 42,
            ghostkey_proof: None,
        };
        let mut old_active_with_ping = make(1, false);
        old_active_with_ping.recent_pings.push(sample_ping.clone());
        let relisted = make(3, false);
        let tombstone = make(2, true).listing;

        let mut order_a = DirectoryStateV1 {
            entries: vec![relisted.clone(), old_active_with_ping.clone()],
            delisted: vec![tombstone.clone()],
        };
        order_a.compact_with_params(Some(&params));

        let mut order_b = DirectoryStateV1 {
            entries: vec![old_active_with_ping, relisted],
            delisted: vec![tombstone],
        };
        order_b.compact_with_params(Some(&params));

        assert_eq!(
            order_a, order_b,
            "delist-and-relist compaction must be strictly order-independent"
        );
        assert_eq!(order_a.entries.len(), 1);
        assert_eq!(order_a.entries[0].listing.generation, 3);
        assert_eq!(order_a.entries[0].recent_pings.len(), 1);
        assert!(order_a.delisted.is_empty());
    }

    #[test]
    fn audit_5b_owner_keys_pow_dedup_window_activity_and_summary_horizons() {
        let params = DirectoryParametersV1::default();
        let base_ts = 28_000 * MS_PER_DAY;

        // 1. Unknown/extra algorithm in board_owner_keys is rejected (#30),
        //    and invalid fields fail before mining PoW (#82).
        let owner = owner_from_seed(180);
        let ed_only = SigningKeySet::from_seed(&owner.seed, &[AlgId::ED25519])
            .expect("ed only")
            .verifying_keys();
        assert!(validate_owner_keys(&ed_only).is_err());
        assert!(DirectoryListingV1::new_signed(
            &params,
            ed_only,
            &owner.hybrid_sk,
            "Invalid Key".into(),
            String::new(),
            String::new(),
            base_ts,
            base_ts,
            1,
            false,
        )
        .is_err());
        // Generation 0 fails immediately before PoW mining.
        assert!(DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "Bad Gen".into(),
            String::new(),
            String::new(),
            base_ts,
            base_ts,
            0,
            false,
        )
        .is_err());

        // 2. Higher-PoW ping beats lower-PoW ping for same (day, author_tag) even with earlier ts (#35).
        let listing = DirectoryListingV1::new_signed(
            &params,
            owner.vks.clone(),
            &owner.hybrid_sk,
            "PoW Dedup Board".into(),
            String::new(),
            String::new(),
            base_ts,
            base_ts,
            1,
            false,
        )
        .unwrap();
        let author = author_id_from_seed(181);
        let low_pow = DirectoryActivityPingV1::new_with_options(
            &params,
            listing.board_owner,
            &author,
            base_ts + 50_000,
            PING_POW_BITS,
            None,
            None,
        )
        .unwrap();
        let high_pow = DirectoryActivityPingV1::new_with_options(
            &params,
            listing.board_owner,
            &author,
            base_ts + 1_000,
            low_pow.pow_bits(&params).saturating_add(1).min(MAX_PING_POW_BITS),
            None,
            None,
        )
        .unwrap();
        assert!(high_pow.pow_bits(&params) > low_pow.pow_bits(&params));

        let mut dedup_state = DirectoryStateV1 {
            entries: vec![DirectoryBoardEntryV1 {
                listing: listing.clone(),
                recent_pings: vec![low_pow, high_pow.clone()],
            }],
            delisted: Vec::new(),
        };
        dedup_state.compact_with_params(Some(&params));
        assert_eq!(dedup_state.entries[0].recent_pings.len(), 1);
        assert_eq!(dedup_state.entries[0].recent_pings[0].pow_nonce, high_pow.pow_nonce);

        // 3. last_activity_at() ignores an isolated +3-year outlier ping outside best_30d_window_end (#36).
        let u2 = author_id_from_seed(182);
        let u3 = author_id_from_seed(183);
        let p_day1 =
            DirectoryActivityPingV1::mine(&params, listing.board_owner, &u2, base_ts + MS_PER_DAY)
                .unwrap();
        let p_day2 = DirectoryActivityPingV1::mine(
            &params,
            listing.board_owner,
            &u3,
            base_ts + 2 * MS_PER_DAY + 500,
        )
        .unwrap();
        let p_outlier = DirectoryActivityPingV1::mine(
            &params,
            listing.board_owner,
            &u2,
            base_ts + (365 * 3) * MS_PER_DAY,
        )
        .unwrap();
        let mut window_state = DirectoryStateV1 {
            entries: vec![DirectoryBoardEntryV1 {
                listing,
                recent_pings: vec![high_pow, p_day1, p_day2, p_outlier],
            }],
            delisted: Vec::new(),
        };
        window_state.compact_with_params(Some(&params));
        assert_eq!(
            window_state.entries[0].last_activity_at(),
            base_ts + 2 * MS_PER_DAY + 500
        );

        // 4. DirectorySummaryV1 eviction horizons prevent resending below-floor boards at 100-board capacity (#39).
        let (dummy_vks, dummy_sig) = dummy_keys_and_sig();
        let mut full = DirectoryStateV1::default();
        for i in 0..MAX_DIRECTORY_BOARDS {
            let oid = synthetic_owner_id(6000 + i as u16);
            let mut pings = Vec::new();
            for d in 0..3u32 {
                let mut tag = [0u8; 16];
                tag[0] = i as u8;
                tag[1] = d as u8;
                pings.push(DirectoryActivityPingV1 {
                    board_owner: oid,
                    day: 28_000 + d,
                    author_tag: tag,
                    timestamp_ms: (28_000 + d as i64) * MS_PER_DAY + 1_000,
                    pow_nonce: 0,
                    ghostkey_proof: None,
                });
            }
            full.entries.push(DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: oid,
                    board_owner_keys: dummy_vks.clone(),
                    name: format!("Full {i}"),
                    description: String::new(),
                    tag: String::new(),
                    first_listed_at: base_ts,
                    updated_at: base_ts + (i as i64) * 1_000,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    ghostkey_proof: None,
                    signature: dummy_sig.clone(),
                },
                recent_pings: pings,
            });
        }
        full.compact_with_params(Some(&params));
        assert_eq!(full.entries.len(), MAX_DIRECTORY_BOARDS);
        let full_summary = full.summarize_with_params(&params);
        assert!(full_summary.top_30d_floor.is_some());
        assert!(full_summary.active_now_floor.is_some());

        // A cold peer holding a 0-ping older board below BOTH floors must emit None delta toward `full_summary`.
        let cold_owner = synthetic_owner_id(7000);
        let cold_state = DirectoryStateV1 {
            entries: vec![DirectoryBoardEntryV1 {
                listing: DirectoryListingV1 {
                    board_owner: cold_owner,
                    board_owner_keys: dummy_vks,
                    name: "Cold Evicted Board".into(),
                    description: String::new(),
                    tag: String::new(),
                    first_listed_at: base_ts - 50 * MS_PER_DAY,
                    updated_at: base_ts - 50 * MS_PER_DAY,
                    generation: 1,
                    delisted: false,
                    pow_nonce: 0,
                    ghostkey_proof: None,
                    signature: dummy_sig,
                },
                recent_pings: Vec::new(),
            }],
            delisted: Vec::new(),
        };
        assert!(
            cold_state
                .delta_with_params(&params, &full_summary)
                .is_none(),
            "board below both top_30d_floor and active_now_floor must not spin anti-entropy"
        );
    }
}
