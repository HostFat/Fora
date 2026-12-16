//! Deterministic CRDT types and validation for Fora's isolated Imageboard
//! contract (`fora-imageboard-contract`).
//!
//! One compact WASM handles three parameter-typed roles:
//! 1. `BetaDirectory` — decentralized Beta listing of imageboards (discoverable
//!    across peers without modifying `fora-directory-contract`).
//! 2. `Board` — a single owner-run imageboard section (`/tech/`, `/random/`, …)
//!    with stateless anonymous threads, deterministic `max_threads` rotation,
//!    **Presidio Epochs** (`presidio_epoch`, auto-quarantine threshold, hard
//!    activity-budget media freeze), delegated **Safety Mods** (`1-of-N` or
//!    `2-of-N`), signed SHA-256 media blacklist, PoW anti-spam report queue,
//!    and immutable `fork_of` provenance.
//! 3. `Thread` — full thread replies (stateless per-thread ephemeral keys +
//!    BLAKE3 PoW, `sage`, `>>quote`, greentext, Media v2 refs, signed removals).

pub use fora_media_v2_core::{
    identity_key_set_id, MediaRefV2, OwnerDelegatorRole, SafetyModDelegationPayloadV1,
    SafetyModDelegationV1, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[cfg(test)]
std::thread_local! {
    static TEST_SIG_VERIFY_COUNT: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[inline]
fn record_sig_verify() {
    #[cfg(test)]
    TEST_SIG_VERIFY_COUNT.with(|c| c.set(c.get() + 1));
}

pub const PROTOCOL_VERSION: u16 = 1;
pub const IB_CONFIG_SIG_DOMAIN: &[u8] = b"fora-ib-v1-config";
pub const IB_PRESIDIO_SIG_DOMAIN: &[u8] = b"fora-ib-v1-presidio";
pub const IB_POST_SIG_DOMAIN: &[u8] = b"fora-ib-v1-post";
pub const IB_POST_POW_DOMAIN: &[u8] = b"fora-ib-v1-post-pow";
pub const IB_REPORT_POW_DOMAIN: &[u8] = b"fora-ib-v1-report-pow";
pub const IB_THREAD_MOD_SIG_DOMAIN: &[u8] = b"fora-ib-v1-thread-mod";
pub const IB_DIR_ENTRY_SIG_DOMAIN: &[u8] = b"fora-ib-v1-dir-entry";
pub const IB_DIR_POW_DOMAIN: &[u8] = b"fora-ib-v1-dir-pow";
pub const IB_DIR_DELIST_SIG_DOMAIN: &[u8] = b"fora-ib-v1-dir-delist";
pub const IB_THREAD_POW_SIG_DOMAIN: &[u8] = b"fora-ib-v2-thread-pow";
pub const IB_REPORT_RETRACT_DOMAIN: &[u8] = b"fora-ib-v2-report-retract";
pub const IB_POST_EDIT_SIG_DOMAIN: &[u8] = b"fora-ib-v3-post-edit";
pub const IB_AUTHOR_DELETE_SIG_DOMAIN: &[u8] = b"fora-ib-v4-author-delete";

/// Maximum window (5 minutes) during which an anonymous author may edit their
/// own post before any subsequent reply arrives.
pub const AUTHOR_EDIT_WINDOW_MS: u64 = 5 * 60 * 1000;
pub const MAX_BOARD_POST_EDITS: usize = 600;
pub const MAX_THREAD_POST_EDITS: usize = MAX_REPLIES_PER_THREAD + 1;
pub const MAX_BOARD_AUTHOR_DELETES: usize = 600;
pub const MAX_THREAD_AUTHOR_DELETES: usize = MAX_REPLIES_PER_THREAD + 1;

/// Default singleton salt for the Beta Imageboards directory.
pub const BETA_DIRECTORY_SALT: [u8; 16] = *b"fora-ib-beta-v01";

pub const MAX_IB_STATE_BYTES: usize = 900 * 1024;
pub const MAX_SLUG_LEN: usize = 24;
pub const MAX_TITLE_LEN: usize = 80;
pub const MAX_DESC_LEN: usize = 360;
pub const MAX_RULES_LEN: usize = 4 * 1024;
pub const MAX_SUBJECT_LEN: usize = 120;
pub const MAX_BODY_LEN: usize = 8 * 1024;
pub const MAX_TRIPCODE_LEN: usize = 24;
pub const MAX_REPORT_REASON_LEN: usize = 200;
pub const MAX_SAFETY_MODS: usize = 12;
pub const MAX_PINNED_THREADS: usize = 3;
pub const MAX_GRANDFATHERED_PREFIXES: usize = 1024;
pub const MAX_RETRACTED_REPORTS: usize = 100;
pub const MAX_THREADS_LIMIT: u16 = 300;
pub const MIN_THREADS_LIMIT: u16 = 10;
pub const MAX_BUMP_LIMIT: u16 = 500;
pub const MAX_PREVIEW_REPLIES: usize = 3;
pub const MAX_REPLIES_PER_THREAD: usize = 500;
pub const MAX_REPORTS: usize = 100;
pub const MAX_BLOCKED_MEDIA_HASHES: usize = 1024;
pub const MAX_REMOVED_IDS: usize = 2048;
pub const MAX_DIR_ENTRIES: usize = 200;
pub const REPORT_POW_BITS: u8 = 14;
pub const DIR_LISTING_POW_BITS: u8 = 14;
pub const MAX_POW_BITS: u8 = 24;

fn is_false(b: &bool) -> bool {
    !*b
}

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

/// 8-byte deterministic prefix of a 32-byte post/thread ID used for compact
/// PoW-epoch grandfathering sets (`~600 posts -> ~4.8 KB`).
pub fn post_id_prefix(id: &[u8; 32]) -> [u8; 8] {
    let mut out = [0u8; 8];
    out.copy_from_slice(&id[..8]);
    out
}

/// Deterministic commitment hash for anonymous report retraction (v2).
pub fn compute_retract_hash(secret: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(IB_REPORT_RETRACT_DOMAIN);
    h.update(secret);
    *h.finalize().as_bytes()
}

pub fn encode_cbor<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    ciborium::ser::into_writer(value, &mut buf).map_err(|e| e.to_string())?;
    Ok(buf)
}

pub fn leading_zero_bits(hash: &[u8; 32]) -> u8 {
    let mut bits = 0u8;
    for &b in hash {
        if b == 0 {
            bits = bits.saturating_add(8);
        } else {
            bits = bits.saturating_add(b.leading_zeros() as u8);
            break;
        }
    }
    bits
}

pub fn check_blake3_pow(domain: &[u8], challenge: &[u8], nonce: u64, required_bits: u8) -> bool {
    if required_bits == 0 {
        return true;
    }
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(challenge);
    hasher.update(&nonce.to_le_bytes());
    let hash: [u8; 32] = *hasher.finalize().as_bytes();
    leading_zero_bits(&hash) >= required_bits
}

pub fn mine_blake3_pow(domain: &[u8], challenge: &[u8], required_bits: u8) -> u64 {
    if required_bits == 0 {
        return 0;
    }
    let mut nonce = 0u64;
    loop {
        if check_blake3_pow(domain, challenge, nonce, required_bits) {
            return nonce;
        }
        nonce = nonce.wrapping_add(1);
    }
}

pub fn is_valid_slug(slug: &str) -> bool {
    !slug.is_empty()
        && slug.len() <= MAX_SLUG_LEN
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
}

/// Deterministic short per-thread colored ID (6 hex chars) derived from
/// `(thread_id, author_ephemeral_id)`. Unlinkable across threads because each
/// thread uses a fresh ephemeral keypair.
pub fn per_thread_author_tag(thread_id: &[u8; 32], author_ephemeral_id: &[u8; 32]) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"fora-ib-thread-id-tag");
    h.update(thread_id);
    h.update(author_ephemeral_id);
    let out = h.finalize();
    let b = out.as_bytes();
    format!("{:02x}{:02x}{:02x}", b[0], b[1], b[2])
}

/// Deterministic tripcode (`!xxxxxxxx`) derived client-side from a user secret.
pub fn derive_tripcode(secret: &str) -> String {
    let mut h = blake3::Hasher::new();
    h.update(b"fora-ib-tripcode-v1");
    h.update(secret.as_bytes());
    let b = h.finalize();
    let bytes = b.as_bytes();
    format!(
        "!{:02x}{:02x}{:02x}{:02x}",
        bytes[0], bytes[1], bytes[2], bytes[3]
    )
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImageboardParamsV1 {
    BetaDirectory {
        protocol_version: u16,
        salt: [u8; 16],
    },
    Board {
        protocol_version: u16,
        owner_founding: [u8; 32],
        salt: [u8; 16],
        #[serde(default, skip_serializing_if = "Option::is_none")]
        fork_of: Option<[u8; 32]>,
    },
    Thread {
        protocol_version: u16,
        board_instance: [u8; 32],
        owner_founding: [u8; 32],
        thread_id: [u8; 32],
    },
}

impl ImageboardParamsV1 {
    pub fn beta_directory() -> Self {
        Self::BetaDirectory {
            protocol_version: PROTOCOL_VERSION,
            salt: BETA_DIRECTORY_SALT,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        let ver = match self {
            Self::BetaDirectory {
                protocol_version, ..
            }
            | Self::Board {
                protocol_version, ..
            }
            | Self::Thread {
                protocol_version, ..
            } => *protocol_version,
        };
        if ver != PROTOCOL_VERSION {
            return Err(format!("unsupported imageboard protocol version {ver}"));
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum AnonymityMode {
    PureAnonymous,
    #[default]
    PerThreadId,
    OptionalTripcode,
}

/// 3-tier board content rating introduced in v2 (wire-compatible with v1 `nsfw: bool`).
/// `Unset` is omitted during CBOR serialization so v1 configs verify byte-identically.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub enum ContentRatingV2 {
    #[default]
    Unset,
    General,
    Spicy,
    Nsfw,
}

impl ContentRatingV2 {
    pub fn is_unset(&self) -> bool {
        matches!(self, Self::Unset)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BoardConfigV1 {
    pub slug: String,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub nsfw: bool,
    pub max_threads: u16,
    pub bump_limit: u16,
    #[serde(default, skip_serializing_if = "is_false")]
    pub require_media_for_thread: bool,
    #[serde(default)]
    pub anonymity_mode: AnonymityMode,
    pub pow_bits_reply: u8,
    pub pow_bits_thread: u8,
    pub pow_bits_media: u8,
    /// Media uploads in the current epoch above this count enter automatic visual quarantine.
    pub quarantine_after_media: u16,
    /// Hard contract cap: once `media_in_epoch >= freeze_after_media`, the contract rejects
    /// new media uploads until Owner or a Safety Mod advances `presidio_epoch`.
    pub freeze_after_media: u16,
    /// Client/Explore Canary window in days (e.g. 7 or 14 days).
    pub canary_window_days: u16,
    /// Quorum required for Safety Mods (`1` or `2`..=`5`).
    pub safety_mod_quorum: u8,
    /// Owner-signed Safety Mod delegations (also usable directly for Media v2 physical retirement!).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub safety_mods: Vec<SafetyModDelegationV1>,
    /// Set by the Owner when stepping down from an active board (4B anti-destruction):
    /// keeps all threads intact and signals to the community that a Fork is recommended.
    #[serde(default, skip_serializing_if = "is_false")]
    pub owner_stepped_down: bool,
    /// Cryptographic `board_scope_id` of the parent board when created via 1-Click Fork (5A),
    /// allowing inherited pre-fork threads & replies to remain verifiably authentic.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_origin_scope: Option<[u8; 32]>,
    // ---- v2 optional fields (omitted when default so v1 CBOR signatures remain byte-identical) ----
    /// Optional board rules (Markdown, up to `MAX_RULES_LEN`). Hidden in UI when empty.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub rules: String,
    /// Explicit 3-tier content rating (`General` / `Spicy` / `Nsfw`). When `Unset`, falls back to `nsfw`.
    #[serde(default, skip_serializing_if = "ContentRatingV2::is_unset")]
    pub content_rating: ContentRatingV2,
    /// Independent switch: allow optional `!tripcode` badges (overrides legacy `anonymity_mode` when `Some`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_tripcodes: Option<bool>,
    /// Independent switch: show per-thread colored anonymous IDs (overrides legacy `anonymity_mode` when `Some`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub per_thread_ids: Option<bool>,
    /// Owner-pinned sticky thread IDs (max `MAX_PINNED_THREADS` = 3, immune to `max_threads` rotation).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pinned_threads: Vec<[u8; 32]>,
    /// Monotonic PoW epoch incremented by the Owner when raising PoW / enabling Raid Mode.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub pow_epoch: u64,
    /// Random 128-bit challenge nonce active when `pow_epoch > 0` (prevents pre-mining & backdating).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_epoch_nonce: Option<[u8; 16]>,
    /// 8-byte prefixes of pre-existing posts grandfathered across an Owner PoW raise.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub grandfathered_post_prefixes: BTreeSet<[u8; 8]>,
}

impl BoardConfigV1 {
    pub fn effective_content_rating(&self) -> ContentRatingV2 {
        match self.content_rating {
            ContentRatingV2::Unset => {
                if self.nsfw {
                    ContentRatingV2::Nsfw
                } else {
                    ContentRatingV2::General
                }
            }
            explicit => explicit,
        }
    }

    pub fn effective_allow_tripcodes(&self) -> bool {
        self.allow_tripcodes
            .unwrap_or(self.anonymity_mode == AnonymityMode::OptionalTripcode)
    }

    pub fn effective_per_thread_ids(&self) -> bool {
        self.per_thread_ids
            .unwrap_or(self.anonymity_mode == AnonymityMode::PerThreadId)
    }

    pub fn validate(&self, owner_founding: &[u8; 32]) -> Result<(), String> {
        if !is_valid_slug(&self.slug) {
            return Err("invalid imageboard slug (use 1..24 lowercase a-z, 0-9, -, _)".to_string());
        }
        if self.title.trim().is_empty() || self.title.len() > MAX_TITLE_LEN {
            return Err("invalid imageboard title length".to_string());
        }
        if self.description.len() > MAX_DESC_LEN {
            return Err("imageboard description too long".to_string());
        }
        if self.rules.len() > MAX_RULES_LEN {
            return Err(format!("imageboard rules exceed {MAX_RULES_LEN} bytes"));
        }
        if self.max_threads < MIN_THREADS_LIMIT || self.max_threads > MAX_THREADS_LIMIT {
            return Err(format!(
                "max_threads must be in {MIN_THREADS_LIMIT}..={MAX_THREADS_LIMIT}"
            ));
        }
        if self.bump_limit < 20 || self.bump_limit > MAX_BUMP_LIMIT {
            return Err(format!("bump_limit must be in 20..={MAX_BUMP_LIMIT}"));
        }
        if self.pow_bits_reply > MAX_POW_BITS
            || self.pow_bits_thread > MAX_POW_BITS
            || self.pow_bits_media > MAX_POW_BITS
        {
            return Err("PoW difficulty exceeds max 24 bits".to_string());
        }
        if self.pow_epoch > 0 && self.pow_epoch_nonce.is_none() {
            return Err("pow_epoch > 0 requires pow_epoch_nonce".to_string());
        }
        if self.grandfathered_post_prefixes.len() > MAX_GRANDFATHERED_PREFIXES {
            return Err("too many grandfathered post prefixes".to_string());
        }
        if self.pinned_threads.len() > MAX_PINNED_THREADS {
            return Err(format!(
                "pinned_threads exceeds maximum of {MAX_PINNED_THREADS}"
            ));
        }
        {
            let mut seen_pins = BTreeSet::new();
            for tid in &self.pinned_threads {
                if !seen_pins.insert(*tid) {
                    return Err("duplicate thread id in pinned_threads".to_string());
                }
            }
        }
        if self.freeze_after_media == 0 || self.quarantine_after_media > self.freeze_after_media {
            return Err("invalid quarantine/freeze media thresholds".to_string());
        }
        if self.canary_window_days == 0 || self.canary_window_days > 365 {
            return Err("canary_window_days must be in 1..=365".to_string());
        }
        if self.safety_mod_quorum == 0 || self.safety_mod_quorum > 5 {
            return Err("safety_mod_quorum must be in 1..=5".to_string());
        }
        if self.safety_mods.len() > MAX_SAFETY_MODS {
            return Err("too many safety mods".to_string());
        }
        let mut seen = BTreeSet::new();
        for del in &self.safety_mods {
            del.verify_for_owner(owner_founding, owner_founding)?;
            if !seen.insert(del.payload.mod_id) {
                return Err("duplicate safety mod in board config".to_string());
            }
        }
        Ok(())
    }

    pub fn is_authorized_presidio_signer(&self, owner_founding: &[u8; 32], signer_id: &[u8; 32]) -> bool {
        signer_id == owner_founding
            || self
                .safety_mods
                .iter()
                .any(|d| &d.payload.mod_id == signer_id)
    }
}

#[derive(Serialize)]
struct ConfigToSign<'a> {
    owner_founding: [u8; 32],
    salt: [u8; 16],
    fork_of: Option<[u8; 32]>,
    config_version: u64,
    config: &'a BoardConfigV1,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PresidioStateV1 {
    pub epoch: u64,
    pub last_heartbeat_ms: u64,
    pub last_signer: [u8; 32],
    pub last_signer_keys: VerifyingKeySet,
    /// Threads removed by Owner or Safety Mod (prevents resurrection).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub removed_threads: BTreeSet<[u8; 32]>,
    /// Individual posts removed from preview or thread (prevents resurrection).
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub removed_posts: BTreeSet<[u8; 32]>,
    /// Media SHA-256 hashes hard-blocked on this board by Owner / Safety Mod.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub blocked_media_hashes: BTreeSet<[u8; 32]>,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct PresidioToSign<'a> {
    owner_founding: [u8; 32],
    salt: [u8; 16],
    epoch: u64,
    last_heartbeat_ms: u64,
    last_signer: [u8; 32],
    removed_threads: &'a BTreeSet<[u8; 32]>,
    removed_posts: &'a BTreeSet<[u8; 32]>,
    blocked_media_hashes: &'a BTreeSet<[u8; 32]>,
}

impl PresidioStateV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        owner_founding: [u8; 32],
        salt: [u8; 16],
        epoch: u64,
        last_heartbeat_ms: u64,
        removed_threads: BTreeSet<[u8; 32]>,
        removed_posts: BTreeSet<[u8; 32]>,
        blocked_media_hashes: BTreeSet<[u8; 32]>,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let last_signer = identity_key_set_id(&signer_keys);
        let to_sign = PresidioToSign {
            owner_founding,
            salt,
            epoch,
            last_heartbeat_ms,
            last_signer,
            removed_threads: &removed_threads,
            removed_posts: &removed_posts,
            blocked_media_hashes: &blocked_media_hashes,
        };
        let msg = encode_cbor(&to_sign)?;
        let signature = signer_sk
            .sign(IB_PRESIDIO_SIG_DOMAIN, &msg)
            .map_err(|e| format!("presidio sign failed: {e:?}"))?;
        Ok(Self {
            epoch,
            last_heartbeat_ms,
            last_signer,
            last_signer_keys: signer_keys,
            removed_threads,
            removed_posts,
            blocked_media_hashes,
            signature,
        })
    }

    pub fn validate(
        &self,
        owner_founding: &[u8; 32],
        salt: [u8; 16],
        config: &BoardConfigV1,
    ) -> Result<(), String> {
        if self.removed_threads.len() > MAX_REMOVED_IDS
            || self.removed_posts.len() > MAX_REMOVED_IDS
            || self.blocked_media_hashes.len() > MAX_BLOCKED_MEDIA_HASHES
        {
            return Err("presidio tombstones or blocked hashes exceed cap".to_string());
        }
        if identity_key_set_id(&self.last_signer_keys) != self.last_signer {
            return Err("presidio signer_keys mismatch".to_string());
        }
        if !config.is_authorized_presidio_signer(owner_founding, &self.last_signer) {
            return Err("presidio signer is neither board owner nor delegated safety mod".to_string());
        }
        let to_sign = PresidioToSign {
            owner_founding: *owner_founding,
            salt,
            epoch: self.epoch,
            last_heartbeat_ms: self.last_heartbeat_ms,
            last_signer: self.last_signer,
            removed_threads: &self.removed_threads,
            removed_posts: &self.removed_posts,
            blocked_media_hashes: &self.blocked_media_hashes,
        };
        let msg = encode_cbor(&to_sign)?;
        self.last_signer_keys
            .verify_exact(HYBRID_DEFAULT, IB_PRESIDIO_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid presidio signature: {e}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbPostV1 {
    pub post_id: [u8; 32],
    pub thread_id: [u8; 32],
    pub is_op: bool,
    pub author_ephemeral_id: [u8; 32],
    pub author_keys: VerifyingKeySet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tripcode: Option<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub subject: String,
    pub body: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media: Option<MediaRefV2>,
    /// Board presidio epoch when this post was authored (for Activity-Budget Freeze & Auto-Quarantine).
    pub media_epoch: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sage: bool,
    pub created_at_ms: u64,
    pub pow_nonce: u64,
    pub signature: SignatureSet,
    /// Optional 128-bit PoW epoch nonce bound when authored under a raised PoW epoch (v2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_epoch_nonce: Option<[u8; 16]>,
    /// Optional Bitcoin block hash anchoring this post's `post_id`, PoW, and signature
    /// against pre-mining (v5, backward-compatible when `None`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btc_block_hash: Option<[u8; 32]>,
    /// Optional Bitcoin block height corresponding to `btc_block_hash` (v5).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub btc_block_height: Option<u64>,
}

fn post_pow_challenge(post_id: &[u8; 32], epoch_nonce: Option<[u8; 16]>) -> Vec<u8> {
    match epoch_nonce {
        None => post_id.to_vec(),
        Some(n) => {
            let mut buf = Vec::with_capacity(48);
            buf.extend_from_slice(post_id);
            buf.extend_from_slice(&n);
            buf
        }
    }
}

#[derive(Serialize)]
struct PostToSign<'a> {
    board_scope: [u8; 32],
    thread_id: [u8; 32],
    is_op: bool,
    author_ephemeral_id: [u8; 32],
    tripcode: &'a Option<String>,
    subject: &'a str,
    body: &'a str,
    media: &'a Option<MediaRefV2>,
    media_epoch: u64,
    sage: bool,
    created_at_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    btc_block_hash: &'a Option<[u8; 32]>,
    #[serde(skip_serializing_if = "Option::is_none")]
    btc_block_height: Option<u64>,
}

impl IbPostV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_and_mine(
        board_scope: [u8; 32],
        thread_id: [u8; 32],
        is_op: bool,
        tripcode: Option<String>,
        subject: String,
        body: String,
        media: Option<MediaRefV2>,
        media_epoch: u64,
        sage: bool,
        created_at_ms: u64,
        required_pow_bits: u8,
        author_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        Self::sign_and_mine_with_epoch(
            board_scope,
            thread_id,
            is_op,
            tripcode,
            subject,
            body,
            media,
            media_epoch,
            sage,
            created_at_ms,
            required_pow_bits,
            None,
            author_sk,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_and_mine_with_epoch(
        board_scope: [u8; 32],
        thread_id: [u8; 32],
        is_op: bool,
        tripcode: Option<String>,
        subject: String,
        body: String,
        media: Option<MediaRefV2>,
        media_epoch: u64,
        sage: bool,
        created_at_ms: u64,
        required_pow_bits: u8,
        pow_epoch_nonce: Option<[u8; 16]>,
        author_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        Self::sign_and_mine_with_anchor(
            board_scope,
            thread_id,
            is_op,
            tripcode,
            subject,
            body,
            media,
            media_epoch,
            sage,
            created_at_ms,
            required_pow_bits,
            pow_epoch_nonce,
            None,
            None,
            author_sk,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_and_mine_with_anchor(
        board_scope: [u8; 32],
        thread_id: [u8; 32],
        is_op: bool,
        tripcode: Option<String>,
        subject: String,
        body: String,
        media: Option<MediaRefV2>,
        media_epoch: u64,
        sage: bool,
        created_at_ms: u64,
        required_pow_bits: u8,
        pow_epoch_nonce: Option<[u8; 16]>,
        btc_block_hash: Option<[u8; 32]>,
        btc_block_height: Option<u64>,
        author_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let author_keys = author_sk.verifying_keys();
        let author_ephemeral_id = identity_key_set_id(&author_keys);
        let to_sign = PostToSign {
            board_scope,
            thread_id,
            is_op,
            author_ephemeral_id,
            tripcode: &tripcode,
            subject: &subject,
            body: &body,
            media: &media,
            media_epoch,
            sage,
            created_at_ms,
            btc_block_hash: &btc_block_hash,
            btc_block_height,
        };
        let msg = encode_cbor(&to_sign)?;
        let post_id: [u8; 32] = *blake3::hash(&msg).as_bytes();
        let challenge = post_pow_challenge(&post_id, pow_epoch_nonce);
        let pow_nonce = mine_blake3_pow(IB_POST_POW_DOMAIN, &challenge, required_pow_bits);
        let signature = author_sk
            .sign(IB_POST_SIG_DOMAIN, &msg)
            .map_err(|e| format!("ib post sign failed: {e:?}"))?;
        let post = Self {
            post_id,
            thread_id,
            is_op,
            author_ephemeral_id,
            author_keys,
            tripcode,
            subject,
            body,
            media,
            media_epoch,
            sage,
            created_at_ms,
            pow_nonce,
            signature,
            pow_epoch_nonce,
            btc_block_hash,
            btc_block_height,
        };
        post.validate_with_epoch(board_scope, required_pow_bits, pow_epoch_nonce, false)?;
        Ok(post)
    }

    pub fn validate(&self, board_scope: [u8; 32], required_pow_bits: u8) -> Result<(), String> {
        self.validate_with_epoch(board_scope, required_pow_bits, None, false)
    }

    pub fn validate_with_epoch(
        &self,
        board_scope: [u8; 32],
        required_pow_bits: u8,
        expected_epoch_nonce: Option<[u8; 16]>,
        grandfathered: bool,
    ) -> Result<(), String> {
        if self.subject.len() > MAX_SUBJECT_LEN {
            return Err("subject too long".to_string());
        }
        if self.body.len() > MAX_BODY_LEN {
            return Err("post body too long".to_string());
        }
        if self.body.trim().is_empty() && self.media.is_none() {
            return Err("post must contain text or media".to_string());
        }
        if let Some(tc) = &self.tripcode {
            if tc.len() > MAX_TRIPCODE_LEN {
                return Err("tripcode too long".to_string());
            }
        }
        if let Some(m) = &self.media {
            m.validate()?;
        }
        if identity_key_set_id(&self.author_keys) != self.author_ephemeral_id {
            return Err("post author_keys mismatch".to_string());
        }
        if self.btc_block_height.is_some() && self.btc_block_hash.is_none() {
            return Err("btc_block_height requires btc_block_hash".to_string());
        }
        if self.btc_block_hash == Some([0u8; 32]) {
            return Err("btc_block_hash cannot be all zeroes".to_string());
        }
        let to_sign = PostToSign {
            board_scope,
            thread_id: self.thread_id,
            is_op: self.is_op,
            author_ephemeral_id: self.author_ephemeral_id,
            tripcode: &self.tripcode,
            subject: &self.subject,
            body: &self.body,
            media: &self.media,
            media_epoch: self.media_epoch,
            sage: self.sage,
            created_at_ms: self.created_at_ms,
            btc_block_hash: &self.btc_block_hash,
            btc_block_height: self.btc_block_height,
        };
        let msg = encode_cbor(&to_sign)?;
        let expected_id: [u8; 32] = *blake3::hash(&msg).as_bytes();
        if self.post_id != expected_id {
            return Err("post_id hash mismatch".to_string());
        }
        if !grandfathered {
            if let Some(req_nonce) = expected_epoch_nonce {
                if self.pow_epoch_nonce != Some(req_nonce) {
                    return Err("post missing active PoW epoch nonce".to_string());
                }
            }
            let challenge = post_pow_challenge(&self.post_id, self.pow_epoch_nonce);
            if !check_blake3_pow(
                IB_POST_POW_DOMAIN,
                &challenge,
                self.pow_nonce,
                required_pow_bits,
            ) {
                return Err(format!("post PoW below required {required_pow_bits} bits"));
            }
        }
        record_sig_verify();
        self.author_keys
            .verify_exact(HYBRID_DEFAULT, IB_POST_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid post signature: {e}"))
    }

    /// Cheap, zero-signature check to determine whether an already-validated post
    /// was inherited from `fork_origin_scope` rather than authored natively on `board_scope`.
    fn is_inherited_from_fork(
        &self,
        board_scope: [u8; 32],
        fork_origin_scope: Option<[u8; 32]>,
    ) -> bool {
        if fork_origin_scope.is_none() {
            return false;
        }
        let to_sign = PostToSign {
            board_scope,
            thread_id: self.thread_id,
            is_op: self.is_op,
            author_ephemeral_id: self.author_ephemeral_id,
            tripcode: &self.tripcode,
            subject: &self.subject,
            body: &self.body,
            media: &self.media,
            media_epoch: self.media_epoch,
            sage: self.sage,
            created_at_ms: self.created_at_ms,
            btc_block_hash: &self.btc_block_hash,
            btc_block_height: self.btc_block_height,
        };
        let Ok(msg) = encode_cbor(&to_sign) else {
            return false;
        };
        *blake3::hash(&msg).as_bytes() != self.post_id
    }

    /// Validate against `board_scope` (with `required_pow_bits`), or — on a Fork —
    /// verify as an authentic pre-fork post signed under `fork_origin_scope`.
    /// Returns `Ok(true)` if the post was inherited from `fork_origin_scope`,
    /// `Ok(false)` if it was authored natively on `board_scope`.
    pub fn validate_with_fork_fallback(
        &self,
        board_scope: [u8; 32],
        fork_origin_scope: Option<[u8; 32]>,
        required_pow_bits: u8,
    ) -> Result<bool, String> {
        self.validate_with_epoch_and_fork(
            board_scope,
            fork_origin_scope,
            required_pow_bits,
            None,
            &BTreeSet::new(),
        )
    }

    pub fn validate_with_epoch_and_fork(
        &self,
        board_scope: [u8; 32],
        fork_origin_scope: Option<[u8; 32]>,
        required_pow_bits: u8,
        expected_epoch_nonce: Option<[u8; 16]>,
        grandfathered_prefixes: &BTreeSet<[u8; 8]>,
    ) -> Result<bool, String> {
        let is_gf = grandfathered_prefixes.contains(&post_id_prefix(&self.post_id));
        match self.validate_with_epoch(board_scope, required_pow_bits, expected_epoch_nonce, is_gf)
        {
            Ok(()) => Ok(false),
            Err(primary_err) => {
                if let Some(parent_scope) = fork_origin_scope {
                    if self.validate_with_epoch(parent_scope, 0, None, true).is_ok() {
                        return Ok(true);
                    }
                }
                Err(primary_err)
            }
        }
    }
}

/// Classification of a signed Imageboard post edit (v3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IbPostEditKindV1 {
    /// Anonymous post author quick edit using the post's own `author_keys`,
    /// permitted only within [`AUTHOR_EDIT_WINDOW_MS`] (5 min) and strictly
    /// before any subsequent reply in the thread.
    AuthorQuickEdit,
    /// Board owner update to a thread OP (e.g. pinned announcements/rules/FAQ),
    /// signed with the board's founding owner key (`owner_founding`), allowed
    /// anytime while preserving all thread replies.
    OwnerPinnedOpEdit,
}

/// Cryptographically signed post edit overlay (v3). Keeps the original
/// [`IbPostV1::post_id`] immutable so `>>N` citations and CRDT keys stay stable.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbPostEditV1 {
    pub post_id: [u8; 32],
    pub thread_id: [u8; 32],
    pub kind: IbPostEditKindV1,
    pub version: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    pub body: String,
    pub edited_at_ms: u64,
    pub signer_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct PostEditToSign<'a> {
    board_scope: [u8; 32],
    thread_id: [u8; 32],
    post_id: [u8; 32],
    kind: IbPostEditKindV1,
    version: u32,
    subject: &'a Option<String>,
    body: &'a str,
    edited_at_ms: u64,
}

impl IbPostEditV1 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign_author_edit(
        board_scope: [u8; 32],
        target_post: &IbPostV1,
        version: u32,
        subject: Option<String>,
        body: String,
        edited_at_ms: u64,
        author_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let signer_keys = author_sk.verifying_keys();
        if identity_key_set_id(&signer_keys) != target_post.author_ephemeral_id {
            return Err("author edit key does not match original post author".to_string());
        }
        Self::sign_inner(
            board_scope,
            target_post,
            IbPostEditKindV1::AuthorQuickEdit,
            version,
            subject,
            body,
            edited_at_ms,
            signer_keys,
            author_sk,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_owner_pinned_op_edit(
        board_scope: [u8; 32],
        target_op: &IbPostV1,
        version: u32,
        subject: Option<String>,
        body: String,
        edited_at_ms: u64,
        owner_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        if !target_op.is_op {
            return Err("owner pinned edit applies only to thread OPs".to_string());
        }
        let signer_keys = owner_sk.verifying_keys();
        Self::sign_inner(
            board_scope,
            target_op,
            IbPostEditKindV1::OwnerPinnedOpEdit,
            version,
            subject,
            body,
            edited_at_ms,
            signer_keys,
            owner_sk,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_inner(
        board_scope: [u8; 32],
        target_post: &IbPostV1,
        kind: IbPostEditKindV1,
        version: u32,
        subject: Option<String>,
        body: String,
        edited_at_ms: u64,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        if version == 0 {
            return Err("edit version must be >= 1".to_string());
        }
        if body.len() > MAX_BODY_LEN {
            return Err("edited body exceeds maximum length".to_string());
        }
        if target_post.media.is_none() && body.trim().is_empty() {
            return Err("edited post body cannot be empty without media".to_string());
        }
        if let Some(ref s) = subject {
            if !target_post.is_op {
                return Err("only thread OPs may edit subject".to_string());
            }
            if s.len() > MAX_SUBJECT_LEN {
                return Err("edited subject exceeds maximum length".to_string());
            }
        }
        let to_sign = PostEditToSign {
            board_scope,
            thread_id: target_post.thread_id,
            post_id: target_post.post_id,
            kind,
            version,
            subject: &subject,
            body: &body,
            edited_at_ms,
        };
        let msg = encode_cbor(&to_sign)?;
        let signature = signer_sk
            .sign(IB_POST_EDIT_SIG_DOMAIN, &msg)
            .map_err(|e| format!("post edit sign failed: {e:?}"))?;
        Ok(Self {
            post_id: target_post.post_id,
            thread_id: target_post.thread_id,
            kind,
            version,
            subject,
            body,
            edited_at_ms,
            signer_keys,
            signature,
        })
    }

    fn verify_sig_for_scope(&self, scope: [u8; 32]) -> Result<(), String> {
        let to_sign = PostEditToSign {
            board_scope: scope,
            thread_id: self.thread_id,
            post_id: self.post_id,
            kind: self.kind,
            version: self.version,
            subject: &self.subject,
            body: &self.body,
            edited_at_ms: self.edited_at_ms,
        };
        let msg = encode_cbor(&to_sign)?;
        self.signer_keys
            .verify_exact(HYBRID_DEFAULT, IB_POST_EDIT_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid post edit signature: {e}"))
    }

    pub fn validate_against_post(
        &self,
        board_scope: [u8; 32],
        fork_origin_scope: Option<[u8; 32]>,
        owner_founding: [u8; 32],
        target_post: &IbPostV1,
        first_later_reply_created_at_ms: Option<u64>,
    ) -> Result<(), String> {
        if self.version == 0 {
            return Err("edit version must be >= 1".to_string());
        }
        if self.post_id != target_post.post_id || self.thread_id != target_post.thread_id {
            return Err("post edit target mismatch".to_string());
        }
        if self.body.len() > MAX_BODY_LEN {
            return Err("edited body exceeds maximum length".to_string());
        }
        if target_post.media.is_none() && self.body.trim().is_empty() {
            return Err("edited post body cannot be empty without media".to_string());
        }
        if let Some(ref s) = self.subject {
            if !target_post.is_op {
                return Err("only thread OPs may edit subject".to_string());
            }
            if s.len() > MAX_SUBJECT_LEN {
                return Err("edited subject exceeds maximum length".to_string());
            }
        }
        if self.edited_at_ms < target_post.created_at_ms {
            return Err("edit timestamp precedes original post creation".to_string());
        }

        let signer_id = identity_key_set_id(&self.signer_keys);
        match self.kind {
            IbPostEditKindV1::AuthorQuickEdit => {
                if signer_id != target_post.author_ephemeral_id {
                    return Err("author quick edit signer does not match post author".to_string());
                }
                if self.edited_at_ms > target_post.created_at_ms.saturating_add(AUTHOR_EDIT_WINDOW_MS) {
                    return Err("author quick edit exceeds 5-minute window".to_string());
                }
                if let Some(next_ts) = first_later_reply_created_at_ms {
                    if self.edited_at_ms >= next_ts {
                        return Err("author quick edit is not allowed after a subsequent reply".to_string());
                    }
                }
            }
            IbPostEditKindV1::OwnerPinnedOpEdit => {
                if !target_post.is_op {
                    return Err("owner pinned edit applies only to thread OPs".to_string());
                }
                if signer_id != owner_founding {
                    return Err("owner pinned OP edit must be signed by board owner".to_string());
                }
            }
        }

        match self.verify_sig_for_scope(board_scope) {
            Ok(()) => Ok(()),
            Err(primary_err) => {
                if let Some(parent_scope) = fork_origin_scope {
                    if self.verify_sig_for_scope(parent_scope).is_ok() {
                        return Ok(());
                    }
                }
                Err(primary_err)
            }
        }
    }
}

fn should_replace_edit(cur: &IbPostEditV1, incoming: &IbPostEditV1) -> Result<bool, String> {
    let cur_rank = (cur.kind, cur.version, cur.edited_at_ms);
    let inc_rank = (incoming.kind, incoming.version, incoming.edited_at_ms);
    if inc_rank > cur_rank {
        Ok(true)
    } else if inc_rank < cur_rank {
        Ok(false)
    } else {
        Ok(encode_cbor(incoming)? < encode_cbor(cur)?)
    }
}

fn merge_edit_map(
    dst: &mut BTreeMap<[u8; 32], IbPostEditV1>,
    src: &BTreeMap<[u8; 32], IbPostEditV1>,
) -> Result<(), String> {
    for (pid, inc) in src {
        match dst.get(pid) {
            None => {
                dst.insert(*pid, inc.clone());
            }
            Some(cur) => {
                if should_replace_edit(cur, inc)? {
                    dst.insert(*pid, inc.clone());
                }
            }
        }
    }
    Ok(())
}

/// Classification of an author-signed self-delete tombstone (v4).
/// Ordered strictly by strength (`FileOnly < Post < ThreadIfEmpty`) so CRDT
/// merges converge deterministically and never downgrade a stronger deletion.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum IbAuthorDeleteKindV1 {
    /// Remove only the attached image/video, leaving post text intact.
    FileOnly,
    /// Remove both text and media, showing a compact "Deleted by author" tombstone.
    Post,
    /// OP-only: hide the entire thread when it has 0 replies; if a concurrent reply
    /// arrives, degrades deterministically to a "Deleted by author" OP tombstone so
    /// community replies are never destroyed.
    ThreadIfEmpty,
}

/// Author-signed self-delete record (v4). Verifies against the original post's
/// `author_ephemeral_id` without requiring any moderator key or password.
/// Never decrements `epoch_media_ids` (prevents upload/delete freeze-bypass spam).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbAuthorDeleteV1 {
    pub thread_id: [u8; 32],
    pub post_id: [u8; 32],
    pub kind: IbAuthorDeleteKindV1,
    pub deleted_at_ms: u64,
    pub author_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct AuthorDeleteToSign {
    board_scope: [u8; 32],
    thread_id: [u8; 32],
    post_id: [u8; 32],
    kind: IbAuthorDeleteKindV1,
    deleted_at_ms: u64,
}

impl IbAuthorDeleteV1 {
    pub fn sign(
        board_scope: [u8; 32],
        target_post: &IbPostV1,
        kind: IbAuthorDeleteKindV1,
        deleted_at_ms: u64,
        author_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        if kind == IbAuthorDeleteKindV1::ThreadIfEmpty && !target_post.is_op {
            return Err("ThreadIfEmpty delete is only valid for thread OPs".to_string());
        }
        let author_keys = author_sk.verifying_keys();
        if identity_key_set_id(&author_keys) != target_post.author_ephemeral_id {
            return Err("author delete key does not match target post author".to_string());
        }
        let to_sign = AuthorDeleteToSign {
            board_scope,
            thread_id: target_post.thread_id,
            post_id: target_post.post_id,
            kind,
            deleted_at_ms,
        };
        let msg = encode_cbor(&to_sign)?;
        let signature = author_sk
            .sign(IB_AUTHOR_DELETE_SIG_DOMAIN, &msg)
            .map_err(|e| format!("author delete sign failed: {e:?}"))?;
        Ok(Self {
            thread_id: target_post.thread_id,
            post_id: target_post.post_id,
            kind,
            deleted_at_ms,
            author_keys,
            signature,
        })
    }

    pub fn validate_against_post(
        &self,
        board_scope: [u8; 32],
        fork_origin_scope: Option<[u8; 32]>,
        target_post: &IbPostV1,
    ) -> Result<(), String> {
        if self.thread_id != target_post.thread_id || self.post_id != target_post.post_id {
            return Err("author delete target mismatch".to_string());
        }
        if self.kind == IbAuthorDeleteKindV1::ThreadIfEmpty && !target_post.is_op {
            return Err("ThreadIfEmpty delete is only valid for thread OPs".to_string());
        }
        if identity_key_set_id(&self.author_keys) != target_post.author_ephemeral_id {
            return Err("author delete signer does not match post author".to_string());
        }
        let verify_for_scope = |scope: [u8; 32]| -> Result<(), String> {
            let to_sign = AuthorDeleteToSign {
                board_scope: scope,
                thread_id: self.thread_id,
                post_id: self.post_id,
                kind: self.kind,
                deleted_at_ms: self.deleted_at_ms,
            };
            let msg = encode_cbor(&to_sign)?;
            self.author_keys
                .verify_exact(HYBRID_DEFAULT, IB_AUTHOR_DELETE_SIG_DOMAIN, &msg, &self.signature)
                .map_err(|e| format!("invalid author delete signature: {e}"))
        };
        match verify_for_scope(board_scope) {
            Ok(()) => Ok(()),
            Err(primary_err) => {
                if let Some(parent_scope) = fork_origin_scope {
                    if verify_for_scope(parent_scope).is_ok() {
                        return Ok(());
                    }
                }
                Err(primary_err)
            }
        }
    }
}

fn should_replace_author_delete(
    cur: &IbAuthorDeleteV1,
    incoming: &IbAuthorDeleteV1,
) -> Result<bool, String> {
    let cur_rank = (cur.kind, cur.deleted_at_ms);
    let inc_rank = (incoming.kind, incoming.deleted_at_ms);
    if inc_rank != cur_rank {
        return Ok(inc_rank > cur_rank);
    }
    Ok(encode_cbor(incoming)? < encode_cbor(cur)?)
}

fn merge_author_delete_map(
    dst: &mut BTreeMap<[u8; 32], IbAuthorDeleteV1>,
    src: &BTreeMap<[u8; 32], IbAuthorDeleteV1>,
) -> Result<(), String> {
    for (pid, inc) in src {
        match dst.get(pid) {
            None => {
                dst.insert(*pid, inc.clone());
            }
            Some(cur) => {
                if should_replace_author_delete(cur, inc)? {
                    dst.insert(*pid, inc.clone());
                }
            }
        }
    }
    Ok(())
}

/// Deterministic board-scope digest used to bind posts to a specific imageboard.
pub fn board_scope_id(owner_founding: &[u8; 32], salt: &[u8; 16], fork_of: Option<[u8; 32]>) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(b"fora-ib-board-scope-v1");
    h.update(owner_founding);
    h.update(salt);
    if let Some(f) = fork_of {
        h.update(&[1u8]);
        h.update(&f);
    } else {
        h.update(&[0u8]);
    }
    *h.finalize().as_bytes()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbThreadSummaryV1 {
    pub thread_id: [u8; 32],
    pub op: IbPostV1,
    /// Up to `MAX_PREVIEW_REPLIES` (3) latest non-removed replies for instant
    /// rendering in Classic Board view without fetching every thread contract.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub last_replies: Vec<IbPostV1>,
    pub reply_count: u32,
    pub media_count: u32,
    pub last_bump_ms: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub locked: bool,
}

/// Anonymous PoW-gated report for illegal content / abuse. Never auto-deletes:
/// populates the priority queue for Owner & Safety Mods.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbReportV1 {
    pub report_id: [u8; 32],
    pub thread_id: [u8; 32],
    pub post_id: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub media_sha256: Option<[u8; 32]>,
    pub reason: String,
    pub created_at_ms: u64,
    pub pow_nonce: u64,
    /// Optional commit-reveal hash (`compute_retract_hash(&secret)`) allowing the
    /// anonymous reporter to cancel their own report on-chain (v2).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retract_hash: Option<[u8; 32]>,
}

impl IbReportV1 {
    pub fn create_and_mine(
        board_scope: [u8; 32],
        thread_id: [u8; 32],
        post_id: [u8; 32],
        media_sha256: Option<[u8; 32]>,
        reason: String,
        created_at_ms: u64,
    ) -> Result<Self, String> {
        Self::create_and_mine_with_retract(
            board_scope,
            thread_id,
            post_id,
            media_sha256,
            reason,
            created_at_ms,
            None,
        )
    }

    pub fn create_and_mine_with_retract(
        board_scope: [u8; 32],
        thread_id: [u8; 32],
        post_id: [u8; 32],
        media_sha256: Option<[u8; 32]>,
        reason: String,
        created_at_ms: u64,
        retract_hash: Option<[u8; 32]>,
    ) -> Result<Self, String> {
        if reason.trim().is_empty() || reason.len() > MAX_REPORT_REASON_LEN {
            return Err("invalid report reason length".to_string());
        }
        let mut h = blake3::Hasher::new();
        h.update(&board_scope);
        h.update(&thread_id);
        h.update(&post_id);
        if let Some(ms) = media_sha256 {
            h.update(&ms);
        }
        h.update(reason.as_bytes());
        h.update(&created_at_ms.to_le_bytes());
        if let Some(rh) = retract_hash {
            h.update(&rh);
        }
        let report_id: [u8; 32] = *h.finalize().as_bytes();
        let pow_nonce = mine_blake3_pow(IB_REPORT_POW_DOMAIN, &report_id, REPORT_POW_BITS);
        Ok(Self {
            report_id,
            thread_id,
            post_id,
            media_sha256,
            reason,
            created_at_ms,
            pow_nonce,
            retract_hash,
        })
    }

    pub fn validate(&self, board_scope: [u8; 32]) -> Result<(), String> {
        if self.reason.trim().is_empty() || self.reason.len() > MAX_REPORT_REASON_LEN {
            return Err("invalid report reason length".to_string());
        }
        let mut h = blake3::Hasher::new();
        h.update(&board_scope);
        h.update(&self.thread_id);
        h.update(&self.post_id);
        if let Some(ms) = self.media_sha256 {
            h.update(&ms);
        }
        h.update(self.reason.as_bytes());
        h.update(&self.created_at_ms.to_le_bytes());
        if let Some(rh) = self.retract_hash {
            h.update(&rh);
        }
        let expected: [u8; 32] = *h.finalize().as_bytes();
        if self.report_id != expected {
            return Err("report_id mismatch".to_string());
        }
        if !check_blake3_pow(IB_REPORT_POW_DOMAIN, &self.report_id, self.pow_nonce, REPORT_POW_BITS) {
            return Err("report PoW insufficient".to_string());
        }
        Ok(())
    }
}

/// PoW-gated anonymous report cancellation tombstone (v2).
/// Only valid to cancel an `IbReportV1` whose `retract_hash == compute_retract_hash(&retract_secret)`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbReportRetractionV2 {
    pub report_id: [u8; 32],
    pub retract_secret: [u8; 32],
    pub retracted_at_ms: u64,
    pub pow_nonce: u64,
}

impl IbReportRetractionV2 {
    pub fn create_and_mine(
        report_id: [u8; 32],
        retract_secret: [u8; 32],
        retracted_at_ms: u64,
    ) -> Self {
        let mut challenge = [0u8; 64];
        challenge[..32].copy_from_slice(&report_id);
        challenge[32..].copy_from_slice(&retract_secret);
        let pow_nonce = mine_blake3_pow(IB_REPORT_POW_DOMAIN, &challenge, REPORT_POW_BITS);
        Self {
            report_id,
            retract_secret,
            retracted_at_ms,
            pow_nonce,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        let mut challenge = [0u8; 64];
        challenge[..32].copy_from_slice(&self.report_id);
        challenge[32..].copy_from_slice(&self.retract_secret);
        if !check_blake3_pow(IB_REPORT_POW_DOMAIN, &challenge, self.pow_nonce, REPORT_POW_BITS) {
            return Err("report retraction PoW insufficient".to_string());
        }
        Ok(())
    }

    pub fn matches_report(&self, report: &IbReportV1) -> bool {
        report.report_id == self.report_id
            && report.retract_hash == Some(compute_retract_hash(&self.retract_secret))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbBoardStateV1 {
    pub config: BoardConfigV1,
    pub config_version: u64,
    pub config_owner_keys: VerifyingKeySet,
    pub config_signature: SignatureSet,
    pub presidio: PresidioStateV1,
    pub created_at_ms: u64,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub threads: BTreeMap<[u8; 32], IbThreadSummaryV1>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub reports: BTreeMap<[u8; 32], IbReportV1>,
    /// Anonymous commit-reveal report cancellations (v2).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub retracted_reports: BTreeMap<[u8; 32], IbReportRetractionV2>,
    /// Deterministic set of media-bearing post IDs in the current `presidio.epoch`
    /// (v3). Cleared ONLY when `presidio.epoch` increments so 3 plain text replies
    /// rotating out `last_replies` can never bypass quarantine/freeze limits.
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub epoch_media_ids: BTreeSet<[u8; 32]>,
    /// Signed post edit overlays for OPs and preview replies (v3).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub post_edits: BTreeMap<[u8; 32], IbPostEditV1>,
    /// Author-signed self-delete tombstones for OPs and preview replies (v4).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub author_deletes: BTreeMap<[u8; 32], IbAuthorDeleteV1>,
}

impl IbBoardStateV1 {
    pub fn sign_new(
        owner_founding: [u8; 32],
        salt: [u8; 16],
        fork_of: Option<[u8; 32]>,
        config: BoardConfigV1,
        now_ms: u64,
        owner_keys: VerifyingKeySet,
        owner_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        config.validate(&owner_founding)?;
        let config_version = 1;
        let to_sign = ConfigToSign {
            owner_founding,
            salt,
            fork_of,
            config_version,
            config: &config,
        };
        let msg = encode_cbor(&to_sign)?;
        let config_signature = owner_sk
            .sign(IB_CONFIG_SIG_DOMAIN, &msg)
            .map_err(|e| format!("board config sign failed: {e:?}"))?;
        let presidio = PresidioStateV1::sign(
            owner_founding,
            salt,
            1,
            now_ms,
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            owner_keys.clone(),
            owner_sk,
        )?;
        let st = Self {
            config,
            config_version,
            config_owner_keys: owner_keys,
            config_signature,
            presidio,
            created_at_ms: now_ms,
            threads: BTreeMap::new(),
            reports: BTreeMap::new(),
            retracted_reports: BTreeMap::new(),
            epoch_media_ids: BTreeSet::new(),
            post_edits: BTreeMap::new(),
            author_deletes: BTreeMap::new(),
        };
        st.validate(owner_founding, salt, fork_of)?;
        Ok(st)
    }

    /// Collect 8-byte prefixes of every OP and preview reply currently on this board
    /// so an Owner PoW raise can grandfather all existing posts cleanly.
    pub fn collect_current_post_prefixes(&self) -> BTreeSet<[u8; 8]> {
        let mut out = BTreeSet::new();
        for t in self.threads.values() {
            if out.len() >= MAX_GRANDFATHERED_PREFIXES {
                break;
            }
            out.insert(post_id_prefix(&t.op.post_id));
            for r in &t.last_replies {
                if out.len() >= MAX_GRANDFATHERED_PREFIXES {
                    break;
                }
                out.insert(post_id_prefix(&r.post_id));
            }
        }
        out
    }

    pub fn sign_config_update(
        &mut self,
        owner_founding: [u8; 32],
        salt: [u8; 16],
        fork_of: Option<[u8; 32]>,
        new_config: BoardConfigV1,
        owner_keys: VerifyingKeySet,
        owner_sk: &SigningKeySet,
    ) -> Result<(), String> {
        new_config.validate(&owner_founding)?;
        if new_config.slug != self.config.slug {
            return Err("board slug is immutable after creation".to_string());
        }
        if new_config.max_threads < self.config.max_threads
            && (new_config.max_threads as usize) < self.threads.len()
        {
            return Err(format!(
                "cannot lower max_threads below current active threads ({})",
                self.threads.len()
            ));
        }
        let cur_epoch_media = self.media_count_in_current_epoch();
        if new_config.freeze_after_media < cur_epoch_media {
            return Err(format!(
                "cannot lower freeze_after_media below active media in current epoch ({cur_epoch_media})"
            ));
        }
        let next_ver = self.config_version.saturating_add(1);
        let to_sign = ConfigToSign {
            owner_founding,
            salt,
            fork_of,
            config_version: next_ver,
            config: &new_config,
        };
        let msg = encode_cbor(&to_sign)?;
        let sig = owner_sk
            .sign(IB_CONFIG_SIG_DOMAIN, &msg)
            .map_err(|e| format!("config update sign failed: {e:?}"))?;
        let scope = board_scope_id(&owner_founding, &salt, fork_of);
        let fork_origin = new_config.fork_origin_scope;
        self.config = new_config;
        self.config_version = next_ver;
        self.config_owner_keys = owner_keys;
        self.config_signature = sig;
        self.enforce_caps_with_scope(scope, fork_origin);
        Ok(())
    }

    /// Number of media attachments accounted for in the active presidio epoch
    /// (union of `epoch_media_ids` and any current-epoch media OPs / preview
    /// replies still in `threads`, excluding removed posts/threads).
    pub fn media_count_in_current_epoch(&self) -> u16 {
        let ep = self.presidio.epoch;
        let mut ids: BTreeSet<[u8; 32]> = self
            .epoch_media_ids
            .iter()
            .copied()
            .filter(|pid| {
                !self.presidio.removed_posts.contains(pid)
                    && !self.presidio.removed_threads.contains(pid)
            })
            .collect();
        for t in self.threads.values() {
            if t.op.media.is_some() && t.op.media_epoch == ep {
                ids.insert(t.op.post_id);
            }
            for r in &t.last_replies {
                if r.media.is_some() && r.media_epoch == ep {
                    ids.insert(r.post_id);
                }
            }
        }
        ids.len().min(u16::MAX as usize) as u16
    }

    /// Record a media post in the current presidio epoch's durable media set so
    /// subsequent plain text replies rotating out `last_replies` can never drop
    /// it from quarantine/freeze accounting.
    pub fn record_epoch_media(&mut self, post_id: [u8; 32], media_epoch: u64) {
        if media_epoch == self.presidio.epoch
            && !self.presidio.removed_posts.contains(&post_id)
            && !self.presidio.removed_threads.contains(&post_id)
        {
            self.epoch_media_ids.insert(post_id);
        }
    }

    pub fn is_media_frozen(&self) -> bool {
        self.media_count_in_current_epoch() >= self.config.freeze_after_media
    }

    pub fn is_media_quarantined(&self) -> bool {
        self.media_count_in_current_epoch() >= self.config.quarantine_after_media
    }

    /// True when a thread OP was self-deleted with `ThreadIfEmpty` and still has
    /// zero replies (and is not pinned), so clients hide the empty thread completely.
    pub fn is_thread_hidden_by_author_delete(&self, tid: &[u8; 32]) -> bool {
        if self.config.pinned_threads.contains(tid) {
            return false;
        }
        let Some(summary) = self.threads.get(tid) else {
            return false;
        };
        if summary.reply_count > 0 || !summary.last_replies.is_empty() {
            return false;
        }
        self.author_deletes
            .get(&summary.op.post_id)
            .is_some_and(|d| d.kind == IbAuthorDeleteKindV1::ThreadIfEmpty)
    }

    pub fn required_pow_for_post(&self, is_op: bool, has_media: bool) -> u8 {
        let base = if is_op {
            self.config.pow_bits_thread
        } else {
            self.config.pow_bits_reply
        };
        if has_media {
            base.max(self.config.pow_bits_media)
        } else {
            base
        }
    }

    /// Count posts (OPs + preview replies) authored natively on THIS board's scope
    /// (excluding pre-fork inherited threads/replies). Used for 4B anti-destruction
    /// delist enforcement: accidental empty forks still have `0` native posts!
    pub fn new_posts_count(
        &self,
        owner_founding: [u8; 32],
        salt: [u8; 16],
        fork_of: Option<[u8; 32]>,
    ) -> u32 {
        let scope = board_scope_id(&owner_founding, &salt, fork_of);
        let mut count = 0u32;
        for summary in self.threads.values() {
            if summary.op.validate(scope, 0).is_ok() {
                count = count.saturating_add(1);
                count = count.saturating_add(summary.reply_count);
            } else {
                for rep in &summary.last_replies {
                    if rep.validate(scope, 0).is_ok() {
                        count = count.saturating_add(1);
                    }
                }
            }
        }
        count
    }

    pub fn validate(
        &self,
        owner_founding: [u8; 32],
        salt: [u8; 16],
        fork_of: Option<[u8; 32]>,
    ) -> Result<(), String> {
        self.config.validate(&owner_founding)?;
        if fork_of.is_none() && self.config.fork_origin_scope.is_some() {
            return Err("fork_origin_scope is only allowed on forked boards".to_string());
        }
        if identity_key_set_id(&self.config_owner_keys) != owner_founding {
            return Err("board config_owner_keys do not match owner_founding".to_string());
        }
        let to_sign = ConfigToSign {
            owner_founding,
            salt,
            fork_of,
            config_version: self.config_version,
            config: &self.config,
        };
        let msg = encode_cbor(&to_sign)?;
        self.config_owner_keys
            .verify_exact(HYBRID_DEFAULT, IB_CONFIG_SIG_DOMAIN, &msg, &self.config_signature)
            .map_err(|e| format!("invalid board config signature: {e}"))?;

        self.presidio.validate(&owner_founding, salt, &self.config)?;

        let scope = board_scope_id(&owner_founding, &salt, fork_of);
        let fork_origin = self.config.fork_origin_scope;
        if self.threads.len() > self.config.max_threads as usize {
            return Err("thread count exceeds config.max_threads".to_string());
        }
        let mut active_epoch_media: BTreeSet<[u8; 32]> = BTreeSet::new();
        for pid in &self.epoch_media_ids {
            if self.presidio.removed_posts.contains(pid)
                || self.presidio.removed_threads.contains(pid)
            {
                return Err("removed post must not remain in epoch_media_ids".to_string());
            }
            active_epoch_media.insert(*pid);
        }
        for (tid, summary) in &self.threads {
            if tid != &summary.thread_id || summary.op.thread_id != *tid || !summary.op.is_op {
                return Err("thread summary key/op mismatch".to_string());
            }
            if self.presidio.removed_threads.contains(tid) {
                return Err("removed thread must not remain in board state".to_string());
            }
            let op_gf = self
                .config
                .grandfathered_post_prefixes
                .contains(&post_id_prefix(&summary.op.post_id));
            let op_inherited = summary.op.validate_with_epoch_and_fork(
                scope,
                fork_origin,
                self.required_pow_for_post(true, summary.op.media.is_some()),
                self.config.pow_epoch_nonce,
                &self.config.grandfathered_post_prefixes,
            )?;
            if !op_inherited
                && !op_gf
                && self.config.require_media_for_thread
                && summary.op.media.is_none()
            {
                return Err("board requires media to open a new thread".to_string());
            }
            if let Some(m) = &summary.op.media {
                if self.presidio.blocked_media_hashes.contains(&m.sha256) {
                    return Err("blocked media hash present in thread OP".to_string());
                }
                if !op_inherited && summary.op.media_epoch == self.presidio.epoch {
                    active_epoch_media.insert(summary.op.post_id);
                }
            }
            if summary.last_replies.len() > MAX_PREVIEW_REPLIES {
                return Err("too many preview replies in thread summary".to_string());
            }
            for rep in &summary.last_replies {
                if rep.is_op || rep.thread_id != *tid {
                    return Err("invalid preview reply in thread summary".to_string());
                }
                if self.presidio.removed_posts.contains(&rep.post_id) {
                    return Err("removed post must not remain in preview replies".to_string());
                }
                let rep_inherited = rep.validate_with_epoch_and_fork(
                    scope,
                    fork_origin,
                    self.required_pow_for_post(false, rep.media.is_some()),
                    self.config.pow_epoch_nonce,
                    &self.config.grandfathered_post_prefixes,
                )?;
                if let Some(m) = &rep.media {
                    if self.presidio.blocked_media_hashes.contains(&m.sha256) {
                        return Err("blocked media hash present in preview reply".to_string());
                    }
                    if !rep_inherited && rep.media_epoch == self.presidio.epoch {
                        active_epoch_media.insert(rep.post_id);
                    }
                }
            }
        }
        if active_epoch_media.len() > self.config.freeze_after_media as usize {
            return Err("activity-budget freeze: media uploads in current epoch exceed cap".to_string());
        }
        if self.post_edits.len() > MAX_BOARD_POST_EDITS {
            return Err("board post_edits exceeds cap".to_string());
        }
        for (pid, edit) in &self.post_edits {
            if pid != &edit.post_id {
                return Err("board post_edits map key mismatch".to_string());
            }
            let summary = self
                .threads
                .get(&edit.thread_id)
                .ok_or_else(|| "board post edit targets missing thread".to_string())?;
            let (target_post, first_later_ts) = if summary.op.post_id == *pid {
                let next_ts = summary.last_replies.iter().map(|r| r.created_at_ms).min();
                (&summary.op, next_ts)
            } else if let Some(rep) = summary.last_replies.iter().find(|r| r.post_id == *pid) {
                let next_ts = summary
                    .last_replies
                    .iter()
                    .filter(|o| (o.created_at_ms, o.post_id) > (rep.created_at_ms, rep.post_id))
                    .map(|o| o.created_at_ms)
                    .min();
                (rep, next_ts)
            } else {
                return Err("board post edit targets missing post".to_string());
            };
            edit.validate_against_post(
                scope,
                fork_origin,
                owner_founding,
                target_post,
                first_later_ts,
            )?;
        }
        if self.author_deletes.len() > MAX_BOARD_AUTHOR_DELETES {
            return Err("board author_deletes exceeds cap".to_string());
        }
        for (pid, del) in &self.author_deletes {
            if pid != &del.post_id {
                return Err("board author_deletes map key mismatch".to_string());
            }
            let summary = self
                .threads
                .get(&del.thread_id)
                .ok_or_else(|| "board author delete targets missing thread".to_string())?;
            let target_post = if summary.op.post_id == *pid {
                &summary.op
            } else if let Some(rep) = summary.last_replies.iter().find(|r| r.post_id == *pid) {
                rep
            } else {
                return Err("board author delete targets missing post".to_string());
            };
            del.validate_against_post(scope, fork_origin, target_post)?;
        }
        if self.retracted_reports.len() > MAX_RETRACTED_REPORTS {
            return Err("retracted report set exceeds cap".to_string());
        }
        for (rid, ret) in &self.retracted_reports {
            if rid != &ret.report_id {
                return Err("retracted report map key mismatch".to_string());
            }
            ret.validate()?;
        }
        if self.reports.len() > MAX_REPORTS {
            return Err("report queue exceeds cap".to_string());
        }
        for (rid, rep) in &self.reports {
            if rid != &rep.report_id {
                return Err("report map key mismatch".to_string());
            }
            if let Some(ret) = self.retracted_reports.get(rid) {
                if ret.matches_report(rep) {
                    return Err("retracted report must not remain in report queue".to_string());
                }
            }
            rep.validate(scope)?;
        }
        Ok(())
    }

    pub fn enforce_caps(&mut self) {
        self.enforce_caps_inner(None, false);
    }

    pub fn enforce_caps_with_scope(&mut self, scope: [u8; 32], fork_origin: Option<[u8; 32]>) {
        self.enforce_caps_inner(Some((scope, fork_origin)), true);
    }

    fn enforce_caps_inner(
        &mut self,
        scope_opt: Option<([u8; 32], Option<[u8; 32]>)>,
        revalidate_crypto: bool,
    ) {
        // Strip any removed threads / posts / blocked media hashes, and (when scope
        // is known during merge/config update) deterministically prune posts that fail
        // the winning PoW epoch policy so CRDT merges always converge to valid bytes.
        let removed_threads = self.presidio.removed_threads.clone();
        let removed_posts = self.presidio.removed_posts.clone();
        let blocked_hashes = self.presidio.blocked_media_hashes.clone();
        let pow_nonce = self.config.pow_epoch_nonce;
        let gf_prefixes = self.config.grandfathered_post_prefixes.clone();
        let req_media_for_thread = self.config.require_media_for_thread;
        let op_pow_no_media = self.required_pow_for_post(true, false);
        let op_pow_media = self.required_pow_for_post(true, true);
        let rep_pow_no_media = self.required_pow_for_post(false, false);
        let rep_pow_media = self.required_pow_for_post(false, true);

        let mut inherited_posts: BTreeSet<[u8; 32]> = BTreeSet::new();
        self.threads.retain(|tid, t| {
            if removed_threads.contains(tid) {
                return false;
            }
            if let Some(m) = &t.op.media {
                if blocked_hashes.contains(&m.sha256) {
                    return false;
                }
            }
            if let Some((scope, fork_origin)) = scope_opt {
                if revalidate_crypto {
                    let req = if t.op.media.is_some() {
                        op_pow_media
                    } else {
                        op_pow_no_media
                    };
                    let is_gf = gf_prefixes.contains(&post_id_prefix(&t.op.post_id));
                    match t.op.validate_with_epoch_and_fork(
                        scope,
                        fork_origin,
                        req,
                        pow_nonce,
                        &gf_prefixes,
                    ) {
                        Ok(inherited) => {
                            if inherited {
                                inherited_posts.insert(t.op.post_id);
                            }
                            if !inherited && !is_gf && req_media_for_thread && t.op.media.is_none() {
                                return false;
                            }
                        }
                        Err(_) => return false,
                    }
                } else {
                    let inherited = t.op.is_inherited_from_fork(scope, fork_origin);
                    if inherited {
                        inherited_posts.insert(t.op.post_id);
                    }
                    let is_gf = gf_prefixes.contains(&post_id_prefix(&t.op.post_id));
                    if !inherited && !is_gf && req_media_for_thread && t.op.media.is_none() {
                        return false;
                    }
                }
            }
            t.last_replies.retain(|r| {
                if removed_posts.contains(&r.post_id) {
                    return false;
                }
                if r.media
                    .as_ref()
                    .is_some_and(|m| blocked_hashes.contains(&m.sha256))
                {
                    return false;
                }
                if let Some((scope, fork_origin)) = scope_opt {
                    if revalidate_crypto {
                        let req = if r.media.is_some() {
                            rep_pow_media
                        } else {
                            rep_pow_no_media
                        };
                        match r.validate_with_epoch_and_fork(
                            scope,
                            fork_origin,
                            req,
                            pow_nonce,
                            &gf_prefixes,
                        ) {
                            Ok(inherited) => {
                                if inherited {
                                    inherited_posts.insert(r.post_id);
                                }
                            }
                            Err(_) => return false,
                        }
                    } else if r.is_inherited_from_fork(scope, fork_origin) {
                        inherited_posts.insert(r.post_id);
                    }
                }
                true
            });
            t.last_replies
                .sort_by_key(|r| (r.created_at_ms, r.post_id));
            if t.last_replies.len() > MAX_PREVIEW_REPLIES {
                let drop_n = t.last_replies.len() - MAX_PREVIEW_REPLIES;
                t.last_replies.drain(0..drop_n);
            }
            true
        });

        let pinned_set: BTreeSet<[u8; 32]> = self.config.pinned_threads.iter().copied().collect();

        // Deterministic Activity-Budget Freeze enforcement during merge:
        // keep durable `epoch_media_ids` in sync with all active current-epoch
        // media posts so 3 plain text replies rotating `last_replies` can never
        // drop a media reply from epoch accounting.
        let cur_ep = self.presidio.epoch;
        let cap = self.config.freeze_after_media as usize;
        self.epoch_media_ids
            .retain(|pid| !removed_posts.contains(pid) && !removed_threads.contains(pid));
        for t in self.threads.values() {
            if t.op.media.is_some()
                && t.op.media_epoch == cur_ep
                && !inherited_posts.contains(&t.op.post_id)
            {
                self.epoch_media_ids.insert(t.op.post_id);
            }
            for r in &t.last_replies {
                if r.media.is_some()
                    && r.media_epoch == cur_ep
                    && !inherited_posts.contains(&r.post_id)
                {
                    self.epoch_media_ids.insert(r.post_id);
                }
            }
        }
        if self.epoch_media_ids.len() > cap {
            // Prioritize pinned media OPs first, then earliest/lowest post_ids deterministically.
            let pinned_media_ops: BTreeSet<[u8; 32]> = self
                .threads
                .values()
                .filter(|t| {
                    pinned_set.contains(&t.thread_id)
                        && t.op.media.is_some()
                        && t.op.media_epoch == cur_ep
                })
                .map(|t| t.op.post_id)
                .collect();
            let mut ordered: Vec<(bool, [u8; 32])> = self
                .epoch_media_ids
                .iter()
                .map(|pid| (!pinned_media_ops.contains(pid), *pid))
                .collect();
            ordered.sort();
            let kept: BTreeSet<[u8; 32]> = ordered.into_iter().take(cap).map(|(_, pid)| pid).collect();
            self.epoch_media_ids = kept.clone();
            self.threads.retain(|_, t| {
                !(t.op.media.is_some()
                    && t.op.media_epoch == cur_ep
                    && !kept.contains(&t.op.post_id))
            });
            for t in self.threads.values_mut() {
                t.last_replies.retain(|r| {
                    !(r.media.is_some()
                        && r.media_epoch == cur_ep
                        && !kept.contains(&r.post_id))
                });
            }
        }

        // Deterministic `max_threads` bump-order eviction (like 4chan catalog rotation),
        // protecting Owner-pinned sticky threads (`pinned_threads`) from eviction.
        let max_t = self.config.max_threads as usize;
        if self.threads.len() > max_t {
            let mut order: Vec<(bool, u64, [u8; 32])> = self
                .threads
                .iter()
                .map(|(tid, t)| (pinned_set.contains(tid), t.last_bump_ms, *tid))
                .collect();
            // Non-pinned (`false`) sort BEFORE pinned (`true`), so oldest non-pinned evict first.
            order.sort();
            let evict_n = order.len() - max_t;
            for (_, _, tid) in order.into_iter().take(evict_n) {
                self.threads.remove(&tid);
            }
        }

        // Prune stale or invalidated board post edits (e.g. target thread evicted,
        // preview reply rotated out, or concurrent earlier reply arrived before edit).
        let owner_id = identity_key_set_id(&self.config_owner_keys);
        let threads_ref = &self.threads;
        self.post_edits.retain(|pid, edit| {
            if pid != &edit.post_id {
                return false;
            }
            let Some(summary) = threads_ref.get(&edit.thread_id) else {
                return false;
            };
            let (target_post, first_later_ts) = if summary.op.post_id == *pid {
                let next_ts = summary.last_replies.iter().map(|r| r.created_at_ms).min();
                (&summary.op, next_ts)
            } else if let Some(rep) = summary.last_replies.iter().find(|r| r.post_id == *pid) {
                let next_ts = summary
                    .last_replies
                    .iter()
                    .filter(|o| (o.created_at_ms, o.post_id) > (rep.created_at_ms, rep.post_id))
                    .map(|o| o.created_at_ms)
                    .min();
                (rep, next_ts)
            } else {
                return false;
            };
            if let Some((scope, fork_origin)) = scope_opt {
                if revalidate_crypto {
                    edit.validate_against_post(scope, fork_origin, owner_id, target_post, first_later_ts)
                        .is_ok()
                } else if edit.kind == IbPostEditKindV1::AuthorQuickEdit {
                    first_later_ts.is_none_or(|next_ts| edit.edited_at_ms < next_ts)
                } else {
                    true
                }
            } else if edit.kind == IbPostEditKindV1::AuthorQuickEdit {
                first_later_ts.is_none_or(|next_ts| edit.edited_at_ms < next_ts)
            } else {
                true
            }
        });
        if self.post_edits.len() > MAX_BOARD_POST_EDITS {
            let mut order: Vec<(u64, [u8; 32])> = self
                .post_edits
                .iter()
                .map(|(pid, e)| (e.edited_at_ms, *pid))
                .collect();
            order.sort();
            let drop_n = order.len() - MAX_BOARD_POST_EDITS;
            for (_, pid) in order.into_iter().take(drop_n) {
                self.post_edits.remove(&pid);
            }
        }

        // Prune stale or invalidated author self-deletes (e.g. target thread evicted
        // or preview reply rotated out).
        let threads_ref_del = &self.threads;
        self.author_deletes.retain(|pid, del| {
            if pid != &del.post_id {
                return false;
            }
            let Some(summary) = threads_ref_del.get(&del.thread_id) else {
                return false;
            };
            let target_post = if summary.op.post_id == *pid {
                &summary.op
            } else if let Some(rep) = summary.last_replies.iter().find(|r| r.post_id == *pid) {
                rep
            } else {
                return false;
            };
            if let Some((scope, fork_origin)) = scope_opt {
                if revalidate_crypto {
                    del.validate_against_post(scope, fork_origin, target_post)
                        .is_ok()
                } else {
                    true
                }
            } else {
                true
            }
        });
        if self.author_deletes.len() > MAX_BOARD_AUTHOR_DELETES {
            let mut order: Vec<(u64, [u8; 32])> = self
                .author_deletes
                .iter()
                .map(|(pid, d)| (d.deleted_at_ms, *pid))
                .collect();
            order.sort();
            let drop_n = order.len() - MAX_BOARD_AUTHOR_DELETES;
            for (_, pid) in order.into_iter().take(drop_n) {
                self.author_deletes.remove(&pid);
            }
        }

        // Cap retracted_reports deterministically (keep latest `MAX_RETRACTED_REPORTS`).
        if self.retracted_reports.len() > MAX_RETRACTED_REPORTS {
            let mut order: Vec<(u64, [u8; 32])> = self
                .retracted_reports
                .iter()
                .map(|(rid, ret)| (ret.retracted_at_ms, *rid))
                .collect();
            order.sort();
            let evict_n = order.len() - MAX_RETRACTED_REPORTS;
            for (_, rid) in order.into_iter().take(evict_n) {
                self.retracted_reports.remove(&rid);
            }
        }

        // Cap reports deterministically (remove deleted threads & retracted reports, keep latest `MAX_REPORTS`).
        let retracted = &self.retracted_reports;
        let removed_t = &self.presidio.removed_threads;
        self.reports.retain(|rid, r| {
            !removed_t.contains(&r.thread_id)
                && !retracted.get(rid).is_some_and(|ret| ret.matches_report(r))
        });
        if self.reports.len() > MAX_REPORTS {
            let mut order: Vec<(u64, [u8; 32])> = self
                .reports
                .iter()
                .map(|(rid, r)| (r.created_at_ms, *rid))
                .collect();
            order.sort();
            let evict_n = order.len() - MAX_REPORTS;
            for (_, rid) in order.into_iter().take(evict_n) {
                self.reports.remove(&rid);
            }
        }
    }

    /// Commutative, idempotent merge of two valid board states.
    pub fn merge(
        &mut self,
        owner_founding: [u8; 32],
        salt: [u8; 16],
        fork_of: Option<[u8; 32]>,
        other: &Self,
    ) -> Result<(), String> {
        other.validate(owner_founding, salt, fork_of)?;
        // Higher config_version wins; tiebreak by canonical CBOR hash.
        if other.config_version > self.config_version
            || (other.config_version == self.config_version
                && encode_cbor(&other.config)? < encode_cbor(&self.config)?)
        {
            self.config = other.config.clone();
            self.config_version = other.config_version;
            self.config_owner_keys = other.config_owner_keys.clone();
            self.config_signature = other.config_signature.clone();
        }
        // Higher presidio epoch wins; tiebreak by (last_heartbeat_ms, last_signer).
        let prev_epoch = self.presidio.epoch;
        let other_epoch = other.presidio.epoch;
        if (other.presidio.epoch, other.presidio.last_heartbeat_ms, other.presidio.last_signer)
            > (self.presidio.epoch, self.presidio.last_heartbeat_ms, self.presidio.last_signer)
        {
            self.presidio = other.presidio.clone();
        }
        if other_epoch > prev_epoch {
            self.epoch_media_ids = other.epoch_media_ids.clone();
        } else if other_epoch == prev_epoch {
            self.epoch_media_ids.extend(other.epoch_media_ids.iter().copied());
        }
        self.created_at_ms = self.created_at_ms.min(other.created_at_ms);

        for (tid, ot) in &other.threads {
            match self.threads.get_mut(tid) {
                None => {
                    self.threads.insert(*tid, ot.clone());
                }
                Some(cur) => {
                    cur.reply_count = cur.reply_count.max(ot.reply_count);
                    cur.media_count = cur.media_count.max(ot.media_count);
                    cur.last_bump_ms = cur.last_bump_ms.max(ot.last_bump_ms);
                    cur.locked = cur.locked || ot.locked;
                    let mut by_id: BTreeMap<[u8; 32], IbPostV1> = BTreeMap::new();
                    for r in cur.last_replies.iter().chain(ot.last_replies.iter()) {
                        by_id.entry(r.post_id).or_insert_with(|| r.clone());
                    }
                    let mut merged_reps: Vec<IbPostV1> = by_id.into_values().collect();
                    merged_reps.sort_by_key(|r| (r.created_at_ms, r.post_id));
                    cur.last_replies = merged_reps;
                }
            }
        }
        for (rid, rep) in &other.reports {
            self.reports.entry(*rid).or_insert_with(|| rep.clone());
        }
        for (rid, ret) in &other.retracted_reports {
            match self.retracted_reports.get_mut(rid) {
                None => {
                    self.retracted_reports.insert(*rid, ret.clone());
                }
                Some(cur) => {
                    if (ret.retracted_at_ms, ret.pow_nonce) < (cur.retracted_at_ms, cur.pow_nonce) {
                        *cur = ret.clone();
                    }
                }
            }
        }
        merge_edit_map(&mut self.post_edits, &other.post_edits)?;
        merge_author_delete_map(&mut self.author_deletes, &other.author_deletes)?;
        let scope = board_scope_id(&owner_founding, &salt, fork_of);
        let fork_origin = self.config.fork_origin_scope;
        self.enforce_caps_with_scope(scope, fork_origin);
        Ok(())
    }

    /// Incremental merge assuming `self` was already validated by the Freenet node.
    /// Verifies every newly added or changed record in `other` (keyed by exact
    /// whole-struct equality, never by record ID alone) while skipping redundant
    /// hybrid PQ signature re-checks on unchanged records.
    pub fn merge_incremental(
        &mut self,
        owner_founding: [u8; 32],
        salt: [u8; 16],
        fork_of: Option<[u8; 32]>,
        other: &Self,
    ) -> Result<(), String> {
        let same_config = other.config_version == self.config_version
            && other.config == self.config
            && other.config_owner_keys == self.config_owner_keys
            && other.config_signature == self.config_signature;
        if !same_config {
            other.config.validate(&owner_founding)?;
            if fork_of.is_none() && other.config.fork_origin_scope.is_some() {
                return Err("fork_origin_scope is only allowed on forked boards".to_string());
            }
            if identity_key_set_id(&other.config_owner_keys) != owner_founding {
                return Err("board config_owner_keys do not match owner_founding".to_string());
            }
            let to_sign = ConfigToSign {
                owner_founding,
                salt,
                fork_of,
                config_version: other.config_version,
                config: &other.config,
            };
            let msg = encode_cbor(&to_sign)?;
            record_sig_verify();
            other
                .config_owner_keys
                .verify_exact(HYBRID_DEFAULT, IB_CONFIG_SIG_DOMAIN, &msg, &other.config_signature)
                .map_err(|e| format!("invalid board config signature: {e}"))?;
        }
        if !same_config || other.presidio != self.presidio {
            other.presidio.validate(&owner_founding, salt, &other.config)?;
        }

        let scope = board_scope_id(&owner_founding, &salt, fork_of);
        let fork_origin = other.config.fork_origin_scope;
        let same_policy = other.config.pow_bits_reply == self.config.pow_bits_reply
            && other.config.pow_bits_thread == self.config.pow_bits_thread
            && other.config.pow_bits_media == self.config.pow_bits_media
            && other.config.pow_epoch_nonce == self.config.pow_epoch_nonce
            && other.config.grandfathered_post_prefixes == self.config.grandfathered_post_prefixes
            && other.config.require_media_for_thread == self.config.require_media_for_thread
            && other.config.fork_origin_scope == self.config.fork_origin_scope;

        if other.threads.len() > other.config.max_threads as usize {
            return Err("thread count exceeds config.max_threads".to_string());
        }
        let mut active_epoch_media: BTreeSet<[u8; 32]> = BTreeSet::new();
        for pid in &other.epoch_media_ids {
            if other.presidio.removed_posts.contains(pid)
                || other.presidio.removed_threads.contains(pid)
            {
                return Err("removed post must not remain in epoch_media_ids".to_string());
            }
            active_epoch_media.insert(*pid);
        }
        for (tid, summary) in &other.threads {
            if tid != &summary.thread_id || summary.op.thread_id != *tid || !summary.op.is_op {
                return Err("thread summary key/op mismatch".to_string());
            }
            if other.presidio.removed_threads.contains(tid) {
                return Err("removed thread must not remain in board state".to_string());
            }
            let existing_t = self.threads.get(tid);
            let op_unchanged = same_policy && existing_t.is_some_and(|cur| cur.op == summary.op);
            let op_inherited = if op_unchanged {
                summary.op.is_inherited_from_fork(scope, fork_origin)
            } else {
                let op_gf = other
                    .config
                    .grandfathered_post_prefixes
                    .contains(&post_id_prefix(&summary.op.post_id));
                let inherited = summary.op.validate_with_epoch_and_fork(
                    scope,
                    fork_origin,
                    other.required_pow_for_post(true, summary.op.media.is_some()),
                    other.config.pow_epoch_nonce,
                    &other.config.grandfathered_post_prefixes,
                )?;
                if !inherited
                    && !op_gf
                    && other.config.require_media_for_thread
                    && summary.op.media.is_none()
                {
                    return Err("board requires media to open a new thread".to_string());
                }
                inherited
            };
            if let Some(m) = &summary.op.media {
                if other.presidio.blocked_media_hashes.contains(&m.sha256) {
                    return Err("blocked media hash present in thread OP".to_string());
                }
                if !op_inherited && summary.op.media_epoch == other.presidio.epoch {
                    active_epoch_media.insert(summary.op.post_id);
                }
            }
            if summary.last_replies.len() > MAX_PREVIEW_REPLIES {
                return Err("too many preview replies in thread summary".to_string());
            }
            for rep in &summary.last_replies {
                if rep.is_op || rep.thread_id != *tid {
                    return Err("invalid preview reply in thread summary".to_string());
                }
                if other.presidio.removed_posts.contains(&rep.post_id) {
                    return Err("removed post must not remain in preview replies".to_string());
                }
                let rep_unchanged = same_policy
                    && existing_t.is_some_and(|cur| cur.last_replies.contains(rep));
                let rep_inherited = if rep_unchanged {
                    rep.is_inherited_from_fork(scope, fork_origin)
                } else {
                    rep.validate_with_epoch_and_fork(
                        scope,
                        fork_origin,
                        other.required_pow_for_post(false, rep.media.is_some()),
                        other.config.pow_epoch_nonce,
                        &other.config.grandfathered_post_prefixes,
                    )?
                };
                if let Some(m) = &rep.media {
                    if other.presidio.blocked_media_hashes.contains(&m.sha256) {
                        return Err("blocked media hash present in preview reply".to_string());
                    }
                    if !rep_inherited && rep.media_epoch == other.presidio.epoch {
                        active_epoch_media.insert(rep.post_id);
                    }
                }
            }
        }
        if active_epoch_media.len() > other.config.freeze_after_media as usize {
            return Err(
                "activity-budget freeze: media uploads in current epoch exceed cap".to_string(),
            );
        }
        if other.post_edits.len() > MAX_BOARD_POST_EDITS {
            return Err("board post_edits exceeds cap".to_string());
        }
        for (pid, edit) in &other.post_edits {
            if pid != &edit.post_id {
                return Err("board post_edits map key mismatch".to_string());
            }
            let summary = other
                .threads
                .get(&edit.thread_id)
                .ok_or_else(|| "board post edit targets missing thread".to_string())?;
            let (target_post, first_later_ts) = if summary.op.post_id == *pid {
                let next_ts = summary.last_replies.iter().map(|r| r.created_at_ms).min();
                (&summary.op, next_ts)
            } else if let Some(rep) = summary.last_replies.iter().find(|r| r.post_id == *pid) {
                let next_ts = summary
                    .last_replies
                    .iter()
                    .filter(|o| (o.created_at_ms, o.post_id) > (rep.created_at_ms, rep.post_id))
                    .map(|o| o.created_at_ms)
                    .min();
                (rep, next_ts)
            } else {
                return Err("board post edit targets missing post".to_string());
            };
            let edit_unchanged = same_policy
                && self.post_edits.get(pid) == Some(edit)
                && self.threads.get(&edit.thread_id).is_some_and(|cur_t| {
                    cur_t.op == *target_post || cur_t.last_replies.contains(target_post)
                });
            if edit_unchanged {
                if edit.kind == IbPostEditKindV1::AuthorQuickEdit
                    && first_later_ts.is_some_and(|next_ts| edit.edited_at_ms >= next_ts)
                {
                    return Err("author quick edit superseded by earlier reply".to_string());
                }
            } else {
                edit.validate_against_post(
                    scope,
                    fork_origin,
                    owner_founding,
                    target_post,
                    first_later_ts,
                )?;
            }
        }
        if other.author_deletes.len() > MAX_BOARD_AUTHOR_DELETES {
            return Err("board author_deletes exceeds cap".to_string());
        }
        for (pid, del) in &other.author_deletes {
            if pid != &del.post_id {
                return Err("board author_deletes map key mismatch".to_string());
            }
            let summary = other
                .threads
                .get(&del.thread_id)
                .ok_or_else(|| "board author delete targets missing thread".to_string())?;
            let target_post = if summary.op.post_id == *pid {
                &summary.op
            } else if let Some(rep) = summary.last_replies.iter().find(|r| r.post_id == *pid) {
                rep
            } else {
                return Err("board author delete targets missing post".to_string());
            };
            let del_unchanged = same_policy
                && self.author_deletes.get(pid) == Some(del)
                && self.threads.get(&del.thread_id).is_some_and(|cur_t| {
                    cur_t.op == *target_post || cur_t.last_replies.contains(target_post)
                });
            if !del_unchanged {
                del.validate_against_post(scope, fork_origin, target_post)?;
            }
        }
        if other.retracted_reports.len() > MAX_RETRACTED_REPORTS {
            return Err("retracted report set exceeds cap".to_string());
        }
        for (rid, ret) in &other.retracted_reports {
            if rid != &ret.report_id {
                return Err("retracted report map key mismatch".to_string());
            }
            if self.retracted_reports.get(rid) != Some(ret) {
                ret.validate()?;
            }
        }
        if other.reports.len() > MAX_REPORTS {
            return Err("report queue exceeds cap".to_string());
        }
        for (rid, rep) in &other.reports {
            if rid != &rep.report_id {
                return Err("report map key mismatch".to_string());
            }
            if let Some(ret) = other.retracted_reports.get(rid) {
                if ret.matches_report(rep) {
                    return Err("retracted report must not remain in report queue".to_string());
                }
            }
            if self.reports.get(rid) != Some(rep) {
                rep.validate(scope)?;
            }
        }

        // All newly added/changed records in `other` are now verified; merge state.
        if other.config_version > self.config_version
            || (other.config_version == self.config_version
                && encode_cbor(&other.config)? < encode_cbor(&self.config)?)
        {
            self.config = other.config.clone();
            self.config_version = other.config_version;
            self.config_owner_keys = other.config_owner_keys.clone();
            self.config_signature = other.config_signature.clone();
        }
        let prev_epoch = self.presidio.epoch;
        let other_epoch = other.presidio.epoch;
        if (other.presidio.epoch, other.presidio.last_heartbeat_ms, other.presidio.last_signer)
            > (self.presidio.epoch, self.presidio.last_heartbeat_ms, self.presidio.last_signer)
        {
            self.presidio = other.presidio.clone();
        }
        if other_epoch > prev_epoch {
            self.epoch_media_ids = other.epoch_media_ids.clone();
        } else if other_epoch == prev_epoch {
            self.epoch_media_ids.extend(other.epoch_media_ids.iter().copied());
        }
        self.created_at_ms = self.created_at_ms.min(other.created_at_ms);

        for (tid, ot) in &other.threads {
            match self.threads.get_mut(tid) {
                None => {
                    self.threads.insert(*tid, ot.clone());
                }
                Some(cur) => {
                    cur.reply_count = cur.reply_count.max(ot.reply_count);
                    cur.media_count = cur.media_count.max(ot.media_count);
                    cur.last_bump_ms = cur.last_bump_ms.max(ot.last_bump_ms);
                    cur.locked = cur.locked || ot.locked;
                    let mut by_id: BTreeMap<[u8; 32], IbPostV1> = BTreeMap::new();
                    for r in cur.last_replies.iter().chain(ot.last_replies.iter()) {
                        by_id.entry(r.post_id).or_insert_with(|| r.clone());
                    }
                    let mut merged_reps: Vec<IbPostV1> = by_id.into_values().collect();
                    merged_reps.sort_by_key(|r| (r.created_at_ms, r.post_id));
                    cur.last_replies = merged_reps;
                }
            }
        }
        for (rid, rep) in &other.reports {
            self.reports.entry(*rid).or_insert_with(|| rep.clone());
        }
        for (rid, ret) in &other.retracted_reports {
            match self.retracted_reports.get_mut(rid) {
                None => {
                    self.retracted_reports.insert(*rid, ret.clone());
                }
                Some(cur) => {
                    if (ret.retracted_at_ms, ret.pow_nonce) < (cur.retracted_at_ms, cur.pow_nonce) {
                        *cur = ret.clone();
                    }
                }
            }
        }
        merge_edit_map(&mut self.post_edits, &other.post_edits)?;
        merge_author_delete_map(&mut self.author_deletes, &other.author_deletes)?;
        let winning_fork_origin = self.config.fork_origin_scope;
        self.enforce_caps_inner(Some((scope, winning_fork_origin)), !same_policy);
        Ok(())
    }
}

/// Signed Owner / Safety Mod moderation update for a standalone thread contract.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadModerationStateV1 {
    pub version: u64,
    pub locked: bool,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub removed_posts: BTreeSet<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub delegation: Option<SafetyModDelegationV1>,
    pub signer_keys: VerifyingKeySet,
    pub signature: SignatureSet,
    /// Optional legacy v1 `board_instance` carried forward on migration so historical
    /// thread moderation signatures keep verifying on v2.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_board_instance: Option<[u8; 32]>,
}

#[derive(Serialize)]
struct ThreadModToSign<'a> {
    board_instance: [u8; 32],
    thread_id: [u8; 32],
    version: u64,
    locked: bool,
    removed_posts: &'a BTreeSet<[u8; 32]>,
}

impl ThreadModerationStateV1 {
    pub fn sign(
        board_instance: [u8; 32],
        thread_id: [u8; 32],
        version: u64,
        locked: bool,
        removed_posts: BTreeSet<[u8; 32]>,
        delegation: Option<SafetyModDelegationV1>,
        signer_keys: VerifyingKeySet,
        signer_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let to_sign = ThreadModToSign {
            board_instance,
            thread_id,
            version,
            locked,
            removed_posts: &removed_posts,
        };
        let msg = encode_cbor(&to_sign)?;
        let signature = signer_sk
            .sign(IB_THREAD_MOD_SIG_DOMAIN, &msg)
            .map_err(|e| format!("thread mod sign failed: {e:?}"))?;
        Ok(Self {
            version,
            locked,
            removed_posts,
            delegation,
            signer_keys,
            signature,
            legacy_board_instance: None,
        })
    }

    pub fn validate(
        &self,
        board_instance: [u8; 32],
        owner_founding: [u8; 32],
        thread_id: [u8; 32],
    ) -> Result<(), String> {
        if self.removed_posts.len() > MAX_REMOVED_IDS {
            return Err("thread removed_posts exceeds cap".to_string());
        }
        let signer_id = identity_key_set_id(&self.signer_keys);
        if signer_id != owner_founding {
            let del = self
                .delegation
                .as_ref()
                .ok_or_else(|| "non-owner thread moderation requires SafetyModDelegationV1".to_string())?;
            del.verify_for_owner(&owner_founding, &owner_founding)?;
            if del.payload.mod_id != signer_id {
                return Err("thread moderation signer does not match delegation".to_string());
            }
        }
        let signed_board_instance = self.legacy_board_instance.unwrap_or(board_instance);
        let to_sign = ThreadModToSign {
            board_instance: signed_board_instance,
            thread_id,
            version: self.version,
            locked: self.locked,
            removed_posts: &self.removed_posts,
        };
        let msg = encode_cbor(&to_sign)?;
        self.signer_keys
            .verify_exact(HYBRID_DEFAULT, IB_THREAD_MOD_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid thread moderation signature: {e}"))
    }
}

/// Owner-signed versioned PoW policy for a standalone thread contract (v2).
/// Supersedes legacy monotonic `pow_bits.max(...)` so the Owner can freely raise
/// PoW during a raid AND lower it back down afterward without invalidating old posts.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ThreadPowPolicyV2 {
    pub version: u64,
    pub pow_bits_reply: u8,
    pub pow_bits_media: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_epoch_nonce: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    pub grandfathered_reply_prefixes: BTreeSet<[u8; 8]>,
    pub owner_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct ThreadPowToSign<'a> {
    board_scope: [u8; 32],
    thread_id: [u8; 32],
    version: u64,
    pow_bits_reply: u8,
    pow_bits_media: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pow_epoch_nonce: Option<[u8; 16]>,
    #[serde(default, skip_serializing_if = "BTreeSet::is_empty")]
    grandfathered_reply_prefixes: &'a BTreeSet<[u8; 8]>,
}

impl ThreadPowPolicyV2 {
    #[allow(clippy::too_many_arguments)]
    pub fn sign(
        board_scope: [u8; 32],
        thread_id: [u8; 32],
        version: u64,
        pow_bits_reply: u8,
        pow_bits_media: u8,
        pow_epoch_nonce: Option<[u8; 16]>,
        grandfathered_reply_prefixes: BTreeSet<[u8; 8]>,
        owner_keys: VerifyingKeySet,
        owner_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        if pow_bits_reply > MAX_POW_BITS || pow_bits_media > MAX_POW_BITS {
            return Err("invalid thread PoW policy bits".to_string());
        }
        if grandfathered_reply_prefixes.len() > MAX_GRANDFATHERED_PREFIXES {
            return Err("too many grandfathered thread prefixes".to_string());
        }
        let to_sign = ThreadPowToSign {
            board_scope,
            thread_id,
            version,
            pow_bits_reply,
            pow_bits_media,
            pow_epoch_nonce,
            grandfathered_reply_prefixes: &grandfathered_reply_prefixes,
        };
        let msg = encode_cbor(&to_sign)?;
        let signature = owner_sk
            .sign(IB_THREAD_POW_SIG_DOMAIN, &msg)
            .map_err(|e| format!("thread pow policy sign failed: {e:?}"))?;
        Ok(Self {
            version,
            pow_bits_reply,
            pow_bits_media,
            pow_epoch_nonce,
            grandfathered_reply_prefixes,
            owner_keys,
            signature,
        })
    }

    pub fn validate(
        &self,
        board_scope: [u8; 32],
        owner_founding: [u8; 32],
        thread_id: [u8; 32],
    ) -> Result<(), String> {
        if self.pow_bits_reply > MAX_POW_BITS || self.pow_bits_media > MAX_POW_BITS {
            return Err("invalid thread PoW policy bits".to_string());
        }
        if self.grandfathered_reply_prefixes.len() > MAX_GRANDFATHERED_PREFIXES {
            return Err("too many grandfathered thread prefixes".to_string());
        }
        if identity_key_set_id(&self.owner_keys) != owner_founding {
            return Err("thread PoW policy must be signed by board owner".to_string());
        }
        let to_sign = ThreadPowToSign {
            board_scope,
            thread_id,
            version: self.version,
            pow_bits_reply: self.pow_bits_reply,
            pow_bits_media: self.pow_bits_media,
            pow_epoch_nonce: self.pow_epoch_nonce,
            grandfathered_reply_prefixes: &self.grandfathered_reply_prefixes,
        };
        let msg = encode_cbor(&to_sign)?;
        self.owner_keys
            .verify_exact(HYBRID_DEFAULT, IB_THREAD_POW_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid thread PoW policy signature: {e}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbThreadStateV1 {
    pub board_scope: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_origin_scope: Option<[u8; 32]>,
    pub pow_bits_reply: u8,
    pub pow_bits_media: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub op: Option<IbPostV1>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub replies: BTreeMap<[u8; 32], IbPostV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub moderation: Option<ThreadModerationStateV1>,
    /// Owner-signed dynamic PoW policy (v2). When present, overrides legacy
    /// `pow_bits_reply`/`pow_bits_media` so PoW can be both raised and lowered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow_policy: Option<ThreadPowPolicyV2>,
    /// Latest verified post edit per `post_id` (v3: 5-min author quick edit
    /// before next reply, or unlimited owner pinned OP update).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub edits: BTreeMap<[u8; 32], IbPostEditV1>,
    /// Author-signed self-delete tombstones per `post_id` (v4).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub author_deletes: BTreeMap<[u8; 32], IbAuthorDeleteV1>,
}

impl IbThreadStateV1 {
    pub fn effective_pow_reply(&self) -> u8 {
        self.pow_policy
            .as_ref()
            .map(|p| p.pow_bits_reply)
            .unwrap_or(self.pow_bits_reply)
    }

    pub fn effective_pow_media(&self) -> u8 {
        self.pow_policy
            .as_ref()
            .map(|p| p.pow_bits_media)
            .unwrap_or(self.pow_bits_media)
    }

    pub fn effective_pow_epoch_nonce(&self) -> Option<[u8; 16]> {
        self.pow_policy.as_ref().and_then(|p| p.pow_epoch_nonce)
    }

    pub fn collect_current_post_prefixes(&self) -> BTreeSet<[u8; 8]> {
        let mut out = BTreeSet::new();
        if let Some(op) = &self.op {
            out.insert(post_id_prefix(&op.post_id));
        }
        for pid in self.replies.keys() {
            if out.len() >= MAX_GRANDFATHERED_PREFIXES {
                break;
            }
            out.insert(post_id_prefix(pid));
        }
        out
    }

    pub fn validate(
        &self,
        board_instance: [u8; 32],
        owner_founding: [u8; 32],
        thread_id: [u8; 32],
    ) -> Result<(), String> {
        if self.pow_bits_reply > MAX_POW_BITS || self.pow_bits_media > MAX_POW_BITS {
            return Err("invalid thread PoW bits".to_string());
        }
        if let Some(m) = &self.moderation {
            m.validate(board_instance, owner_founding, thread_id)?;
        }
        if let Some(p) = &self.pow_policy {
            p.validate(self.board_scope, owner_founding, thread_id)?;
        }
        let eff_reply = self.effective_pow_reply();
        let eff_media = self.effective_pow_media();
        let eff_nonce = self.effective_pow_epoch_nonce();
        let empty_gf = BTreeSet::new();
        let gf_prefixes = self
            .pow_policy
            .as_ref()
            .map(|p| &p.grandfathered_reply_prefixes)
            .unwrap_or(&empty_gf);

        if let Some(op) = &self.op {
            if !op.is_op || op.thread_id != thread_id {
                return Err("invalid thread OP".to_string());
            }
            if self.pow_policy.is_some() {
                // Once an Owner thread PoW policy is active, OP was created before the
                // raid/policy change; verify its full cryptographic signature and scope.
                op.validate_with_epoch_and_fork(
                    self.board_scope,
                    self.fork_origin_scope,
                    0,
                    None,
                    &{
                        let mut s = gf_prefixes.clone();
                        s.insert(post_id_prefix(&op.post_id));
                        s
                    },
                )?;
            } else {
                let req = if op.media.is_some() {
                    self.pow_bits_reply.max(self.pow_bits_media)
                } else {
                    self.pow_bits_reply
                };
                op.validate_with_fork_fallback(self.board_scope, self.fork_origin_scope, req)?;
            }
        }
        if self.replies.len() > MAX_REPLIES_PER_THREAD {
            return Err("thread reply count exceeds cap".to_string());
        }
        let removed = self.moderation.as_ref().map(|m| &m.removed_posts);
        for (pid, rep) in &self.replies {
            if pid != &rep.post_id || rep.is_op || rep.thread_id != thread_id {
                return Err("invalid reply in thread state".to_string());
            }
            if removed.is_some_and(|set| set.contains(pid)) {
                return Err("removed reply still present in thread state".to_string());
            }
            let req = if rep.media.is_some() {
                eff_reply.max(eff_media)
            } else {
                eff_reply
            };
            rep.validate_with_epoch_and_fork(
                self.board_scope,
                self.fork_origin_scope,
                req,
                eff_nonce,
                gf_prefixes,
            )?;
        }
        if self.edits.len() > MAX_THREAD_POST_EDITS {
            return Err("thread edits exceed cap".to_string());
        }
        for (pid, edit) in &self.edits {
            if pid != &edit.post_id || edit.thread_id != thread_id {
                return Err("thread edit key/thread mismatch".to_string());
            }
            let (target_post, first_later_ts) = if let Some(op) = self.op.as_ref().filter(|o| o.post_id == *pid) {
                let next_ts = self.replies.values().map(|r| r.created_at_ms).min();
                (op, next_ts)
            } else if let Some(rep) = self.replies.get(pid) {
                let next_ts = self
                    .replies
                    .values()
                    .filter(|o| (o.created_at_ms, o.post_id) > (rep.created_at_ms, rep.post_id))
                    .map(|o| o.created_at_ms)
                    .min();
                (rep, next_ts)
            } else {
                return Err("thread edit targets missing post".to_string());
            };
            edit.validate_against_post(
                self.board_scope,
                self.fork_origin_scope,
                owner_founding,
                target_post,
                first_later_ts,
            )?;
        }
        if self.author_deletes.len() > MAX_THREAD_AUTHOR_DELETES {
            return Err("thread author_deletes exceeds cap".to_string());
        }
        for (pid, del) in &self.author_deletes {
            if pid != &del.post_id || del.thread_id != thread_id {
                return Err("thread author delete key/thread mismatch".to_string());
            }
            let target_post = if let Some(op) = self.op.as_ref().filter(|o| o.post_id == *pid) {
                op
            } else if let Some(rep) = self.replies.get(pid) {
                rep
            } else {
                return Err("thread author delete targets missing post".to_string());
            };
            del.validate_against_post(self.board_scope, self.fork_origin_scope, target_post)?;
        }
        Ok(())
    }

    pub fn merge(
        &mut self,
        board_instance: [u8; 32],
        owner_founding: [u8; 32],
        thread_id: [u8; 32],
        other: &Self,
    ) -> Result<(), String> {
        other.validate(board_instance, owner_founding, thread_id)?;
        if self.fork_origin_scope.is_none() && other.fork_origin_scope.is_some() {
            self.fork_origin_scope = other.fork_origin_scope;
        }
        if self.op.is_none() && other.op.is_some() {
            self.op = other.op.clone();
        }
        self.pow_bits_reply = self.pow_bits_reply.max(other.pow_bits_reply);
        self.pow_bits_media = self.pow_bits_media.max(other.pow_bits_media);
        if let Some(op_pol) = &other.pow_policy {
            let take = match &self.pow_policy {
                None => true,
                Some(cp) => {
                    op_pol.version > cp.version
                        || (op_pol.version == cp.version
                            && encode_cbor(op_pol)? < encode_cbor(cp)?)
                }
            };
            if take {
                self.pow_policy = Some(op_pol.clone());
            }
        }
        if let Some(om) = &other.moderation {
            let take = match &self.moderation {
                None => true,
                Some(cm) => {
                    om.version > cm.version
                        || (om.version == cm.version && encode_cbor(om)? < encode_cbor(cm)?)
                }
            };
            if take {
                self.moderation = Some(om.clone());
            }
        }
        for (pid, rep) in &other.replies {
            self.replies.entry(*pid).or_insert_with(|| rep.clone());
        }
        if let Some(m) = &self.moderation {
            self.replies.retain(|pid, _| !m.removed_posts.contains(pid));
        }
        // Deterministically prune any reply failing the winning PoW policy so
        // CRDT merges always converge to identical, valid bytes.
        let eff_reply = self.effective_pow_reply();
        let eff_media = self.effective_pow_media();
        let eff_nonce = self.effective_pow_epoch_nonce();
        let empty_gf = BTreeSet::new();
        let gf_prefixes = self
            .pow_policy
            .as_ref()
            .map(|p| &p.grandfathered_reply_prefixes)
            .unwrap_or(&empty_gf);
        let board_scope = self.board_scope;
        let fork_origin = self.fork_origin_scope;
        self.replies.retain(|_, rep| {
            let req = if rep.media.is_some() {
                eff_reply.max(eff_media)
            } else {
                eff_reply
            };
            rep.validate_with_epoch_and_fork(board_scope, fork_origin, req, eff_nonce, gf_prefixes)
                .is_ok()
        });
        if self.replies.len() > MAX_REPLIES_PER_THREAD {
            let mut order: Vec<(u64, [u8; 32])> = self
                .replies
                .iter()
                .map(|(pid, r)| (r.created_at_ms, *pid))
                .collect();
            order.sort();
            for (_, pid) in order.into_iter().skip(MAX_REPLIES_PER_THREAD) {
                self.replies.remove(&pid);
            }
        }
        merge_edit_map(&mut self.edits, &other.edits)?;
        let op_ref = self.op.as_ref();
        let replies_ref = &self.replies;
        self.edits.retain(|pid, edit| {
            if pid != &edit.post_id || edit.thread_id != thread_id {
                return false;
            }
            let (target_post, first_later_ts) = if let Some(op) = op_ref.filter(|o| o.post_id == *pid) {
                let next_ts = replies_ref.values().map(|r| r.created_at_ms).min();
                (op, next_ts)
            } else if let Some(rep) = replies_ref.get(pid) {
                let next_ts = replies_ref
                    .values()
                    .filter(|o| (o.created_at_ms, o.post_id) > (rep.created_at_ms, rep.post_id))
                    .map(|o| o.created_at_ms)
                    .min();
                (rep, next_ts)
            } else {
                return false;
            };
            edit.validate_against_post(
                board_scope,
                fork_origin,
                owner_founding,
                target_post,
                first_later_ts,
            )
            .is_ok()
        });
        merge_author_delete_map(&mut self.author_deletes, &other.author_deletes)?;
        let op_ref_del = self.op.as_ref();
        let replies_ref_del = &self.replies;
        self.author_deletes.retain(|pid, del| {
            if pid != &del.post_id || del.thread_id != thread_id {
                return false;
            }
            let target_post = if let Some(op) = op_ref_del.filter(|o| o.post_id == *pid) {
                op
            } else if let Some(rep) = replies_ref_del.get(pid) {
                rep
            } else {
                return false;
            };
            del.validate_against_post(board_scope, fork_origin, target_post)
                .is_ok()
        });
        Ok(())
    }

    /// Incremental merge assuming `self` was already validated by the Freenet node.
    /// Verifies only newly added or changed records in `other` (keyed on exact
    /// whole-struct equality, never record ID alone), cutting per-reply host CPU
    /// from O(N) hybrid PQ signature checks to O(1).
    pub fn merge_incremental(
        &mut self,
        board_instance: [u8; 32],
        owner_founding: [u8; 32],
        thread_id: [u8; 32],
        other: &Self,
    ) -> Result<(), String> {
        if other.pow_bits_reply > MAX_POW_BITS || other.pow_bits_media > MAX_POW_BITS {
            return Err("invalid thread PoW bits".to_string());
        }
        if other.board_scope != self.board_scope {
            return Err("thread board_scope mismatch on merge".to_string());
        }
        if other.moderation != self.moderation {
            if let Some(m) = &other.moderation {
                m.validate(board_instance, owner_founding, thread_id)?;
            }
        }
        if other.pow_policy != self.pow_policy {
            if let Some(p) = &other.pow_policy {
                p.validate(other.board_scope, owner_founding, thread_id)?;
            }
        }
        let other_eff_reply = other.effective_pow_reply();
        let other_eff_media = other.effective_pow_media();
        let other_eff_nonce = other.effective_pow_epoch_nonce();
        let empty_gf = BTreeSet::new();
        let other_gf = other
            .pow_policy
            .as_ref()
            .map(|p| &p.grandfathered_reply_prefixes)
            .unwrap_or(&empty_gf);

        let self_gf = self
            .pow_policy
            .as_ref()
            .map(|p| &p.grandfathered_reply_prefixes)
            .unwrap_or(&empty_gf);
        let same_policy = other_eff_reply == self.effective_pow_reply()
            && other_eff_media == self.effective_pow_media()
            && other_eff_nonce == self.effective_pow_epoch_nonce()
            && other_gf == self_gf
            && other.fork_origin_scope == self.fork_origin_scope
            && other.pow_bits_reply == self.pow_bits_reply
            && other.pow_bits_media == self.pow_bits_media
            && other.pow_policy.is_some() == self.pow_policy.is_some();

        if let Some(op) = &other.op {
            if !op.is_op || op.thread_id != thread_id {
                return Err("invalid thread OP".to_string());
            }
            if !(same_policy && self.op.as_ref() == Some(op)) {
                if other.pow_policy.is_some() {
                    op.validate_with_epoch_and_fork(
                        other.board_scope,
                        other.fork_origin_scope,
                        0,
                        None,
                        &{
                            let mut s = other_gf.clone();
                            s.insert(post_id_prefix(&op.post_id));
                            s
                        },
                    )?;
                } else {
                    let req = if op.media.is_some() {
                        other.pow_bits_reply.max(other.pow_bits_media)
                    } else {
                        other.pow_bits_reply
                    };
                    op.validate_with_fork_fallback(
                        other.board_scope,
                        other.fork_origin_scope,
                        req,
                    )?;
                }
            }
        }
        if other.replies.len() > MAX_REPLIES_PER_THREAD {
            return Err("thread reply count exceeds cap".to_string());
        }
        let other_removed = other.moderation.as_ref().map(|m| &m.removed_posts);
        for (pid, rep) in &other.replies {
            if pid != &rep.post_id || rep.is_op || rep.thread_id != thread_id {
                return Err("invalid reply in thread state".to_string());
            }
            if other_removed.is_some_and(|set| set.contains(pid)) {
                return Err("removed reply still present in thread state".to_string());
            }
            if !(same_policy && self.replies.get(pid) == Some(rep)) {
                let req = if rep.media.is_some() {
                    other_eff_reply.max(other_eff_media)
                } else {
                    other_eff_reply
                };
                rep.validate_with_epoch_and_fork(
                    other.board_scope,
                    other.fork_origin_scope,
                    req,
                    other_eff_nonce,
                    other_gf,
                )?;
            }
        }
        if other.edits.len() > MAX_THREAD_POST_EDITS {
            return Err("thread edits exceed cap".to_string());
        }
        for (pid, edit) in &other.edits {
            if pid != &edit.post_id || edit.thread_id != thread_id {
                return Err("thread edit key/thread mismatch".to_string());
            }
            let (target_post, first_later_ts) =
                if let Some(op) = other.op.as_ref().filter(|o| o.post_id == *pid) {
                    let next_ts = other.replies.values().map(|r| r.created_at_ms).min();
                    (op, next_ts)
                } else if let Some(rep) = other.replies.get(pid) {
                    let next_ts = other
                        .replies
                        .values()
                        .filter(|o| (o.created_at_ms, o.post_id) > (rep.created_at_ms, rep.post_id))
                        .map(|o| o.created_at_ms)
                        .min();
                    (rep, next_ts)
                } else {
                    return Err("thread edit targets missing post".to_string());
                };
            let edit_unchanged = same_policy
                && self.edits.get(pid) == Some(edit)
                && (self.op.as_ref() == Some(target_post)
                    || self.replies.get(pid) == Some(target_post));
            if edit_unchanged {
                if edit.kind == IbPostEditKindV1::AuthorQuickEdit
                    && first_later_ts.is_some_and(|next_ts| edit.edited_at_ms >= next_ts)
                {
                    return Err("author quick edit superseded by earlier reply".to_string());
                }
            } else {
                edit.validate_against_post(
                    other.board_scope,
                    other.fork_origin_scope,
                    owner_founding,
                    target_post,
                    first_later_ts,
                )?;
            }
        }
        if other.author_deletes.len() > MAX_THREAD_AUTHOR_DELETES {
            return Err("thread author_deletes exceeds cap".to_string());
        }
        for (pid, del) in &other.author_deletes {
            if pid != &del.post_id || del.thread_id != thread_id {
                return Err("thread author delete key/thread mismatch".to_string());
            }
            let target_post = if let Some(op) = other.op.as_ref().filter(|o| o.post_id == *pid) {
                op
            } else if let Some(rep) = other.replies.get(pid) {
                rep
            } else {
                return Err("thread author delete targets missing post".to_string());
            };
            let del_unchanged = same_policy
                && self.author_deletes.get(pid) == Some(del)
                && (self.op.as_ref() == Some(target_post)
                    || self.replies.get(pid) == Some(target_post));
            if !del_unchanged {
                del.validate_against_post(other.board_scope, other.fork_origin_scope, target_post)?;
            }
        }

        // All newly added/changed records in `other` are now verified; merge into `self`.
        if self.fork_origin_scope.is_none() && other.fork_origin_scope.is_some() {
            self.fork_origin_scope = other.fork_origin_scope;
        }
        if self.op.is_none() && other.op.is_some() {
            self.op = other.op.clone();
        }
        self.pow_bits_reply = self.pow_bits_reply.max(other.pow_bits_reply);
        self.pow_bits_media = self.pow_bits_media.max(other.pow_bits_media);
        if let Some(op_pol) = &other.pow_policy {
            let take = match &self.pow_policy {
                None => true,
                Some(cp) => {
                    op_pol.version > cp.version
                        || (op_pol.version == cp.version
                            && encode_cbor(op_pol)? < encode_cbor(cp)?)
                }
            };
            if take {
                self.pow_policy = Some(op_pol.clone());
            }
        }
        if let Some(om) = &other.moderation {
            let take = match &self.moderation {
                None => true,
                Some(cm) => {
                    om.version > cm.version
                        || (om.version == cm.version && encode_cbor(om)? < encode_cbor(cm)?)
                }
            };
            if take {
                self.moderation = Some(om.clone());
            }
        }
        for (pid, rep) in &other.replies {
            self.replies.entry(*pid).or_insert_with(|| rep.clone());
        }
        if let Some(m) = &self.moderation {
            self.replies.retain(|pid, _| !m.removed_posts.contains(pid));
        }
        if !same_policy {
            let eff_reply = self.effective_pow_reply();
            let eff_media = self.effective_pow_media();
            let eff_nonce = self.effective_pow_epoch_nonce();
            let gf_prefixes = self
                .pow_policy
                .as_ref()
                .map(|p| &p.grandfathered_reply_prefixes)
                .unwrap_or(&empty_gf);
            let board_scope = self.board_scope;
            let fork_origin = self.fork_origin_scope;
            self.replies.retain(|_, rep| {
                let req = if rep.media.is_some() {
                    eff_reply.max(eff_media)
                } else {
                    eff_reply
                };
                rep.validate_with_epoch_and_fork(
                    board_scope,
                    fork_origin,
                    req,
                    eff_nonce,
                    gf_prefixes,
                )
                .is_ok()
            });
        }
        if self.replies.len() > MAX_REPLIES_PER_THREAD {
            let mut order: Vec<(u64, [u8; 32])> = self
                .replies
                .iter()
                .map(|(pid, r)| (r.created_at_ms, *pid))
                .collect();
            order.sort();
            for (_, pid) in order.into_iter().skip(MAX_REPLIES_PER_THREAD) {
                self.replies.remove(&pid);
            }
        }
        merge_edit_map(&mut self.edits, &other.edits)?;
        let op_ref = self.op.as_ref();
        let replies_ref = &self.replies;
        let board_scope = self.board_scope;
        let fork_origin = self.fork_origin_scope;
        self.edits.retain(|pid, edit| {
            if pid != &edit.post_id || edit.thread_id != thread_id {
                return false;
            }
            let (target_post, first_later_ts) =
                if let Some(op) = op_ref.filter(|o| o.post_id == *pid) {
                    let next_ts = replies_ref.values().map(|r| r.created_at_ms).min();
                    (op, next_ts)
                } else if let Some(rep) = replies_ref.get(pid) {
                    let next_ts = replies_ref
                        .values()
                        .filter(|o| (o.created_at_ms, o.post_id) > (rep.created_at_ms, rep.post_id))
                        .map(|o| o.created_at_ms)
                        .min();
                    (rep, next_ts)
                } else {
                    return false;
                };
            if same_policy {
                if edit.kind == IbPostEditKindV1::AuthorQuickEdit {
                    first_later_ts.is_none_or(|next_ts| edit.edited_at_ms < next_ts)
                } else {
                    true
                }
            } else {
                edit.validate_against_post(
                    board_scope,
                    fork_origin,
                    owner_founding,
                    target_post,
                    first_later_ts,
                )
                .is_ok()
            }
        });
        merge_author_delete_map(&mut self.author_deletes, &other.author_deletes)?;
        let op_ref_del = self.op.as_ref();
        let replies_ref_del = &self.replies;
        self.author_deletes.retain(|pid, del| {
            if pid != &del.post_id || del.thread_id != thread_id {
                return false;
            }
            let target_post = if let Some(op) = op_ref_del.filter(|o| o.post_id == *pid) {
                op
            } else if let Some(rep) = replies_ref_del.get(pid) {
                rep
            } else {
                return false;
            };
            if same_policy {
                true
            } else {
                del.validate_against_post(board_scope, fork_origin, target_post)
                    .is_ok()
            }
        });
        Ok(())
    }
}

/// One entry in the isolated Beta Imageboards directory (`ImageboardParamsV1::BetaDirectory`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbDirectoryEntryV1 {
    pub board_instance: [u8; 32],
    pub owner_founding: [u8; 32],
    pub salt: [u8; 16],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fork_of: Option<[u8; 32]>,
    pub slug: String,
    pub title: String,
    pub description: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub nsfw: bool,
    pub max_threads: u16,
    pub anonymity_mode: AnonymityMode,
    pub pow_bits_reply: u8,
    pub pow_bits_thread: u8,
    pub canary_window_days: u16,
    pub presidio_epoch: u64,
    pub last_heartbeat_ms: u64,
    #[serde(default, skip_serializing_if = "is_false")]
    pub media_frozen: bool,
    pub thread_count: u32,
    pub reply_count: u32,
    /// Native posts (threads + replies) created on THIS board (excluding inherited
    /// pre-fork snapshots). Used to enforce 4B anti-destruction delist rules.
    #[serde(default)]
    pub new_posts_since_creation: u32,
    /// Set by Owner when stepping down from an active board (4B).
    #[serde(default, skip_serializing_if = "is_false")]
    pub owner_stepped_down: bool,
    pub created_at_ms: u64,
    pub updated_at_ms: u64,
    pub pow_nonce: u64,
    pub owner_keys: VerifyingKeySet,
    pub signature: SignatureSet,
    /// Explicit 3-tier content rating (`General` / `Spicy` / `Nsfw`), omitted when `Unset` for v1 CBOR parity.
    #[serde(default, skip_serializing_if = "ContentRatingV2::is_unset")]
    pub content_rating: ContentRatingV2,
    /// True when the board defines optional rules text (v2).
    #[serde(default, skip_serializing_if = "is_false")]
    pub has_rules: bool,
}

#[derive(Serialize)]
struct DirEntryToSign<'a> {
    board_instance: [u8; 32],
    owner_founding: [u8; 32],
    salt: [u8; 16],
    fork_of: Option<[u8; 32]>,
    slug: &'a str,
    title: &'a str,
    description: &'a str,
    nsfw: bool,
    max_threads: u16,
    anonymity_mode: AnonymityMode,
    pow_bits_reply: u8,
    pow_bits_thread: u8,
    canary_window_days: u16,
    presidio_epoch: u64,
    last_heartbeat_ms: u64,
    media_frozen: bool,
    thread_count: u32,
    reply_count: u32,
    new_posts_since_creation: u32,
    owner_stepped_down: bool,
    created_at_ms: u64,
    updated_at_ms: u64,
    #[serde(default, skip_serializing_if = "ContentRatingV2::is_unset")]
    content_rating: ContentRatingV2,
    #[serde(default, skip_serializing_if = "is_false")]
    has_rules: bool,
}

impl IbDirectoryEntryV1 {
    pub fn effective_content_rating(&self) -> ContentRatingV2 {
        match self.content_rating {
            ContentRatingV2::Unset => {
                if self.nsfw {
                    ContentRatingV2::Nsfw
                } else {
                    ContentRatingV2::General
                }
            }
            explicit => explicit,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn sign_and_mine(
        board_instance: [u8; 32],
        owner_founding: [u8; 32],
        salt: [u8; 16],
        fork_of: Option<[u8; 32]>,
        board: &IbBoardStateV1,
        updated_at_ms: u64,
        owner_keys: VerifyingKeySet,
        owner_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let reply_count: u32 = board.threads.values().map(|t| t.reply_count).sum();
        let new_posts_since_creation = board.new_posts_count(owner_founding, salt, fork_of);
        let eff_rating = board.config.content_rating;
        let has_rules = !board.config.rules.trim().is_empty();
        let to_sign = DirEntryToSign {
            board_instance,
            owner_founding,
            salt,
            fork_of,
            slug: &board.config.slug,
            title: &board.config.title,
            description: &board.config.description,
            nsfw: board.config.nsfw || matches!(eff_rating, ContentRatingV2::Nsfw),
            max_threads: board.config.max_threads,
            anonymity_mode: board.config.anonymity_mode,
            pow_bits_reply: board.config.pow_bits_reply,
            pow_bits_thread: board.config.pow_bits_thread,
            canary_window_days: board.config.canary_window_days,
            presidio_epoch: board.presidio.epoch,
            last_heartbeat_ms: board.presidio.last_heartbeat_ms,
            media_frozen: board.is_media_frozen(),
            thread_count: board.threads.len() as u32,
            reply_count,
            new_posts_since_creation,
            owner_stepped_down: board.config.owner_stepped_down,
            created_at_ms: board.created_at_ms,
            updated_at_ms,
            content_rating: eff_rating,
            has_rules,
        };
        let msg = encode_cbor(&to_sign)?;
        let pow_nonce = mine_blake3_pow(IB_DIR_POW_DOMAIN, &board_instance, DIR_LISTING_POW_BITS);
        let signature = owner_sk
            .sign(IB_DIR_ENTRY_SIG_DOMAIN, &msg)
            .map_err(|e| format!("dir entry sign failed: {e:?}"))?;
        let entry = Self {
            board_instance,
            owner_founding,
            salt,
            fork_of,
            slug: board.config.slug.clone(),
            title: board.config.title.clone(),
            description: board.config.description.clone(),
            nsfw: board.config.nsfw || matches!(eff_rating, ContentRatingV2::Nsfw),
            max_threads: board.config.max_threads,
            anonymity_mode: board.config.anonymity_mode,
            pow_bits_reply: board.config.pow_bits_reply,
            pow_bits_thread: board.config.pow_bits_thread,
            canary_window_days: board.config.canary_window_days,
            presidio_epoch: board.presidio.epoch,
            last_heartbeat_ms: board.presidio.last_heartbeat_ms,
            media_frozen: board.is_media_frozen(),
            thread_count: board.threads.len() as u32,
            reply_count,
            new_posts_since_creation,
            owner_stepped_down: board.config.owner_stepped_down,
            created_at_ms: board.created_at_ms,
            updated_at_ms,
            pow_nonce,
            owner_keys,
            signature,
            content_rating: eff_rating,
            has_rules,
        };
        entry.validate()?;
        Ok(entry)
    }

    pub fn validate(&self) -> Result<(), String> {
        if !is_valid_slug(&self.slug) {
            return Err("invalid directory slug".to_string());
        }
        if self.title.trim().is_empty() || self.title.len() > MAX_TITLE_LEN {
            return Err("invalid directory title".to_string());
        }
        if self.description.len() > MAX_DESC_LEN {
            return Err("directory description too long".to_string());
        }
        if identity_key_set_id(&self.owner_keys) != self.owner_founding {
            return Err("directory entry owner_keys mismatch".to_string());
        }
        if !check_blake3_pow(
            IB_DIR_POW_DOMAIN,
            &self.board_instance,
            self.pow_nonce,
            DIR_LISTING_POW_BITS,
        ) {
            return Err("directory entry PoW insufficient".to_string());
        }
        let to_sign = DirEntryToSign {
            board_instance: self.board_instance,
            owner_founding: self.owner_founding,
            salt: self.salt,
            fork_of: self.fork_of,
            slug: &self.slug,
            title: &self.title,
            description: &self.description,
            nsfw: self.nsfw,
            max_threads: self.max_threads,
            anonymity_mode: self.anonymity_mode,
            pow_bits_reply: self.pow_bits_reply,
            pow_bits_thread: self.pow_bits_thread,
            canary_window_days: self.canary_window_days,
            presidio_epoch: self.presidio_epoch,
            last_heartbeat_ms: self.last_heartbeat_ms,
            media_frozen: self.media_frozen,
            thread_count: self.thread_count,
            reply_count: self.reply_count,
            new_posts_since_creation: self.new_posts_since_creation,
            owner_stepped_down: self.owner_stepped_down,
            created_at_ms: self.created_at_ms,
            updated_at_ms: self.updated_at_ms,
            content_rating: self.content_rating,
            has_rules: self.has_rules,
        };
        let msg = encode_cbor(&to_sign)?;
        self.owner_keys
            .verify_exact(HYBRID_DEFAULT, IB_DIR_ENTRY_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid directory entry signature: {e}"))
    }
}

/// Owner-signed tombstone to delist an empty / accidental board or fork from
/// `BetaDirectory`. Contract-enforced 4B anti-destruction rule: only honored
/// while `new_posts_since_creation == 0`; once community posts exist, delisting
/// is rejected and the Owner can only set `owner_stepped_down = true`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct IbDirectoryDelistTombstoneV1 {
    pub board_instance: [u8; 32],
    pub owner_founding: [u8; 32],
    pub delisted_at_ms: u64,
    pub owner_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

#[derive(Serialize)]
struct DirDelistToSign {
    board_instance: [u8; 32],
    owner_founding: [u8; 32],
    delisted_at_ms: u64,
}

impl IbDirectoryDelistTombstoneV1 {
    pub fn sign(
        board_instance: [u8; 32],
        owner_founding: [u8; 32],
        delisted_at_ms: u64,
        owner_keys: VerifyingKeySet,
        owner_sk: &SigningKeySet,
    ) -> Result<Self, String> {
        let to_sign = DirDelistToSign {
            board_instance,
            owner_founding,
            delisted_at_ms,
        };
        let msg = encode_cbor(&to_sign)?;
        let signature = owner_sk
            .sign(IB_DIR_DELIST_SIG_DOMAIN, &msg)
            .map_err(|e| format!("dir delist sign failed: {e:?}"))?;
        let t = Self {
            board_instance,
            owner_founding,
            delisted_at_ms,
            owner_keys,
            signature,
        };
        t.validate()?;
        Ok(t)
    }

    pub fn validate(&self) -> Result<(), String> {
        if identity_key_set_id(&self.owner_keys) != self.owner_founding {
            return Err("delist tombstone owner_keys mismatch".to_string());
        }
        let to_sign = DirDelistToSign {
            board_instance: self.board_instance,
            owner_founding: self.owner_founding,
            delisted_at_ms: self.delisted_at_ms,
        };
        let msg = encode_cbor(&to_sign)?;
        self.owner_keys
            .verify_exact(HYBRID_DEFAULT, IB_DIR_DELIST_SIG_DOMAIN, &msg, &self.signature)
            .map_err(|e| format!("invalid delist tombstone signature: {e}"))
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct IbDirectoryStateV1 {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub entries: BTreeMap<[u8; 32], IbDirectoryEntryV1>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub delisted: BTreeMap<[u8; 32], IbDirectoryDelistTombstoneV1>,
}

impl IbDirectoryStateV1 {
    pub fn validate(&self) -> Result<(), String> {
        if self.entries.len() > MAX_DIR_ENTRIES {
            return Err("directory entry count exceeds cap".to_string());
        }
        if self.delisted.len() > MAX_DIR_ENTRIES * 2 {
            return Err("directory delisted count exceeds cap".to_string());
        }
        for (k, v) in &self.entries {
            if k != &v.board_instance {
                return Err("directory key mismatch".to_string());
            }
            v.validate()?;
            if self.delisted.contains_key(k) {
                return Err("board cannot exist in both entries and delisted".to_string());
            }
        }
        for (k, t) in &self.delisted {
            if k != &t.board_instance {
                return Err("delisted tombstone key mismatch".to_string());
            }
            t.validate()?;
        }
        Ok(())
    }

    pub fn merge(&mut self, other: &Self) -> Result<(), String> {
        other.validate()?;
        // 1. Merge entries first, preserving the highest observed activity & freshness.
        for (k, v) in &other.entries {
            // If `k` is currently delisted, community activity (`new_posts_since_creation > 0`)
            // overrides the delist tombstone (4B anti-destruction!); otherwise delist stands.
            if self.delisted.contains_key(k) {
                if v.new_posts_since_creation > 0 {
                    self.delisted.remove(k);
                    self.entries.insert(*k, v.clone());
                }
                continue;
            }
            match self.entries.get(k) {
                Some(cur) => {
                    let cur_key = (
                        cur.new_posts_since_creation > 0,
                        cur.presidio_epoch,
                        cur.updated_at_ms,
                        cur.new_posts_since_creation,
                        cur.reply_count,
                    );
                    let inc_key = (
                        v.new_posts_since_creation > 0,
                        v.presidio_epoch,
                        v.updated_at_ms,
                        v.new_posts_since_creation,
                        v.reply_count,
                    );
                    if inc_key > cur_key {
                        self.entries.insert(*k, v.clone());
                    }
                }
                None => {
                    self.entries.insert(*k, v.clone());
                }
            }
        }
        // 2. Apply delist tombstones ONLY when the board has ZERO community posts (4B).
        for (k, t) in &other.delisted {
            if let Some(cur) = self.entries.get(k) {
                if cur.new_posts_since_creation > 0 || cur.owner_founding != t.owner_founding {
                    // Reject delist on active community or mismatched owner!
                    continue;
                }
                self.entries.remove(k);
            }
            match self.delisted.get(k) {
                Some(cur_t) if cur_t.delisted_at_ms >= t.delisted_at_ms => {}
                _ => {
                    self.delisted.insert(*k, t.clone());
                }
            }
        }
        if self.entries.len() > MAX_DIR_ENTRIES {
            let mut order: Vec<(u64, u32, [u8; 32])> = self
                .entries
                .iter()
                .map(|(k, v)| (v.last_heartbeat_ms, v.reply_count, *k))
                .collect();
            order.sort();
            let evict_n = order.len() - MAX_DIR_ENTRIES;
            for (_, _, k) in order.into_iter().take(evict_n) {
                self.entries.remove(&k);
            }
        }
        if self.delisted.len() > MAX_DIR_ENTRIES * 2 {
            let mut order: Vec<(u64, [u8; 32])> = self
                .delisted
                .iter()
                .map(|(k, t)| (t.delisted_at_ms, *k))
                .collect();
            order.sort();
            let evict_n = order.len() - MAX_DIR_ENTRIES * 2;
            for (_, k) in order.into_iter().take(evict_n) {
                self.delisted.remove(&k);
            }
        }
        Ok(())
    }

    /// Incremental merge assuming `self` was already validated by the Freenet node.
    /// Verifies only directory entries/delists not already byte-equal in `self`.
    pub fn merge_incremental(&mut self, other: &Self) -> Result<(), String> {
        if other.entries.len() > MAX_DIR_ENTRIES {
            return Err("beta directory exceeds cap".to_string());
        }
        if other.delisted.len() > MAX_DIR_ENTRIES * 2 {
            return Err("beta directory delisted set exceeds cap".to_string());
        }
        for (k, v) in &other.entries {
            if k != &v.board_instance {
                return Err("directory entry key mismatch".to_string());
            }
            if self.entries.get(k) != Some(v) {
                v.validate()?;
            }
        }
        for (k, t) in &other.delisted {
            if k != &t.board_instance {
                return Err("directory delist key mismatch".to_string());
            }
            if self.delisted.get(k) != Some(t) {
                t.validate()?;
            }
        }
        for (k, v) in &other.entries {
            if self.delisted.contains_key(k) {
                if v.new_posts_since_creation > 0 {
                    self.delisted.remove(k);
                    self.entries.insert(*k, v.clone());
                }
                continue;
            }
            match self.entries.get(k) {
                Some(cur) => {
                    let cur_key = (
                        cur.new_posts_since_creation > 0,
                        cur.presidio_epoch,
                        cur.updated_at_ms,
                        cur.new_posts_since_creation,
                        cur.reply_count,
                    );
                    let inc_key = (
                        v.new_posts_since_creation > 0,
                        v.presidio_epoch,
                        v.updated_at_ms,
                        v.new_posts_since_creation,
                        v.reply_count,
                    );
                    if inc_key > cur_key {
                        self.entries.insert(*k, v.clone());
                    }
                }
                None => {
                    self.entries.insert(*k, v.clone());
                }
            }
        }
        for (k, t) in &other.delisted {
            if let Some(cur) = self.entries.get(k) {
                if cur.new_posts_since_creation > 0 || cur.owner_founding != t.owner_founding {
                    continue;
                }
                self.entries.remove(k);
            }
            match self.delisted.get(k) {
                Some(cur_t) if cur_t.delisted_at_ms >= t.delisted_at_ms => {}
                _ => {
                    self.delisted.insert(*k, t.clone());
                }
            }
        }
        if self.entries.len() > MAX_DIR_ENTRIES {
            let mut order: Vec<(u64, u32, [u8; 32])> = self
                .entries
                .iter()
                .map(|(k, v)| (v.last_heartbeat_ms, v.reply_count, *k))
                .collect();
            order.sort();
            let evict_n = order.len() - MAX_DIR_ENTRIES;
            for (_, _, k) in order.into_iter().take(evict_n) {
                self.entries.remove(&k);
            }
        }
        if self.delisted.len() > MAX_DIR_ENTRIES * 2 {
            let mut order: Vec<(u64, [u8; 32])> = self
                .delisted
                .iter()
                .map(|(k, t)| (t.delisted_at_ms, *k))
                .collect();
            order.sort();
            let evict_n = order.len() - MAX_DIR_ENTRIES * 2;
            for (_, k) in order.into_iter().take(evict_n) {
                self.delisted.remove(&k);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ImageboardStateV1 {
    BetaDirectory(IbDirectoryStateV1),
    Board(IbBoardStateV1),
    Thread(IbThreadStateV1),
}

impl ImageboardStateV1 {
    pub fn validate(&self, params: &ImageboardParamsV1) -> Result<(), String> {
        params.verify()?;
        match (params, self) {
            (ImageboardParamsV1::BetaDirectory { .. }, Self::BetaDirectory(d)) => d.validate(),
            (
                ImageboardParamsV1::Board {
                    owner_founding,
                    salt,
                    fork_of,
                    ..
                },
                Self::Board(b),
            ) => b.validate(*owner_founding, *salt, *fork_of),
            (
                ImageboardParamsV1::Thread {
                    board_instance,
                    owner_founding,
                    thread_id,
                    ..
                },
                Self::Thread(t),
            ) => t.validate(*board_instance, *owner_founding, *thread_id),
            _ => Err("imageboard state variant does not match contract parameters".to_string()),
        }
    }

    pub fn merge(&mut self, params: &ImageboardParamsV1, other: &Self) -> Result<(), String> {
        other.validate(params)?;
        match (params, self, other) {
            (
                ImageboardParamsV1::BetaDirectory { .. },
                Self::BetaDirectory(a),
                Self::BetaDirectory(b),
            ) => a.merge(b),
            (
                ImageboardParamsV1::Board {
                    owner_founding,
                    salt,
                    fork_of,
                    ..
                },
                Self::Board(a),
                Self::Board(b),
            ) => a.merge(*owner_founding, *salt, *fork_of, b),
            (
                ImageboardParamsV1::Thread {
                    board_instance,
                    owner_founding,
                    thread_id,
                    ..
                },
                Self::Thread(a),
                Self::Thread(b),
            ) => a.merge(*board_instance, *owner_founding, *thread_id, b),
            _ => Err("mismatched imageboard state variants on merge".to_string()),
        }
    }

    /// Incremental merge assuming `self` was already validated by the Freenet node.
    pub fn merge_incremental(
        &mut self,
        params: &ImageboardParamsV1,
        other: &Self,
    ) -> Result<(), String> {
        params.verify()?;
        match (params, self, other) {
            (
                ImageboardParamsV1::BetaDirectory { .. },
                Self::BetaDirectory(a),
                Self::BetaDirectory(b),
            ) => a.merge_incremental(b),
            (
                ImageboardParamsV1::Board {
                    owner_founding,
                    salt,
                    fork_of,
                    ..
                },
                Self::Board(a),
                Self::Board(b),
            ) => a.merge_incremental(*owner_founding, *salt, *fork_of, b),
            (
                ImageboardParamsV1::Thread {
                    board_instance,
                    owner_founding,
                    thread_id,
                    ..
                },
                Self::Thread(a),
                Self::Thread(b),
            ) => a.merge_incremental(*board_instance, *owner_founding, *thread_id, b),
            _ => Err("mismatched imageboard state variants on merge".to_string()),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_keys(seed: u8) -> (SigningKeySet, VerifyingKeySet, [u8; 32]) {
        let sk = SigningKeySet::from_seed(&[seed; 32], HYBRID_DEFAULT).unwrap();
        let vk = sk.verifying_keys();
        let id = identity_key_set_id(&vk);
        (sk, vk, id)
    }

    fn sample_config(max_threads: u16, freeze: u16) -> BoardConfigV1 {
        BoardConfigV1 {
            slug: "tech".into(),
            title: "Technology".into(),
            description: "P2P & Rust".into(),
            nsfw: false,
            max_threads,
            bump_limit: 300,
            require_media_for_thread: false,
            anonymity_mode: AnonymityMode::PerThreadId,
            pow_bits_reply: 4,
            pow_bits_thread: 4,
            pow_bits_media: 4,
            quarantine_after_media: freeze.saturating_sub(1).max(1),
            freeze_after_media: freeze,
            canary_window_days: 14,
            safety_mod_quorum: 1,
            safety_mods: Vec::new(),
            owner_stepped_down: false,
            fork_origin_scope: None,
            rules: String::new(),
            content_rating: ContentRatingV2::Unset,
            allow_tripcodes: None,
            per_thread_ids: None,
            pinned_threads: Vec::new(),
            pow_epoch: 0,
            pow_epoch_nonce: None,
            grandfathered_post_prefixes: BTreeSet::new(),
        }
    }

    #[test]
    fn activity_budget_freeze_and_presidio_epoch_reset() {
        let (owner_sk, owner_vk, owner_id) = mk_keys(0x11);
        let (mod_sk, mod_vk, mod_id) = mk_keys(0x22);
        let (anon_sk, _, _) = mk_keys(0x33);
        let salt = [7u8; 16];
        let mut cfg = sample_config(20, 2);
        let del = SafetyModDelegationV1::sign(
            SafetyModDelegationPayloadV1 {
                board_owner_founding: owner_id,
                mod_id,
                quorum_required: 1,
                issued_epoch: 1,
                label: "Mod1".into(),
            },
            OwnerDelegatorRole::OwnerFounding,
            owner_vk.clone(),
            &owner_sk,
        )
        .unwrap();
        cfg.safety_mods.push(del);

        let mut board =
            IbBoardStateV1::sign_new(owner_id, salt, None, cfg, 1_000, owner_vk, &owner_sk).unwrap();
        let scope = board_scope_id(&owner_id, &salt, None);

        // Add 2 media threads in epoch 1 (hits freeze_after_media = 2)
        for i in 0u8..2 {
            let tid = [i + 1; 32];
            let media = MediaRefV2 {
                instance: [i + 10; 32],
                sha256: [i + 20; 32],
                filename: format!("clip{i}.webm"),
                mime: "video/webm".into(),
                width: 640,
                height: 360,
                total_bytes: 500_000,
                sealed: false,
                nsfw: false,
                thumb_webp: None,
            };
            let op = IbPostV1::sign_and_mine(
                scope,
                tid,
                true,
                None,
                format!("Thread {i}"),
                "body".into(),
                Some(media),
                1,
                false,
                2_000 + i as u64,
                4,
                &anon_sk,
            )
            .unwrap();
            board.threads.insert(
                tid,
                IbThreadSummaryV1 {
                    thread_id: tid,
                    op,
                    last_replies: Vec::new(),
                    reply_count: 0,
                    media_count: 1,
                    last_bump_ms: 2_000 + i as u64,
                    locked: false,
                },
            );
        }
        assert!(board.is_media_frozen());
        board.validate(owner_id, salt, None).unwrap();

        // A 3rd media upload in epoch 1 MUST fail validation!
        let mut over = board.clone();
        let tid3 = [3u8; 32];
        let media3 = MediaRefV2 {
            instance: [30u8; 32],
            sha256: [40u8; 32],
            filename: "raid.mp4".into(),
            mime: "video/mp4".into(),
            width: 640,
            height: 360,
            total_bytes: 900_000,
            sealed: false,
            nsfw: false,
            thumb_webp: None,
        };
        let op3 = IbPostV1::sign_and_mine(
            scope,
            tid3,
            true,
            None,
            "Raid".into(),
            "spam".into(),
            Some(media3),
            1,
            false,
            3_000,
            4,
            &anon_sk,
        )
        .unwrap();
        over.threads.insert(
            tid3,
            IbThreadSummaryV1 {
                thread_id: tid3,
                op: op3,
                last_replies: Vec::new(),
                reply_count: 0,
                media_count: 1,
                last_bump_ms: 3_000,
                locked: false,
            },
        );
        assert!(over.validate(owner_id, salt, None).is_err());

        // Delegated Safety Mod removes thread 2, blocks its hash, and advances presidio_epoch -> 2
        let mut removed_t = BTreeSet::new();
        removed_t.insert([2u8; 32]);
        let mut blocked = BTreeSet::new();
        blocked.insert([21u8; 32]);
        board.presidio = PresidioStateV1::sign(
            owner_id,
            salt,
            2,
            5_000,
            removed_t,
            BTreeSet::new(),
            blocked,
            mod_vk,
            &mod_sk,
        )
        .unwrap();
        board.enforce_caps();
        assert!(!board.is_media_frozen());
        assert_eq!(board.threads.len(), 1);
        board.validate(owner_id, salt, None).unwrap();
    }

    #[test]
    fn board_merge_is_commutative_idempotent_and_enforces_max_threads() {
        let (owner_sk, owner_vk, owner_id) = mk_keys(0x11);
        let (anon_sk, _, _) = mk_keys(0x44);
        let salt = [9u8; 16];
        let cfg = sample_config(10, 50);
        let base = IbBoardStateV1::sign_new(owner_id, salt, None, cfg, 1_000, owner_vk, &owner_sk)
            .unwrap();
        let scope = board_scope_id(&owner_id, &salt, None);

        let mut s1 = base.clone();
        let mut s2 = base;
        for i in 0u8..8 {
            let tid = [i + 1; 32];
            let op = IbPostV1::sign_and_mine(
                scope,
                tid,
                true,
                None,
                format!("A{i}"),
                "text".into(),
                None,
                1,
                false,
                1000 + i as u64,
                4,
                &anon_sk,
            )
            .unwrap();
            s1.threads.insert(
                tid,
                IbThreadSummaryV1 {
                    thread_id: tid,
                    op,
                    last_replies: Vec::new(),
                    reply_count: 0,
                    media_count: 0,
                    last_bump_ms: 1000 + i as u64,
                    locked: false,
                },
            );
        }
        for i in 8u8..16 {
            let tid = [i + 1; 32];
            let op = IbPostV1::sign_and_mine(
                scope,
                tid,
                true,
                None,
                format!("B{i}"),
                "text".into(),
                None,
                1,
                false,
                1000 + i as u64,
                4,
                &anon_sk,
            )
            .unwrap();
            s2.threads.insert(
                tid,
                IbThreadSummaryV1 {
                    thread_id: tid,
                    op,
                    last_replies: Vec::new(),
                    reply_count: 0,
                    media_count: 0,
                    last_bump_ms: 1000 + i as u64,
                    locked: false,
                },
            );
        }

        let mut ab = s1.clone();
        ab.merge(owner_id, salt, None, &s2).unwrap();
        let mut ba = s2.clone();
        ba.merge(owner_id, salt, None, &s1).unwrap();
        assert_eq!(ab, ba);
        assert_eq!(ab.threads.len(), 10); // Deterministic rotation capped at max_threads = 10

        let snap = ab.clone();
        ab.merge(owner_id, salt, None, &snap).unwrap();
        assert_eq!(ab, snap);
    }

    #[test]
    fn fork_inherits_verifiable_parent_threads_and_4b_blocks_delist_on_active_community() {
        let (orig_sk, orig_vk, orig_id) = mk_keys(0x11);
        let (fork_sk, fork_vk, fork_id) = mk_keys(0x22);
        let (anon_sk, _, _) = mk_keys(0x33);
        let orig_salt = [1u8; 16];
        let orig_scope = board_scope_id(&orig_id, &orig_salt, None);

        // Create original board with 1 thread + WebP video thumbnail
        let tid = [0xAA; 32];
        let mut fake_webp = b"RIFF\x10\x00\x00\x00WEBPVP8 ".to_vec();
        fake_webp.extend_from_slice(&[0u8; 8]);
        let media = MediaRefV2 {
            instance: [5u8; 32],
            sha256: [6u8; 32],
            filename: "demo.webm".into(),
            mime: "video/webm".into(),
            width: 640,
            height: 360,
            total_bytes: 120_000,
            sealed: false,
            nsfw: false,
            thumb_webp: Some(fake_webp),
        };
        let orig_op = IbPostV1::sign_and_mine(
            orig_scope,
            tid,
            true,
            None,
            "Inherited Thread".into(),
            "Original post".into(),
            Some(media),
            1,
            false,
            1_000,
            4,
            &anon_sk,
        )
        .unwrap();

        // Create fork inheriting the original thread
        let fork_inst = [0xBB; 32];
        let orig_inst = [0xCC; 32];
        let fork_salt = [2u8; 16];
        let mut fork_cfg = sample_config(50, 20);
        fork_cfg.fork_origin_scope = Some(orig_scope);
        let mut fork_board = IbBoardStateV1::sign_new(
            fork_id,
            fork_salt,
            Some(orig_inst),
            fork_cfg,
            2_000,
            fork_vk.clone(),
            &fork_sk,
        )
        .unwrap();
        fork_board.threads.insert(
            tid,
            IbThreadSummaryV1 {
                thread_id: tid,
                op: orig_op.clone(),
                last_replies: Vec::new(),
                reply_count: 0,
                media_count: 1,
                last_bump_ms: 1_000,
                locked: false,
            },
        );
        fork_board.validate(fork_id, fork_salt, Some(orig_inst)).unwrap();
        // Brand-new fork with ONLY inherited threads has 0 native posts -> CAN be delisted!
        assert_eq!(fork_board.new_posts_count(fork_id, fork_salt, Some(orig_inst)), 0);

        let entry_empty = IbDirectoryEntryV1::sign_and_mine(
            fork_inst,
            fork_id,
            fork_salt,
            Some(orig_inst),
            &fork_board,
            2_000,
            fork_vk.clone(),
            &fork_sk,
        )
        .unwrap();
        let tomb = IbDirectoryDelistTombstoneV1::sign(
            fork_inst,
            fork_id,
            2_500,
            fork_vk.clone(),
            &fork_sk,
        )
        .unwrap();

        let mut dir_a = IbDirectoryStateV1::default();
        dir_a.entries.insert(fork_inst, entry_empty);
        let mut dir_b = IbDirectoryStateV1::default();
        dir_b.delisted.insert(fork_inst, tomb.clone());
        let mut ab = dir_a.clone();
        ab.merge(&dir_b).unwrap();
        let mut ba = dir_b.clone();
        ba.merge(&dir_a).unwrap();
        assert_eq!(ab, ba);
        assert!(ab.entries.is_empty());
        assert!(ab.delisted.contains_key(&fork_inst));

        // Now someone posts a native reply on the inherited thread on the fork!
        let fork_scope = board_scope_id(&fork_id, &fork_salt, Some(orig_inst));
        let fork_reply = IbPostV1::sign_and_mine(
            fork_scope,
            tid,
            false,
            None,
            String::new(),
            "New reply on the fork!".into(),
            None,
            1,
            false,
            3_000,
            4,
            &anon_sk,
        )
        .unwrap();
        fork_board.threads.get_mut(&tid).unwrap().last_replies.push(fork_reply);
        fork_board.threads.get_mut(&tid).unwrap().reply_count = 1;
        fork_board.validate(fork_id, fork_salt, Some(orig_inst)).unwrap();
        assert_eq!(fork_board.new_posts_count(fork_id, fork_salt, Some(orig_inst)), 1);

        let entry_active = IbDirectoryEntryV1::sign_and_mine(
            fork_inst,
            fork_id,
            fork_salt,
            Some(orig_inst),
            &fork_board,
            3_000,
            fork_vk,
            &fork_sk,
        )
        .unwrap();
        let mut dir_active = IbDirectoryStateV1::default();
        dir_active.entries.insert(fork_inst, entry_active);
        let mut merged1 = dir_active.clone();
        merged1.merge(&dir_b).unwrap();
        let mut merged2 = dir_b.clone();
        merged2.merge(&dir_active).unwrap();
        assert_eq!(merged1, merged2);
        // 4B: Active community CANNOT be delisted!
        assert!(merged1.entries.contains_key(&fork_inst));
        assert!(!merged1.delisted.contains_key(&fork_inst));
        let _ = (orig_sk, orig_vk);
    }

    #[test]
    fn v2_pow_raise_and_lower_with_grandfathering_and_thread_policy() {
        let (owner_sk, owner_vk, owner_id) = mk_keys(0x11);
        let (anon_sk, _, _) = mk_keys(0x55);
        let salt = [0x42; 16];
        let scope = board_scope_id(&owner_id, &salt, None);

        let cfg = sample_config(20, 50); // initial PoW = 4 bits
        let mut board =
            IbBoardStateV1::sign_new(owner_id, salt, None, cfg, 1_000, owner_vk.clone(), &owner_sk)
                .unwrap();

        // Post an OP at 4 bits before the raid
        let tid = [0x10; 32];
        let op_old = IbPostV1::sign_and_mine(
            scope,
            tid,
            true,
            None,
            "Pre-raid thread".into(),
            "hello".into(),
            None,
            1,
            false,
            2_000,
            4,
            &anon_sk,
        )
        .unwrap();
        let rep_old = IbPostV1::sign_and_mine(
            scope,
            tid,
            false,
            None,
            String::new(),
            "old reply".into(),
            None,
            1,
            false,
            2_100,
            4,
            &anon_sk,
        )
        .unwrap();
        board.threads.insert(
            tid,
            IbThreadSummaryV1 {
                thread_id: tid,
                op: op_old.clone(),
                last_replies: vec![rep_old.clone()],
                reply_count: 1,
                media_count: 0,
                last_bump_ms: 2_100,
                locked: false,
            },
        );
        board.validate(owner_id, salt, None).unwrap();

        // Owner activates Raid Mode: raises PoW to 12 bits + fresh epoch nonce + grandfathers existing posts
        let mut raid_cfg = board.config.clone();
        let raid_nonce = [0x99; 16];
        raid_cfg.pow_bits_thread = 12;
        raid_cfg.pow_bits_reply = 12;
        raid_cfg.pow_bits_media = 12;
        raid_cfg.pow_epoch = 1;
        raid_cfg.pow_epoch_nonce = Some(raid_nonce);
        raid_cfg.grandfathered_post_prefixes = board.collect_current_post_prefixes();

        let mut board_raid = board.clone();
        board_raid
            .sign_config_update(owner_id, salt, None, raid_cfg, owner_vk.clone(), &owner_sk)
            .unwrap();
        board_raid.validate(owner_id, salt, None).unwrap();

        // A pre-mined / un-nonced reply from a spammer MUST be rejected during the raid!
        let mut board_spam = board_raid.clone();
        let spam_rep = IbPostV1::sign_and_mine(
            scope,
            tid,
            false,
            None,
            String::new(),
            "premined spam".into(),
            None,
            1,
            false,
            1_500, // even if backdated!
            12,
            &anon_sk,
        )
        .unwrap();
        board_spam
            .threads
            .get_mut(&tid)
            .unwrap()
            .last_replies
            .push(spam_rep);
        assert!(board_spam.validate(owner_id, salt, None).is_err());

        // A valid reply mined with raid_nonce at 12 bits SUCCEEDS!
        let rep_raid = IbPostV1::sign_and_mine_with_epoch(
            scope,
            tid,
            false,
            None,
            String::new(),
            "legit raid reply".into(),
            None,
            1,
            false,
            3_000,
            12,
            Some(raid_nonce),
            &anon_sk,
        )
        .unwrap();
        let mut board_with_raid_rep = board_raid.clone();
        board_with_raid_rep
            .threads
            .get_mut(&tid)
            .unwrap()
            .last_replies
            .push(rep_raid.clone());
        board_with_raid_rep.validate(owner_id, salt, None).unwrap();

        // CRDT merge between stale pre-raid peer (with an un-grandfathered late 4-bit post) and raid peer converges commutatively!
        let mut stale_peer = board.clone();
        let late_low_pow_tid = [0xEE; 32];
        let late_low_op = IbPostV1::sign_and_mine(
            scope,
            late_low_pow_tid,
            true,
            None,
            "Late low PoW".into(),
            "dropped on merge".into(),
            None,
            1,
            false,
            2_500,
            4,
            &anon_sk,
        )
        .unwrap();
        stale_peer.threads.insert(
            late_low_pow_tid,
            IbThreadSummaryV1 {
                thread_id: late_low_pow_tid,
                op: late_low_op,
                last_replies: Vec::new(),
                reply_count: 0,
                media_count: 0,
                last_bump_ms: 2_500,
                locked: false,
            },
        );
        let mut ab = stale_peer.clone();
        ab.merge(owner_id, salt, None, &board_with_raid_rep).unwrap();
        let mut ba = board_with_raid_rep.clone();
        ba.merge(owner_id, salt, None, &stale_peer).unwrap();
        assert_eq!(ab, ba);
        ab.validate(owner_id, salt, None).unwrap();
        assert!(ab.threads.contains_key(&tid));
        assert!(!ab.threads.contains_key(&late_low_pow_tid));

        // Owner later lowers PoW back to 4 bits and clears pow_epoch_nonce: BOTH old AND raid replies stay valid!
        let mut calm_cfg = ab.config.clone();
        calm_cfg.pow_bits_thread = 4;
        calm_cfg.pow_bits_reply = 4;
        calm_cfg.pow_bits_media = 4;
        calm_cfg.pow_epoch = 0;
        calm_cfg.pow_epoch_nonce = None;
        calm_cfg.grandfathered_post_prefixes.clear();
        ab.sign_config_update(owner_id, salt, None, calm_cfg, owner_vk.clone(), &owner_sk)
            .unwrap();
        ab.validate(owner_id, salt, None).unwrap();
        assert_eq!(ab.threads.get(&tid).unwrap().last_replies.len(), 2);

        // Standalone Thread: Owner raises PoW via ThreadPowPolicyV2, then lowers it back down (overriding legacy .max())!
        let board_inst = [0x77; 32];
        let mut thread = IbThreadStateV1 {
            board_scope: scope,
            fork_origin_scope: None,
            pow_bits_reply: 4,
            pow_bits_media: 4,
            op: Some(op_old),
            replies: BTreeMap::from([(rep_old.post_id, rep_old.clone())]),
            moderation: None,
            pow_policy: None,
            edits: BTreeMap::new(),
            author_deletes: BTreeMap::new(),
        };
        let gf_t = thread.collect_current_post_prefixes();
        thread.pow_policy = Some(
            ThreadPowPolicyV2::sign(
                scope,
                tid,
                1,
                12,
                12,
                Some(raid_nonce),
                gf_t,
                owner_vk.clone(),
                &owner_sk,
            )
            .unwrap(),
        );
        thread.replies.insert(rep_raid.post_id, rep_raid);
        thread.validate(board_inst, owner_id, tid).unwrap();

        let mut thread_calm = thread.clone();
        thread_calm.pow_policy = Some(
            ThreadPowPolicyV2::sign(
                scope,
                tid,
                2,
                4,
                4,
                None,
                BTreeSet::new(),
                owner_vk,
                &owner_sk,
            )
            .unwrap(),
        );
        let mut tab = thread.clone();
        tab.merge(board_inst, owner_id, tid, &thread_calm).unwrap();
        let mut tba = thread_calm.clone();
        tba.merge(board_inst, owner_id, tid, &thread).unwrap();
        assert_eq!(tab, tba);
        assert_eq!(tab.effective_pow_reply(), 4);
        tab.validate(board_inst, owner_id, tid).unwrap();
    }

    #[test]
    fn v2_pinned_threads_survive_rotation_and_anti_wipe_blocks_shrink() {
        let (owner_sk, owner_vk, owner_id) = mk_keys(0x11);
        let (anon_sk, _, _) = mk_keys(0x66);
        let salt = [0x51; 16];
        let scope = board_scope_id(&owner_id, &salt, None);

        let pinned_tid = [1u8; 32];
        let mut cfg = sample_config(10, 50);
        cfg.pinned_threads = vec![pinned_tid];
        let mut board =
            IbBoardStateV1::sign_new(owner_id, salt, None, cfg, 1_000, owner_vk.clone(), &owner_sk)
                .unwrap();

        // Insert 12 threads where pinned_tid is the OLDEST (last_bump_ms = 1001)
        for i in 1u8..=12 {
            let tid = [i; 32];
            let op = IbPostV1::sign_and_mine(
                scope,
                tid,
                true,
                None,
                format!("T{i}"),
                "body".into(),
                None,
                1,
                false,
                1_000 + i as u64,
                4,
                &anon_sk,
            )
            .unwrap();
            board.threads.insert(
                tid,
                IbThreadSummaryV1 {
                    thread_id: tid,
                    op,
                    last_replies: Vec::new(),
                    reply_count: 0,
                    media_count: 0,
                    last_bump_ms: 1_000 + i as u64,
                    locked: false,
                },
            );
        }
        board.enforce_caps_with_scope(scope, None);
        assert_eq!(board.threads.len(), 10);
        assert!(board.threads.contains_key(&pinned_tid), "pinned thread must survive rotation");
        assert!(!board.threads.contains_key(&[2u8; 32]));
        assert!(!board.threads.contains_key(&[3u8; 32]));
        board.validate(owner_id, salt, None).unwrap();

        // Anti-wipe guard: cannot shrink max_threads below current active threads
        let mut up_cfg = board.config.clone();
        up_cfg.max_threads = 20;
        board
            .sign_config_update(owner_id, salt, None, up_cfg, owner_vk.clone(), &owner_sk)
            .unwrap();
        let mut shrink_cfg = board.config.clone();
        shrink_cfg.max_threads = 10; // ok since threads.len() == 10
        assert!(board
            .clone()
            .sign_config_update(owner_id, salt, None, shrink_cfg, owner_vk.clone(), &owner_sk)
            .is_ok());
        // Add an 11th thread, then try shrinking max_threads to 10 -> MUST fail!
        let t13 = [13u8; 32];
        let op13 = IbPostV1::sign_and_mine(
            scope, t13, true, None, "T13".into(), "body".into(), None, 1, false, 9_000, 4, &anon_sk,
        )
        .unwrap();
        board.threads.insert(
            t13,
            IbThreadSummaryV1 {
                thread_id: t13,
                op: op13,
                last_replies: Vec::new(),
                reply_count: 0,
                media_count: 0,
                last_bump_ms: 9_000,
                locked: false,
            },
        );
        let mut bad_shrink = board.config.clone();
        bad_shrink.max_threads = 10;
        assert!(board
            .sign_config_update(owner_id, salt, None, bad_shrink, owner_vk, &owner_sk)
            .is_err());
    }

    #[test]
    fn v2_anonymous_report_retraction_is_commutative_and_rejects_wrong_secret() {
        let (owner_sk, owner_vk, owner_id) = mk_keys(0x11);
        let salt = [0x61; 16];
        let scope = board_scope_id(&owner_id, &salt, None);
        let cfg = sample_config(20, 50);
        let mut board_a =
            IbBoardStateV1::sign_new(owner_id, salt, None, cfg, 1_000, owner_vk, &owner_sk)
                .unwrap();

        let secret = [0xAB; 32];
        let wrong_secret = [0xCD; 32];
        let rhash = compute_retract_hash(&secret);
        let rep = IbReportV1::create_and_mine_with_retract(
            scope,
            [1u8; 32],
            [2u8; 32],
            None,
            "false alarm".into(),
            2_000,
            Some(rhash),
        )
        .unwrap();
        board_a.reports.insert(rep.report_id, rep.clone());
        board_a.validate(owner_id, salt, None).unwrap();

        // Wrong secret does NOT cancel the report!
        let mut board_wrong = board_a.clone();
        let bad_ret = IbReportRetractionV2::create_and_mine(rep.report_id, wrong_secret, 3_000);
        board_wrong.retracted_reports.insert(rep.report_id, bad_ret);
        board_wrong.enforce_caps_with_scope(scope, None);
        assert!(board_wrong.reports.contains_key(&rep.report_id));

        // Correct secret cancels the report commutatively across peers!
        let mut board_b = board_a.clone();
        let good_ret = IbReportRetractionV2::create_and_mine(rep.report_id, secret, 3_001);
        board_b.retracted_reports.insert(rep.report_id, good_ret);
        board_b.enforce_caps_with_scope(scope, None);
        assert!(!board_b.reports.contains_key(&rep.report_id));
        board_b.validate(owner_id, salt, None).unwrap();

        let mut ab = board_a.clone();
        ab.merge(owner_id, salt, None, &board_b).unwrap();
        let mut ba = board_b.clone();
        ba.merge(owner_id, salt, None, &board_a).unwrap();
        assert_eq!(ab, ba);
        assert!(!ab.reports.contains_key(&rep.report_id));
    }

    #[test]
    fn v1_wire_cbor_board_and_directory_validate_byte_identically_in_v2() {
        // Construct a legacy v1 CBOR BoardConfig (no v2 keys serialized) and verify
        // that v2 decodes and validates the exact v1 signature without modification.
        let (owner_sk, owner_vk, owner_id) = mk_keys(0x55);
        let salt = [0x99; 16];
        let cfg = sample_config(20, 50);
        // Verify none of the v2 optional fields are emitted in CBOR when at default/unset values.
        let cfg_bytes = encode_cbor(&cfg).unwrap();
        let cfg_str = String::from_utf8_lossy(&cfg_bytes);
        assert!(!cfg_str.contains("rules"));
        assert!(!cfg_str.contains("content_rating"));
        assert!(!cfg_str.contains("allow_tripcodes"));
        assert!(!cfg_str.contains("per_thread_ids"));
        assert!(!cfg_str.contains("pinned_threads"));
        assert!(!cfg_str.contains("pow_epoch"));
        assert!(!cfg_str.contains("grandfathered_post_prefixes"));

        let board =
            IbBoardStateV1::sign_new(owner_id, salt, None, cfg, 1_000, owner_vk.clone(), &owner_sk)
                .unwrap();
        let board_bytes = encode_cbor(&board).unwrap();
        let decoded: IbBoardStateV1 = ciborium::de::from_reader(board_bytes.as_slice()).unwrap();
        decoded.validate(owner_id, salt, None).unwrap();
        assert_eq!(decoded.config.effective_content_rating(), ContentRatingV2::General);
        assert!(!decoded.config.effective_allow_tripcodes());
        assert!(decoded.config.effective_per_thread_ids());

        let entry = IbDirectoryEntryV1::sign_and_mine(
            [0x33; 32],
            owner_id,
            salt,
            None,
            &decoded,
            2_000,
            owner_vk,
            &owner_sk,
        )
        .unwrap();
        let entry_bytes = encode_cbor(&entry).unwrap();
        let entry_str = String::from_utf8_lossy(&entry_bytes);
        assert!(!entry_str.contains("content_rating"));
        assert!(!entry_str.contains("has_rules"));
        let decoded_entry: IbDirectoryEntryV1 =
            ciborium::de::from_reader(entry_bytes.as_slice()).unwrap();
        decoded_entry.validate().unwrap();
    }

    #[test]
    fn v3_epoch_media_ids_cannot_be_bypassed_by_three_text_replies() {
        let (owner_sk, owner_vk, owner_id) = mk_keys(0xA1);
        let (poster_sk, _, _) = mk_keys(0xA2);
        let salt = [0x51; 16];
        let scope = board_scope_id(&owner_id, &salt, None);
        let sample_media = |n: u8| MediaRefV2 {
            instance: [n; 32],
            sha256: [n.wrapping_add(10); 32],
            filename: format!("img_{n}.png"),
            mime: "image/png".into(),
            width: 320,
            height: 240,
            total_bytes: 12_345,
            sealed: false,
            nsfw: false,
            thumb_webp: None,
        };

        // Freeze after 2 media uploads, quarantine after 1.
        let mut cfg = sample_config(20, 2);
        cfg.quarantine_after_media = 1;
        cfg.pow_bits_thread = 4;
        cfg.pow_bits_reply = 4;
        cfg.pow_bits_media = 4;
        let mut board =
            IbBoardStateV1::sign_new(owner_id, salt, None, cfg, 1_000, owner_vk.clone(), &owner_sk)
                .unwrap();

        let tid = [0x44; 32];
        let op = IbPostV1::sign_and_mine(
            scope, tid, true, None, "Thread".into(), "text op".into(), None, 1, false, 1_100, 4, &poster_sk,
        )
        .unwrap();
        let media_rep = IbPostV1::sign_and_mine(
            scope,
            tid,
            false,
            None,
            String::new(),
            "pic 1".into(),
            Some(sample_media(1)),
            1,
            false,
            1_200,
            4,
            &poster_sk,
        )
        .unwrap();
        let media_rep_id = media_rep.post_id;
        board.threads.insert(
            tid,
            IbThreadSummaryV1 {
                thread_id: tid,
                op,
                last_replies: vec![media_rep],
                reply_count: 1,
                media_count: 1,
                last_bump_ms: 1_200,
                locked: false,
            },
        );
        board.record_epoch_media(media_rep_id, 1);
        board.enforce_caps_with_scope(scope, None);
        assert_eq!(board.media_count_in_current_epoch(), 1);
        assert!(board.is_media_quarantined());

        // Now push 3 plain text replies so `media_rep` is evicted from `last_replies`.
        for i in 0..3u64 {
            let txt = IbPostV1::sign_and_mine(
                scope,
                tid,
                false,
                None,
                String::new(),
                format!("bump {i}"),
                None,
                1,
                false,
                1_300 + i * 10,
                4,
                &poster_sk,
            )
            .unwrap();
            board.threads.get_mut(&tid).unwrap().last_replies.push(txt);
        }
        board.enforce_caps_with_scope(scope, None);
        assert_eq!(board.threads.get(&tid).unwrap().last_replies.len(), MAX_PREVIEW_REPLIES);
        assert!(
            !board.threads.get(&tid).unwrap().last_replies.iter().any(|r| r.post_id == media_rep_id),
            "media reply must have rotated out of 3-reply preview"
        );
        // Accounting STILL remembers `media_rep_id` in epoch 1!
        assert_eq!(board.media_count_in_current_epoch(), 1);
        assert!(board.is_media_quarantined());
        board.validate(owner_id, salt, None).unwrap();

        // A second media reply pushes epoch media count to 2 (frozen!).
        let media_rep2 = IbPostV1::sign_and_mine(
            scope,
            tid,
            false,
            None,
            String::new(),
            "pic 2".into(),
            Some(sample_media(2)),
            1,
            false,
            1_400,
            4,
            &poster_sk,
        )
        .unwrap();
        board.record_epoch_media(media_rep2.post_id, 1);
        board.threads.get_mut(&tid).unwrap().last_replies.push(media_rep2);
        board.enforce_caps_with_scope(scope, None);
        assert_eq!(board.media_count_in_current_epoch(), 2);
        assert!(board.is_media_frozen());

        // Advancing presidio epoch to 2 via merge clears epoch 1 media accounting!
        let mut board_ep2 = board.clone();
        board_ep2.presidio = PresidioStateV1::sign(
            owner_id,
            salt,
            2,
            2_000,
            BTreeSet::new(),
            BTreeSet::new(),
            BTreeSet::new(),
            owner_vk,
            &owner_sk,
        )
        .unwrap();
        board_ep2.epoch_media_ids.clear();
        board_ep2.validate(owner_id, salt, None).unwrap();
        board.merge(owner_id, salt, None, &board_ep2).unwrap();
        assert_eq!(board.presidio.epoch, 2);
        assert_eq!(board.media_count_in_current_epoch(), 0);
        assert!(!board.is_media_frozen());
    }

    #[test]
    fn v3_author_quick_edit_and_owner_pinned_op_edit_rules_and_merge() {
        let (owner_sk, _owner_vk, owner_id) = mk_keys(0xB1);
        let (author_sk, _, _) = mk_keys(0xB2);
        let (other_sk, _, _) = mk_keys(0xB3);
        let salt = [0x61; 16];
        let scope = board_scope_id(&owner_id, &salt, None);
        let board_inst = [0x62; 32];
        let tid = [0x63; 32];

        let op = IbPostV1::sign_and_mine(
            scope, tid, true, None, "Welcome".into(), "Initial rules".into(), None, 1, false, 10_000, 4, &author_sk,
        )
        .unwrap();
        let mut thread = IbThreadStateV1 {
            board_scope: scope,
            fork_origin_scope: None,
            pow_bits_reply: 4,
            pow_bits_media: 4,
            op: Some(op.clone()),
            replies: BTreeMap::new(),
            moderation: None,
            pow_policy: None,
            edits: BTreeMap::new(),
            author_deletes: BTreeMap::new(),
        };

        // 1. Author quick edit within 5 minutes and before any reply succeeds.
        let quick_edit = IbPostEditV1::sign_author_edit(
            scope,
            &op,
            1,
            Some("Welcome!".into()),
            "Fixed typo".into(),
            10_000 + 60_000, // +1 min
            &author_sk,
        )
        .unwrap();
        thread.edits.insert(op.post_id, quick_edit.clone());
        thread.validate(board_inst, owner_id, tid).unwrap();

        // 2. Author quick edit AFTER 5 minutes fails validation.
        let late_edit = IbPostEditV1::sign_author_edit(
            scope,
            &op,
            2,
            None,
            "Too late".into(),
            10_000 + AUTHOR_EDIT_WINDOW_MS + 1,
            &author_sk,
        )
        .unwrap();
        let mut bad_late = thread.clone();
        bad_late.edits.insert(op.post_id, late_edit);
        assert!(bad_late.validate(board_inst, owner_id, tid).is_err());

        // 3. A subsequent reply arriving AFTER the 1-min edit preserves the valid edit!
        let reply_after = IbPostV1::sign_and_mine(
            scope, tid, false, None, String::new(), "Nice!".into(), None, 1, false, 10_000 + 120_000, 4, &other_sk,
        )
        .unwrap();
        thread.replies.insert(reply_after.post_id, reply_after.clone());
        thread.validate(board_inst, owner_id, tid).unwrap();

        // 4. An author quick edit timestamped AFTER `reply_after` is rejected (and dropped on CRDT merge).
        let edit_after_reply = IbPostEditV1::sign_author_edit(
            scope,
            &op,
            2,
            None,
            "Sneaky rewrite".into(),
            10_000 + 130_000,
            &author_sk,
        )
        .unwrap();
        let t_edit_only = IbThreadStateV1 {
            board_scope: scope,
            fork_origin_scope: None,
            pow_bits_reply: 4,
            pow_bits_media: 4,
            op: Some(op.clone()),
            replies: BTreeMap::new(),
            moderation: None,
            pow_policy: None,
            edits: BTreeMap::from([(op.post_id, edit_after_reply)]),
            author_deletes: BTreeMap::new(),
        };
        t_edit_only.validate(board_inst, owner_id, tid).unwrap();
        // Merge concurrent `reply_after` (120s) with `edit_after_reply` (130s): late edit is dropped!
        let mut merged_ab = t_edit_only.clone();
        merged_ab.merge(board_inst, owner_id, tid, &thread).unwrap();
        merged_ab.validate(board_inst, owner_id, tid).unwrap();
        assert!(!merged_ab.edits.contains_key(&op.post_id));

        // 5. Owner pinned OP edit succeeds even 10 days later with replies underneath!
        let owner_edit = IbPostEditV1::sign_owner_pinned_op_edit(
            scope,
            &op,
            1,
            Some("Welcome (Updated)".into()),
            "Updated pinned announcement".into(),
            10_000 + 10 * 86_400_000,
            &owner_sk,
        )
        .unwrap();
        thread.edits.insert(op.post_id, owner_edit);
        thread.validate(board_inst, owner_id, tid).unwrap();

        // 6. Non-owner forging OwnerPinnedOpEdit fails validation.
        let forged = IbPostEditV1::sign_owner_pinned_op_edit(
            scope,
            &op,
            2,
            None,
            "Forged".into(),
            10_000 + 20_000,
            &other_sk,
        )
        .unwrap();
        let mut bad_forged = thread.clone();
        bad_forged.edits.insert(op.post_id, forged);
        assert!(bad_forged.validate(board_inst, owner_id, tid).is_err());
    }

    #[test]
    fn v4_author_self_delete_rules_and_merge() {
        let (owner_sk, owner_vk, owner_id) = mk_keys(0xC1);
        let (author_sk, _, _) = mk_keys(0xC2);
        let (other_sk, _, _) = mk_keys(0xC3);
        let salt = [0x71; 16];
        let scope = board_scope_id(&owner_id, &salt, None);
        let board_inst = [0x72; 32];
        let tid = [0x73; 32];

        let mut cfg = sample_config(20, 2);
        cfg.pow_bits_thread = 4;
        cfg.pow_bits_reply = 4;
        cfg.pow_bits_media = 4;
        let mut board =
            IbBoardStateV1::sign_new(owner_id, salt, None, cfg, 1_000, owner_vk, &owner_sk).unwrap();

        let media = MediaRefV2 {
            instance: [0x99; 32],
            sha256: [0x88; 32],
            filename: "pic.png".into(),
            mime: "image/png".into(),
            width: 320,
            height: 240,
            total_bytes: 9_000,
            sealed: false,
            nsfw: false,
            thumb_webp: None,
        };
        let op = IbPostV1::sign_and_mine(
            scope,
            tid,
            true,
            None,
            "Self delete test".into(),
            "Body".into(),
            Some(media),
            1,
            false,
            10_000,
            4,
            &author_sk,
        )
        .unwrap();
        board.threads.insert(
            tid,
            IbThreadSummaryV1 {
                thread_id: tid,
                op: op.clone(),
                last_replies: Vec::new(),
                reply_count: 0,
                media_count: 1,
                last_bump_ms: 10_000,
                locked: false,
            },
        );
        board.record_epoch_media(op.post_id, 1);
        assert_eq!(board.media_count_in_current_epoch(), 1);

        // 1. Author deletes file only first, then upgrades to ThreadIfEmpty -> stronger kind wins on merge!
        let del_file = IbAuthorDeleteV1::sign(
            scope,
            &op,
            IbAuthorDeleteKindV1::FileOnly,
            20_000,
            &author_sk,
        )
        .unwrap();
        let del_thread = IbAuthorDeleteV1::sign(
            scope,
            &op,
            IbAuthorDeleteKindV1::ThreadIfEmpty,
            25_000,
            &author_sk,
        )
        .unwrap();

        let mut b_a = board.clone();
        b_a.author_deletes.insert(op.post_id, del_file);
        b_a.validate(owner_id, salt, None).unwrap();
        assert!(!b_a.is_thread_hidden_by_author_delete(&tid));

        let mut b_b = board.clone();
        b_b.author_deletes.insert(op.post_id, del_thread);
        b_b.validate(owner_id, salt, None).unwrap();
        assert!(b_b.is_thread_hidden_by_author_delete(&tid));

        let mut m_ab = b_a.clone();
        m_ab.merge(owner_id, salt, None, &b_b).unwrap();
        let mut m_ba = b_b.clone();
        m_ba.merge(owner_id, salt, None, &b_a).unwrap();
        assert_eq!(m_ab, m_ba);
        assert_eq!(
            m_ab.author_deletes.get(&op.post_id).unwrap().kind,
            IbAuthorDeleteKindV1::ThreadIfEmpty
        );
        // Self-delete MUST NOT decrement epoch_media_ids (anti-freeze-bypass)!
        assert_eq!(m_ab.media_count_in_current_epoch(), 1);

        // 2. Concurrent reply arrives -> ThreadIfEmpty degrades cleanly (thread NOT hidden!)
        let rep = IbPostV1::sign_and_mine(
            scope,
            tid,
            false,
            None,
            String::new(),
            "Concurrent reply".into(),
            None,
            1,
            false,
            26_000,
            4,
            &other_sk,
        )
        .unwrap();
        let mut b_rep = board.clone();
        {
            let s = b_rep.threads.get_mut(&tid).unwrap();
            s.reply_count = 1;
            s.last_replies.push(rep.clone());
        }
        m_ab.merge(owner_id, salt, None, &b_rep).unwrap();
        assert!(!m_ab.is_thread_hidden_by_author_delete(&tid));

        // 3. Forging delete with another author's key fails validation.
        let mut forged = m_ab.author_deletes.get(&op.post_id).unwrap().clone();
        forged.author_keys = other_sk.verifying_keys();
        let mut bad_board = board.clone();
        bad_board.author_deletes.insert(op.post_id, forged);
        assert!(bad_board.validate(owner_id, salt, None).is_err());

        // 4. ThreadIfEmpty on a non-OP reply is rejected.
        assert!(IbAuthorDeleteV1::sign(
            scope,
            &rep,
            IbAuthorDeleteKindV1::ThreadIfEmpty,
            30_000,
            &other_sk,
        )
        .is_err());

        // 5. Thread contract validation + merge with reply Post delete.
        let del_rep = IbAuthorDeleteV1::sign(
            scope,
            &rep,
            IbAuthorDeleteKindV1::Post,
            30_000,
            &other_sk,
        )
        .unwrap();
        let mut thread = IbThreadStateV1 {
            board_scope: scope,
            fork_origin_scope: None,
            pow_bits_reply: 4,
            pow_bits_media: 4,
            op: Some(op),
            replies: BTreeMap::from([(rep.post_id, rep.clone())]),
            moderation: None,
            pow_policy: None,
            edits: BTreeMap::new(),
            author_deletes: BTreeMap::from([(rep.post_id, del_rep)]),
        };
        thread.validate(board_inst, owner_id, tid).unwrap();
        let snap = thread.clone();
        thread.merge(board_inst, owner_id, tid, &snap).unwrap();
        assert_eq!(thread, snap);
    }

    #[test]
    fn btc_anchor_binds_pow_and_sig_and_preserves_legacy_cbor_bytes() {
        let (sk, _, _) = mk_keys(77);
        let scope = [0x22u8; 32];
        let tid = [0x33u8; 32];

        // Legacy post (None, None) must match exact historical PostToSign CBOR encoding.
        let legacy_post = IbPostV1::sign_and_mine(
            scope,
            tid,
            true,
            None,
            "Legacy".into(),
            "Body".into(),
            None,
            1,
            false,
            123_456,
            4,
            &sk,
        )
        .unwrap();
        assert!(legacy_post.btc_block_hash.is_none());
        assert!(legacy_post.btc_block_height.is_none());

        #[derive(Serialize)]
        struct LegacyPostToSign<'a> {
            board_scope: [u8; 32],
            thread_id: [u8; 32],
            is_op: bool,
            author_ephemeral_id: [u8; 32],
            tripcode: &'a Option<String>,
            subject: &'a str,
            body: &'a str,
            media: &'a Option<MediaRefV2>,
            media_epoch: u64,
            sage: bool,
            created_at_ms: u64,
        }
        let legacy_msg = encode_cbor(&LegacyPostToSign {
            board_scope: scope,
            thread_id: tid,
            is_op: true,
            author_ephemeral_id: legacy_post.author_ephemeral_id,
            tripcode: &legacy_post.tripcode,
            subject: &legacy_post.subject,
            body: &legacy_post.body,
            media: &legacy_post.media,
            media_epoch: legacy_post.media_epoch,
            sage: legacy_post.sage,
            created_at_ms: legacy_post.created_at_ms,
        })
        .unwrap();
        assert_eq!(legacy_post.post_id, *blake3::hash(&legacy_msg).as_bytes());

        // Anchored post binds btc_block_hash + btc_block_height into post_id, PoW, and signature.
        let btc_hash = [0xABu8; 32];
        let anchored = IbPostV1::sign_and_mine_with_anchor(
            scope,
            tid,
            false,
            None,
            String::new(),
            "Anchored reply".into(),
            None,
            1,
            false,
            123_999,
            4,
            None,
            Some(btc_hash),
            Some(900_123),
            &sk,
        )
        .unwrap();
        anchored.validate(scope, 4).unwrap();

        let mut tampered_hash = anchored.clone();
        tampered_hash.btc_block_hash = Some([0xCDu8; 32]);
        assert!(tampered_hash.validate(scope, 4).is_err());

        let mut tampered_height = anchored.clone();
        tampered_height.btc_block_height = Some(900_124);
        assert!(tampered_height.validate(scope, 4).is_err());

        let mut zero_hash = anchored.clone();
        zero_hash.btc_block_hash = Some([0u8; 32]);
        assert!(zero_hash.validate(scope, 4).is_err());

        let mut orphan_height = anchored.clone();
        orphan_height.btc_block_hash = None;
        assert!(orphan_height.validate(scope, 4).is_err());
    }

    #[test]
    fn incremental_thread_merge_verifies_only_new_reply_and_rejects_same_id_forgery() {
        let (_owner_sk, _, owner_id) = mk_keys(81);
        let (author_sk, _, _) = mk_keys(82);
        let salt = [9u8; 16];
        let scope = board_scope_id(&owner_id, &salt, None);
        let board_inst = [0x44u8; 32];

        let tid = [0x55u8; 32];
        let op = IbPostV1::sign_and_mine(
            scope,
            tid,
            true,
            None,
            "Thread".into(),
            "OP".into(),
            None,
            1,
            false,
            1_000,
            4,
            &author_sk,
        )
        .unwrap();
        let mut base = IbThreadStateV1 {
            board_scope: scope,
            fork_origin_scope: None,
            pow_bits_reply: 4,
            pow_bits_media: 4,
            op: Some(op),
            replies: BTreeMap::new(),
            moderation: None,
            pow_policy: None,
            edits: BTreeMap::new(),
            author_deletes: BTreeMap::new(),
        };
        for i in 0..8u64 {
            let r = IbPostV1::sign_and_mine(
                scope,
                tid,
                false,
                None,
                String::new(),
                format!("Reply {i}"),
                None,
                1,
                false,
                2_000 + i * 100,
                4,
                &author_sk,
            )
            .unwrap();
            base.replies.insert(r.post_id, r);
        }
        base.validate(board_inst, owner_id, tid).unwrap();

        // Build incoming state with 1 new reply alongside the 8 existing replies.
        let new_rep = IbPostV1::sign_and_mine(
            scope,
            tid,
            false,
            None,
            String::new(),
            "Brand new reply".into(),
            None,
            1,
            false,
            9_999,
            4,
            &author_sk,
        )
        .unwrap();
        let mut incoming = base.clone();
        incoming.replies.insert(new_rep.post_id, new_rep);

        let mut merged_full = base.clone();
        merged_full.merge(board_inst, owner_id, tid, &incoming).unwrap();

        let mut merged_inc = base.clone();
        TEST_SIG_VERIFY_COUNT.with(|c| c.set(0));
        merged_inc
            .merge_incremental(board_inst, owner_id, tid, &incoming)
            .unwrap();
        let checks = TEST_SIG_VERIFY_COUNT.with(|c| c.get());
        assert_eq!(checks, 1, "1 new reply must cost exactly 1 hybrid signature check, got {checks}");
        assert_eq!(merged_inc, merged_full);
        merged_inc.validate(board_inst, owner_id, tid).unwrap();

        // Forged reply reusing an existing post_id must be rejected (memo never keys on ID alone).
        let mut forged = base.clone();
        let first_pid = *forged.replies.keys().next().unwrap();
        forged.replies.get_mut(&first_pid).unwrap().body = "Tampered body".into();
        let mut check_forged = base.clone();
        assert!(check_forged
            .merge_incremental(board_inst, owner_id, tid, &forged)
            .is_err());
    }
}
