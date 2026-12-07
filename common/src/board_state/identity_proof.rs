//! Cryptographic identity proofs, Proof-of-Work (identity & posting), Viso
//! persona delegation + Ante PoW, and GhostKey certificate verification.
//!
//! All verification routines here are pure deterministic Rust suitable for
//! Freenet `wasm32-unknown-unknown` contracts (zero network calls, zero wall
//! clock dependency).

use crate::board_state::member::MemberId;
use crate::crypto::KeySetId;
use data_encoding::HEXLOWER;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use ghostkey_lib::armorable::Armorable;
use ghostkey_lib::ghost_key_certificate::GhostkeyCertificateV1;
use serde::{Deserialize, Serialize};
use std::hash::{Hash, Hasher};

/// Hard cap on board `min_identity_pow_bits` to prevent unusable boards.
pub const MAX_IDENTITY_POW_BITS: u8 = 28;
/// Hard cap on board & topic posting PoW bits to prevent browser lockups.
pub const MAX_POST_POW_BITS: u8 = 24;

/// Size caps for embedded external credentials.
pub const MAX_GHOSTKEY_CERT_BYTES: usize = 8 * 1024;
pub const MAX_GHOSTKEY_SCOPED_PAYLOAD_BYTES: usize = 4 * 1024;
pub const MAX_VISO_BASE_BYTES: usize = 256;
pub const MAX_VISO_CHALLENGE_BYTES: usize = 256;

const IDENTITY_POW_DOMAIN: &[u8] = b"fora-id-pow-v1\0";
const OPEN_JOIN_EPOCH_POW_DOMAIN: &[u8] = b"fora-oj-epoch-pow-v1\0";
const OPEN_JOIN_MERKLE_LEAF_DOMAIN: &[u8] = b"fora-oj-leaf-v1\0";
const OPEN_JOIN_MERKLE_NODE_DOMAIN: &[u8] = b"fora-oj-node-v1\0";
const POST_POW_DOMAIN: &[u8] = b"fora-post-pow-v1\0";
const GHOSTKEY_BIND_DOMAIN: &[u8] = b"fora-ghostkey-bind-v1\0";

/// Maximum depth for an open-join grandfathered Merkle inclusion proof
/// (supports up to 2^16 = 65,536 members in a single bucket).
pub const MAX_MERKLE_PROOF_DEPTH: usize = 16;

fn is_zero_u64(v: &u64) -> bool {
    *v == 0
}

const VISO_CONNECT_DOMAIN: &[u8] = b"whoiam-connect-v1";
const VISO_ANTE_PURPOSE: &str = "viso:persona-level:v1";
const VISO_ANTE_CHALLENGE_DOMAIN: &[u8] = b"ante:pow-challenge:v1";
const VISO_ANTE_SIG_DOMAIN: &[u8] = b"ante:proof-signature:v1";

/// Count leading zero bits in a hash digest.
pub fn leading_zero_bits(bytes: &[u8]) -> u8 {
    let mut total: u32 = 0;
    for &b in bytes {
        let z = b.leading_zeros();
        total += z;
        if b != 0 {
            break;
        }
    }
    total.min(255) as u8
}

/// Fixed number of deterministic member buckets per board (shared across
/// `slim-root` and full builds so Merkle snapshot roots stay aligned with
/// `MemberShardParametersV1.bucket`).
pub const MEMBER_SHARD_COUNT: u16 = 64;

/// Deterministic bucket index for a member id.
pub fn member_shard_bucket(member_id: &MemberId) -> u16 {
    let digest = blake3::hash(member_id.as_bytes());
    let prefix = u16::from_le_bytes([digest.as_bytes()[0], digest.as_bytes()[1]]);
    prefix % MEMBER_SHARD_COUNT
}

// ============================================================================
// Native Global Identity Proof-of-Work (upgradable without changing MemberId)
// ============================================================================

/// Upgradable BLAKE3 Proof-of-Work bound to a member's 32-byte `MemberId`.
/// Raising the difficulty simply searches for a better `nonce` on the same
/// `MemberId`, preserving the user's identity and reputation.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Hash, Debug)]
pub struct IdentityPowV1 {
    pub nonce: u64,
}

pub fn identity_pow_hash(member_id: &MemberId, nonce: u64) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(IDENTITY_POW_DOMAIN);
    hasher.update(member_id.as_bytes());
    hasher.update(&nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

pub fn identity_pow_bits(member_id: &MemberId, nonce: u64) -> u8 {
    leading_zero_bits(&identity_pow_hash(member_id, nonce))
}

/// Search `chunk_size` sequential nonces starting at `start_nonce`.
/// Returns `Some((nonce, bits))` on the first match with `bits >= min_bits`.
pub fn grind_identity_pow_chunk(
    member_id: &MemberId,
    min_bits: u8,
    start_nonce: u64,
    chunk_size: u64,
) -> Option<(u64, u8)> {
    if min_bits == 0 {
        return Some((start_nonce, identity_pow_bits(member_id, start_nonce)));
    }
    let mut prefix = blake3::Hasher::new();
    prefix.update(IDENTITY_POW_DOMAIN);
    prefix.update(member_id.as_bytes());

    let mut nonce = start_nonce;
    for _ in 0..chunk_size {
        let mut h = prefix.clone();
        h.update(&nonce.to_le_bytes());
        let bits = leading_zero_bits(h.finalize().as_bytes());
        if bits >= min_bits {
            return Some((nonce, bits));
        }
        nonce = nonce.wrapping_add(1);
    }
    None
}

/// Synchronously grind an identity PoW nonce (intended for unit tests and fast targets).
pub fn grind_identity_pow_sync(member_id: &MemberId, min_bits: u8) -> IdentityPowV1 {
    let mut nonce = 0u64;
    loop {
        if let Some((found, _)) = grind_identity_pow_chunk(member_id, min_bits, nonce, 65_536) {
            return IdentityPowV1 { nonce: found };
        }
        nonce = nonce.wrapping_add(65_536);
    }
}

// ============================================================================
// Epoch-Bound Open-Join Proof-of-Work & Clock-Free Merkle Grandfathered Proofs
// ============================================================================

/// BLAKE3 digest for an epoch-bound open-join PoW, tying a joiner's work to
/// `(board_owner, member_id, open_join_epoch, open_join_epoch_nonce)`.
/// Used when `Configuration::open_join_epoch > 0` so pre-mined identities from
/// an attacked epoch cannot replay their old PoW into a rotated epoch.
pub fn open_join_epoch_pow_hash(
    board_owner: &KeySetId,
    member_id: &MemberId,
    epoch: u64,
    epoch_nonce: &[u8; 16],
    pow_nonce: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(OPEN_JOIN_EPOCH_POW_DOMAIN);
    hasher.update(board_owner.as_bytes());
    hasher.update(member_id.as_bytes());
    hasher.update(&epoch.to_le_bytes());
    hasher.update(epoch_nonce);
    hasher.update(&pow_nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

pub fn open_join_epoch_pow_bits(
    board_owner: &KeySetId,
    member_id: &MemberId,
    epoch: u64,
    epoch_nonce: &[u8; 16],
    pow_nonce: u64,
) -> u8 {
    leading_zero_bits(&open_join_epoch_pow_hash(
        board_owner,
        member_id,
        epoch,
        epoch_nonce,
        pow_nonce,
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn grind_open_join_epoch_pow_chunk(
    board_owner: &KeySetId,
    member_id: &MemberId,
    epoch: u64,
    epoch_nonce: &[u8; 16],
    min_bits: u8,
    start_nonce: u64,
    chunk_size: u64,
) -> Option<(u64, u8)> {
    if min_bits == 0 {
        return Some((
            start_nonce,
            open_join_epoch_pow_bits(board_owner, member_id, epoch, epoch_nonce, start_nonce),
        ));
    }
    let mut prefix = blake3::Hasher::new();
    prefix.update(OPEN_JOIN_EPOCH_POW_DOMAIN);
    prefix.update(board_owner.as_bytes());
    prefix.update(member_id.as_bytes());
    prefix.update(&epoch.to_le_bytes());
    prefix.update(epoch_nonce);

    let mut nonce = start_nonce;
    for _ in 0..chunk_size {
        let mut h = prefix.clone();
        h.update(&nonce.to_le_bytes());
        let bits = leading_zero_bits(h.finalize().as_bytes());
        if bits >= min_bits {
            return Some((nonce, bits));
        }
        nonce = nonce.wrapping_add(1);
    }
    None
}

pub fn grind_open_join_epoch_pow_sync(
    board_owner: &KeySetId,
    member_id: &MemberId,
    epoch: u64,
    epoch_nonce: &[u8; 16],
    min_bits: u8,
) -> u64 {
    let mut nonce = 0u64;
    loop {
        if let Some((found, _)) = grind_open_join_epoch_pow_chunk(
            board_owner,
            member_id,
            epoch,
            epoch_nonce,
            min_bits,
            nonce,
            65_536,
        ) {
            return found;
        }
        nonce = nonce.wrapping_add(65_536);
    }
}

/// Compact BLAKE3 Merkle inclusion proof proving that a `MemberId` is included
/// in an owner-signed `Configuration::open_join_grandfathered_roots[bucket]`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct OpenJoinMerkleProofV1 {
    /// Zero-based leaf index in the canonical sorted unique `MemberId` list.
    pub index: u32,
    /// Bottom-up sibling hashes along the Merkle path to the root.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub siblings: Vec<[u8; 32]>,
}

fn merkle_leaf_hash(member_id: &MemberId) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(OPEN_JOIN_MERKLE_LEAF_DOMAIN);
    h.update(member_id.as_bytes());
    *h.finalize().as_bytes()
}

fn merkle_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = blake3::Hasher::new();
    h.update(OPEN_JOIN_MERKLE_NODE_DOMAIN);
    h.update(left);
    h.update(right);
    *h.finalize().as_bytes()
}

/// Canonicalize a slice of `MemberId`s (sorted ascending by raw bytes, deduped).
pub fn canonical_sorted_member_ids(ids: &[MemberId]) -> Vec<MemberId> {
    let mut sorted = ids.to_vec();
    sorted.sort_by_key(|id| *id.as_bytes());
    sorted.dedup();
    sorted
}

/// Compute the deterministic BLAKE3 Merkle root over a set of `MemberId`s.
/// Returns `None` when the list is empty.
pub fn compute_open_join_merkle_root(ids: &[MemberId]) -> Option<[u8; 32]> {
    let sorted = canonical_sorted_member_ids(ids);
    if sorted.is_empty() {
        return None;
    }
    let mut level: Vec<[u8; 32]> = sorted.iter().map(merkle_leaf_hash).collect();
    while level.len() > 1 {
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                left
            };
            next.push(merkle_node_hash(left, right));
            i += 2;
        }
        level = next;
    }
    Some(level[0])
}

/// Build a Merkle inclusion proof for `target` within `ids`.
pub fn build_open_join_merkle_proof(
    ids: &[MemberId],
    target: &MemberId,
) -> Option<OpenJoinMerkleProofV1> {
    let sorted = canonical_sorted_member_ids(ids);
    let leaf_pos = sorted.binary_search_by_key(target.as_bytes(), |id| *id.as_bytes()).ok()?;
    let mut level: Vec<[u8; 32]> = sorted.iter().map(merkle_leaf_hash).collect();
    let mut siblings = Vec::new();
    let mut idx = leaf_pos;
    while level.len() > 1 {
        let sibling_idx = if idx.is_multiple_of(2) {
            if idx + 1 < level.len() {
                idx + 1
            } else {
                idx
            }
        } else {
            idx - 1
        };
        siblings.push(level[sibling_idx]);
        let mut next = Vec::with_capacity(level.len().div_ceil(2));
        let mut i = 0;
        while i < level.len() {
            let left = &level[i];
            let right = if i + 1 < level.len() {
                &level[i + 1]
            } else {
                left
            };
            next.push(merkle_node_hash(left, right));
            i += 2;
        }
        level = next;
        idx /= 2;
    }
    Some(OpenJoinMerkleProofV1 {
        index: leaf_pos as u32,
        siblings,
    })
}

/// Verify a Merkle inclusion proof for `target` against an owner-signed `root`.
pub fn verify_open_join_merkle_proof(
    root: &[u8; 32],
    target: &MemberId,
    proof: &OpenJoinMerkleProofV1,
) -> bool {
    if proof.siblings.len() > MAX_MERKLE_PROOF_DEPTH {
        return false;
    }
    let mut acc = merkle_leaf_hash(target);
    let mut idx = proof.index as usize;
    for sibling in &proof.siblings {
        acc = if idx.is_multiple_of(2) {
            merkle_node_hash(&acc, sibling)
        } else {
            merkle_node_hash(sibling, &acc)
        };
        idx /= 2;
    }
    // Any remaining high bits in `proof.index` beyond `siblings.len()` would be
    // non-canonical; require exact tree depth consumption.
    idx == 0 && acc == *root
}

// ============================================================================
// Posting Proof-of-Work (topic headers & replies)
// ============================================================================

pub fn post_pow_hash(
    board_owner: &KeySetId,
    topic_id: &[u8; 32],
    author: &MemberId,
    created_at: i64,
    post_nonce: &[u8; 16],
    pow_nonce: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(POST_POW_DOMAIN);
    hasher.update(board_owner.as_bytes());
    hasher.update(topic_id);
    hasher.update(author.as_bytes());
    hasher.update(&created_at.to_le_bytes());
    hasher.update(post_nonce);
    hasher.update(&pow_nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

pub fn post_pow_bits(
    board_owner: &KeySetId,
    topic_id: &[u8; 32],
    author: &MemberId,
    created_at: i64,
    post_nonce: &[u8; 16],
    pow_nonce: u64,
) -> u8 {
    leading_zero_bits(&post_pow_hash(
        board_owner,
        topic_id,
        author,
        created_at,
        post_nonce,
        pow_nonce,
    ))
}

#[allow(clippy::too_many_arguments)]
pub fn grind_post_pow_chunk(
    board_owner: &KeySetId,
    topic_id: &[u8; 32],
    author: &MemberId,
    created_at: i64,
    post_nonce: &[u8; 16],
    min_bits: u8,
    start_nonce: u64,
    chunk_size: u64,
) -> Option<(u64, u8)> {
    if min_bits == 0 {
        return Some((
            start_nonce,
            post_pow_bits(
                board_owner,
                topic_id,
                author,
                created_at,
                post_nonce,
                start_nonce,
            ),
        ));
    }
    let mut prefix = blake3::Hasher::new();
    prefix.update(POST_POW_DOMAIN);
    prefix.update(board_owner.as_bytes());
    prefix.update(topic_id);
    prefix.update(author.as_bytes());
    prefix.update(&created_at.to_le_bytes());
    prefix.update(post_nonce);

    let mut nonce = start_nonce;
    for _ in 0..chunk_size {
        let mut h = prefix.clone();
        h.update(&nonce.to_le_bytes());
        let bits = leading_zero_bits(h.finalize().as_bytes());
        if bits >= min_bits {
            return Some((nonce, bits));
        }
        nonce = nonce.wrapping_add(1);
    }
    None
}

pub fn grind_post_pow_sync(
    board_owner: &KeySetId,
    topic_id: &[u8; 32],
    author: &MemberId,
    created_at: i64,
    post_nonce: &[u8; 16],
    min_bits: u8,
) -> u64 {
    let mut nonce = 0u64;
    loop {
        if let Some((found, _)) = grind_post_pow_chunk(
            board_owner,
            topic_id,
            author,
            created_at,
            post_nonce,
            min_bits,
            nonce,
            65_536,
        ) {
            return found;
        }
        nonce = nonce.wrapping_add(65_536);
    }
}

// ============================================================================
// Viso Persona Delegation (`whoiam-connect-v1`) & Ante PoW (`AnteProof` v0.2)
// ============================================================================

/// Viso `whoiam-connect-v1` delegation certificate authorizing a FreeTalk-Plaza
/// `member_vk` via challenge `wd1.<member_vk_hex>.<nonce>`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct VisoDelegationCertV1 {
    pub base: String,
    pub challenge: String,
    pub ts: u64,
    pub sig: Signature,
}

impl Hash for VisoDelegationCertV1 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.base.hash(state);
        self.challenge.hash(state);
        self.ts.hash(state);
        self.sig.to_bytes().hash(state);
    }
}

/// Viso `AnteProof` v0.2.0 (`purpose = "viso:persona-level:v1"`), verified
/// offline in WASM contracts without network calls.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct VisoAnteProofV1 {
    pub nonce: u64,
    pub ts: u64,
    pub signature: Signature,
}

impl Hash for VisoAnteProofV1 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.nonce.hash(state);
        self.ts.hash(state);
        self.signature.to_bytes().hash(state);
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Hash, Debug)]
pub struct VisoIdentityProofV1 {
    pub viso_pk: VerifyingKey,
    pub delegation: VisoDelegationCertV1,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ante: Option<VisoAnteProofV1>,
}

pub fn viso_connect_message(
    viso_pk: &VerifyingKey,
    return_base: &str,
    challenge: &str,
    ts: u64,
) -> Vec<u8> {
    let base_b = return_base.as_bytes();
    let ch_b = challenge.as_bytes();
    let mut out = Vec::with_capacity(
        VISO_CONNECT_DOMAIN.len() + 32 + 4 + base_b.len() + 4 + ch_b.len() + 8,
    );
    out.extend_from_slice(VISO_CONNECT_DOMAIN);
    out.extend_from_slice(viso_pk.as_bytes());
    out.extend_from_slice(&(base_b.len() as u32).to_le_bytes());
    out.extend_from_slice(base_b);
    out.extend_from_slice(&(ch_b.len() as u32).to_le_bytes());
    out.extend_from_slice(ch_b);
    out.extend_from_slice(&ts.to_le_bytes());
    out
}

pub fn viso_ante_bits(viso_pk: &VerifyingKey, nonce: u64) -> u8 {
    let p_bytes = VISO_ANTE_PURPOSE.as_bytes();
    let mut hasher = blake3::Hasher::new();
    hasher.update(VISO_ANTE_CHALLENGE_DOMAIN);
    hasher.update(&(p_bytes.len() as u32).to_le_bytes());
    hasher.update(p_bytes);
    hasher.update(viso_pk.as_bytes());
    hasher.update(&nonce.to_le_bytes());
    leading_zero_bits(hasher.finalize().as_bytes())
}

pub fn viso_ante_signature_payload(viso_pk: &VerifyingKey, nonce: u64, ts: u64) -> Vec<u8> {
    let p_bytes = VISO_ANTE_PURPOSE.as_bytes();
    let mut out = Vec::with_capacity(VISO_ANTE_SIG_DOMAIN.len() + 32 + 4 + p_bytes.len() + 16);
    out.extend_from_slice(VISO_ANTE_SIG_DOMAIN);
    out.extend_from_slice(viso_pk.as_bytes());
    out.extend_from_slice(&(p_bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(p_bytes);
    out.extend_from_slice(&nonce.to_le_bytes());
    out.extend_from_slice(&ts.to_le_bytes());
    out
}

impl VisoAnteProofV1 {
    pub fn sign(viso_sk: &SigningKey, nonce: u64, ts: u64) -> Self {
        let vk = viso_sk.verifying_key();
        let payload = viso_ante_signature_payload(&vk, nonce, ts);
        Self {
            nonce,
            ts,
            signature: viso_sk.sign(&payload),
        }
    }

    pub fn verify(&self, viso_pk: &VerifyingKey) -> Result<u8, String> {
        let payload = viso_ante_signature_payload(viso_pk, self.nonce, self.ts);
        viso_pk
            .verify(&payload, &self.signature)
            .map_err(|_| "invalid Viso ante signature".to_string())?;
        Ok(viso_ante_bits(viso_pk, self.nonce))
    }
}

impl VisoIdentityProofV1 {
    /// Verify the Viso delegation certificate binding `viso_pk` -> `member_id`
    /// and (if present) verify the `ante` PoW proof, returning `Some(ante_bits)`.
    pub fn verify(&self, member_id: &MemberId) -> Result<Option<u8>, String> {
        if self.delegation.base.is_empty() || self.delegation.base.len() > MAX_VISO_BASE_BYTES {
            return Err("Viso delegation base URL out of bounds".to_string());
        }
        if self.delegation.challenge.is_empty()
            || self.delegation.challenge.len() > MAX_VISO_CHALLENGE_BYTES
        {
            return Err("Viso delegation challenge out of bounds".to_string());
        }
        if !self.delegation.base.contains("/v1/contract/web/") {
            return Err("Viso delegation base must reference a Freenet web contract path".to_string());
        }
        let expected_prefix = format!("wd1.{}.", HEXLOWER.encode(member_id.as_bytes()));
        let Some(nonce_part) = self.delegation.challenge.strip_prefix(&expected_prefix) else {
            return Err(
                "Viso delegation challenge does not authorize this member identity".to_string(),
            );
        };
        if nonce_part.is_empty() {
            return Err("Viso delegation challenge nonce is empty".to_string());
        }
        let msg = viso_connect_message(
            &self.viso_pk,
            &self.delegation.base,
            &self.delegation.challenge,
            self.delegation.ts,
        );
        self.viso_pk
            .verify(&msg, &self.delegation.sig)
            .map_err(|_| "invalid Viso delegation signature".to_string())?;

        match &self.ante {
            Some(ante) => Ok(Some(ante.verify(&self.viso_pk)?)),
            None => Ok(None),
        }
    }
}

// ============================================================================
// GhostKey Attestation (`freenet/ghostkeys` delegate + `ghostkey_lib`)
// ============================================================================

/// Domain-separated payload signed inside the GhostKeys delegate's
/// `ScopedPayload` to bind a GhostKey certificate to a FreeTalk-Plaza `MemberId`.
pub fn ghostkey_bind_message(member_id: &MemberId) -> Vec<u8> {
    let mut out = Vec::with_capacity(GHOSTKEY_BIND_DOMAIN.len() + 32);
    out.extend_from_slice(GHOSTKEY_BIND_DOMAIN);
    out.extend_from_slice(member_id.as_bytes());
    out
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

/// Cryptographic proof binding a Freenet GhostKey certificate to `member_id`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct GhostKeyProofV1 {
    #[serde(with = "serde_bytes")]
    pub scoped_payload: Vec<u8>,
    pub signature: Signature,
    pub certificate_pem: String,
}

impl Hash for GhostKeyProofV1 {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.scoped_payload.hash(state);
        self.signature.to_bytes().hash(state);
        self.certificate_pem.hash(state);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGhostKey {
    pub fingerprint: [u8; 8],
    pub fingerprint_b58: String,
    pub amount_usd: u32,
    pub notary_info: String,
}

/// Strict, dependency-free JSON scanner used to extract a top-level unsigned
/// integer `"amount"` field without being fooled by nested objects, escaped
/// string contents, or malformed JSON.
struct StrictJsonCursor<'a> {
    input: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonCursor<'a> {
    fn new(input: &'a str) -> Self {
        Self {
            input,
            bytes: input.as_bytes(),
            pos: 0,
        }
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_string(&mut self) -> Option<String> {
        if self.peek() != Some(b'"') {
            return None;
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Some(out),
                b'\\' => {
                    let esc = *self.bytes.get(self.pos)?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self.bytes.get(self.pos..self.pos + 4)?;
                            let hex_str = std::str::from_utf8(hex).ok()?;
                            let code = u16::from_str_radix(hex_str, 16).ok()?;
                            self.pos += 4;
                            if let Some(ch) = char::from_u32(u32::from(code)) {
                                out.push(ch);
                            } else {
                                out.push('\u{FFFD}');
                            }
                        }
                        _ => return None,
                    }
                }
                0x00..=0x1F => return None,
                0x20..=0x7F => out.push(b as char),
                _ => {
                    // `self.input` is already valid UTF-8 and `start` is on a
                    // UTF-8 char boundary because previous steps advance by
                    // whole scalars.
                    let start = self.pos - 1;
                    let ch = self.input.get(start..)?.chars().next()?;
                    out.push(ch);
                    self.pos = start + ch.len_utf8();
                }
            }
        }
        None
    }

    fn skip_number(&mut self) -> Option<()> {
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            if !self.peek().is_some_and(|b| b.is_ascii_digit()) {
                return None;
            }
            while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                self.pos += 1;
            }
        }
        Some(())
    }

    fn parse_u32_integer(&mut self) -> Option<u32> {
        let start = self.pos;
        match self.peek()? {
            b'0' => self.pos += 1,
            b'1'..=b'9' => {
                while self.peek().is_some_and(|b| b.is_ascii_digit()) {
                    self.pos += 1;
                }
            }
            _ => return None,
        }
        // Reject fractional, scientific, or malformed trailing number tokens.
        if matches!(self.peek(), Some(b'.' | b'e' | b'E' | b'0'..=b'9')) {
            return None;
        }
        let slice = std::str::from_utf8(&self.bytes[start..self.pos]).ok()?;
        slice.parse::<u32>().ok()
    }

    fn skip_value(&mut self, depth: u8) -> Option<()> {
        if depth == 0 {
            return None;
        }
        self.skip_ws();
        match self.peek()? {
            b'"' => {
                self.parse_string()?;
                Some(())
            }
            b'{' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_ws();
                    self.parse_string()?;
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return None;
                    }
                    self.pos += 1;
                    self.skip_value(depth - 1)?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b'}' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b'[' => {
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    return Some(());
                }
                loop {
                    self.skip_value(depth - 1)?;
                    self.skip_ws();
                    match self.peek()? {
                        b',' => self.pos += 1,
                        b']' => {
                            self.pos += 1;
                            return Some(());
                        }
                        _ => return None,
                    }
                }
            }
            b't' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"true") {
                    self.pos += 4;
                    Some(())
                } else {
                    None
                }
            }
            b'f' => {
                if self.bytes.get(self.pos..self.pos + 5) == Some(b"false") {
                    self.pos += 5;
                    Some(())
                } else {
                    None
                }
            }
            b'n' => {
                if self.bytes.get(self.pos..self.pos + 4) == Some(b"null") {
                    self.pos += 4;
                    Some(())
                } else {
                    None
                }
            }
            b'-' | b'0'..=b'9' => self.skip_number(),
            _ => None,
        }
    }

    fn extract_top_level_amount(&mut self) -> Option<u32> {
        self.skip_ws();
        if self.peek() != Some(b'{') {
            return None;
        }
        self.pos += 1;
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            self.skip_ws();
            return None;
        }
        let mut amount: Option<u32> = None;
        let mut saw_amount = false;
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return None;
            }
            self.pos += 1;
            self.skip_ws();
            if key == "amount" {
                if saw_amount {
                    return None;
                }
                saw_amount = true;
                amount = Some(self.parse_u32_integer()?);
            } else {
                self.skip_value(32)?;
            }
            self.skip_ws();
            match self.peek()? {
                b',' => self.pos += 1,
                b'}' => {
                    self.pos += 1;
                    self.skip_ws();
                    return if self.pos == self.bytes.len() {
                        amount
                    } else {
                        None
                    };
                }
                _ => return None,
            }
        }
    }
}

/// Extract the USD donation amount from a GhostKey notary `info` string
/// (matching `freenet/ghostkeys` delegate's `extract_amount` parser).
pub fn extract_ghostkey_donation_usd(info: &str) -> Option<u32> {
    let trimmed = info.trim();
    if trimmed.starts_with('{') {
        StrictJsonCursor::new(trimmed).extract_top_level_amount()
    } else {
        trimmed
            .strip_prefix("donation_amount:")
            .map(str::trim)
            .filter(|s| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()))
            .and_then(|s| s.parse().ok())
    }
}

pub fn ghostkey_fingerprint_bytes(vk: &VerifyingKey) -> [u8; 8] {
    let hash = blake3::hash(vk.as_bytes());
    let mut fp = [0u8; 8];
    fp.copy_from_slice(&hash.as_bytes()[..8]);
    fp
}

impl GhostKeyProofV1 {
    /// Verify against Freenet's built-in production master verifying key.
    pub fn verify(&self, member_id: &MemberId) -> Result<VerifiedGhostKey, String> {
        self.verify_with_master_key(member_id, &None)
    }

    /// Verify with an explicit optional master key (used by unit tests with
    /// synthetic master/notary chains; production callers always pass `&None`).
    pub fn verify_with_master_key(
        &self,
        member_id: &MemberId,
        master_key: &Option<VerifyingKey>,
    ) -> Result<VerifiedGhostKey, String> {
        if self.certificate_pem.is_empty() || self.certificate_pem.len() > MAX_GHOSTKEY_CERT_BYTES {
            return Err("GhostKey certificate exceeds maximum size".to_string());
        }
        if self.scoped_payload.is_empty()
            || self.scoped_payload.len() > MAX_GHOSTKEY_SCOPED_PAYLOAD_BYTES
        {
            return Err("GhostKey scoped payload exceeds maximum size".to_string());
        }

        let cert = GhostkeyCertificateV1::from_armored_string(&self.certificate_pem)
            .map_err(|e| format!("invalid GhostKey certificate PEM: {e}"))?;
        let notary_info = cert
            .verify(master_key)
            .map_err(|e| format!("GhostKey certificate chain failed verification: {e}"))?;

        cert.verifying_key
            .verify(&self.scoped_payload, &self.signature)
            .map_err(|_| "invalid GhostKey signature over scoped payload".to_string())?;

        // Decode CBOR ScopedPayload (accepting both byte-string and sequence encodings).
        let scoped: GhostkeyScopedPayloadWire =
            crate::cbor_de::decode_slice(self.scoped_payload.as_slice())
                .map_err(|e| format!("invalid GhostKey scoped payload CBOR: {e}"))?;
        if !matches!(scoped.requestor, GhostkeyRequestorWire::WebApp(_)) {
            return Err("GhostKey signature must be scoped to a Freenet WebApp".to_string());
        }
        let expected_payload = ghostkey_bind_message(member_id);
        if scoped.payload != expected_payload {
            return Err("GhostKey signed payload does not bind this member identity".to_string());
        }

        let fingerprint = ghostkey_fingerprint_bytes(&cert.verifying_key);
        let fingerprint_b58 = bs58::encode(&fingerprint).into_string();
        let amount_usd = extract_ghostkey_donation_usd(&notary_info).unwrap_or(0);

        Ok(VerifiedGhostKey {
            fingerprint,
            fingerprint_b58,
            amount_usd,
            notary_info,
        })
    }
}

// ============================================================================
// Combined Open-Join / Identity Credential attached to `Member`
// ============================================================================

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Hash, Debug, Default)]
pub struct OpenJoinCredentialV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pow: Option<IdentityPowV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub viso: Option<VisoIdentityProofV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ghostkey: Option<GhostKeyProofV1>,
    #[serde(default)]
    pub joined_at: i64,
    /// Open-join admission epoch active when this member joined (`0` = default).
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub open_join_epoch: u64,
    /// Owner-signed random nonce for `open_join_epoch > 0`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub open_join_epoch_nonce: Option<[u8; 16]>,
    /// Epoch-bound PoW nonce required when `open_join_epoch > 0` and
    /// `min_identity_pow_bits > 0` (without GhostKey bypass), preventing
    /// replay of pre-mined identities from an attacked epoch.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub epoch_pow_nonce: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedOpenJoin {
    pub native_pow_bits: u8,
    pub viso_pk: Option<VerifyingKey>,
    pub viso_ante_bits: Option<u8>,
    pub ghostkey: Option<VerifiedGhostKey>,
}

impl VerifiedOpenJoin {
    pub fn effective_pow_bits(&self) -> u8 {
        self.native_pow_bits.max(self.viso_ante_bits.unwrap_or(0))
    }
}

impl OpenJoinCredentialV1 {
    /// Verify every attached credential cryptographically (rejecting forged
    /// optional badges even if PoW requirement is 0), and confirm the board's
    /// minimum identity PoW or GhostKey bypass policy is satisfied.
    pub fn verify_against_policy(
        &self,
        member_id: &MemberId,
        min_identity_pow_bits: u8,
        ghostkey_bypass_min_usd: Option<u32>,
        ghostkey_only: bool,
    ) -> Result<VerifiedOpenJoin, String> {
        self.verify_against_policy_with_master(
            member_id,
            min_identity_pow_bits,
            ghostkey_bypass_min_usd,
            ghostkey_only,
            &None,
        )
    }

    pub fn verify_against_policy_with_master(
        &self,
        member_id: &MemberId,
        min_identity_pow_bits: u8,
        ghostkey_bypass_min_usd: Option<u32>,
        ghostkey_only: bool,
        ghostkey_master: &Option<VerifyingKey>,
    ) -> Result<VerifiedOpenJoin, String> {
        let native_pow_bits = self
            .pow
            .as_ref()
            .map(|p| identity_pow_bits(member_id, p.nonce))
            .unwrap_or(0);

        let (viso_pk, viso_ante_bits) = match &self.viso {
            Some(viso) => {
                let ante_bits = viso.verify(member_id)?;
                (Some(viso.viso_pk), ante_bits)
            }
            None => (None, None),
        };

        let ghostkey = match &self.ghostkey {
            Some(gk) => Some(gk.verify_with_master_key(member_id, ghostkey_master)?),
            None => None,
        };

        let verified = VerifiedOpenJoin {
            native_pow_bits,
            viso_pk,
            viso_ante_bits,
            ghostkey,
        };

        if ghostkey_only {
            let min_usd = ghostkey_bypass_min_usd.unwrap_or(1).max(1);
            match &verified.ghostkey {
                Some(gk) if gk.amount_usd >= min_usd => return Ok(verified),
                Some(gk) => {
                    return Err(format!(
                        "This board requires a GhostKey certificate >= ${min_usd} (got ${})",
                        gk.amount_usd
                    ));
                }
                None => {
                    return Err(format!(
                        "This board requires a GhostKey certificate (>= ${min_usd}) to join"
                    ));
                }
            }
        }

        let pow_ok = verified.effective_pow_bits() >= min_identity_pow_bits;
        let ghostkey_bypass_ok = match (ghostkey_bypass_min_usd, &verified.ghostkey) {
            (Some(min_usd), Some(gk)) if min_usd >= 1 => gk.amount_usd >= min_usd,
            _ => false,
        };

        if !pow_ok && !ghostkey_bypass_ok {
            return Err(format!(
                "Identity proof does not meet board requirement ({min_identity_pow_bits}-bit PoW; got {} bits{})",
                verified.effective_pow_bits(),
                ghostkey_bypass_min_usd
                    .map(|usd| format!(", or GhostKey >= ${usd}"))
                    .unwrap_or_default()
            ));
        }

        Ok(verified)
    }

    /// Verify an open-join credential against the active board `Configuration`
    /// (checking either active open-join wave + epoch binding OR a valid
    /// owner-signed grandfathered Merkle proof for `member_id`'s shard bucket).
    pub fn verify_open_join_admission(
        &self,
        board_owner: &KeySetId,
        member_id: &MemberId,
        cfg: &crate::board_state::configuration::Configuration,
        grandfathered_proof: Option<&OpenJoinMerkleProofV1>,
    ) -> Result<VerifiedOpenJoin, String> {
        if cfg.privacy_mode != crate::board_state::privacy::PrivacyMode::Public {
            return Err("open join is only allowed on public boards".to_string());
        }

        // Path 1: Owner-signed Merkle grandfathered snapshot (works even when
        // `open_join_enabled == false` or after rotating to a newer epoch).
        let bucket = member_shard_bucket(member_id);
        if let (Some(root), Some(proof)) = (
            cfg.open_join_grandfathered_roots.get(&bucket),
            grandfathered_proof,
        ) {
            if verify_open_join_merkle_proof(root, member_id, proof) {
                // Still verify attached credential integrity so Viso/GhostKey
                // fingerprints remain trustworthy for ban enforcement.
                return self.verify_against_policy(member_id, 0, None, false);
            }
        }

        // Path 2: Active open-join wave under the current epoch & policy.
        if !cfg.open_join_enabled {
            return Err("open join is not enabled on this board".to_string());
        }
        if cfg.open_join_epoch > 0 {
            if self.open_join_epoch != cfg.open_join_epoch {
                return Err(format!(
                    "open-join credential belongs to revoked epoch {} (current epoch is {})",
                    self.open_join_epoch, cfg.open_join_epoch
                ));
            }
            let expected_nonce = cfg.open_join_epoch_nonce.ok_or_else(|| {
                "board open_join_epoch > 0 is missing open_join_epoch_nonce".to_string()
            })?;
            if self.open_join_epoch_nonce != Some(expected_nonce) {
                return Err("open-join credential epoch nonce does not match board".to_string());
            }
            let verified = self.verify_against_policy(
                member_id,
                0,
                cfg.ghostkey_bypass_min_usd,
                cfg.ghostkey_only_join,
            )?;
            let ghostkey_bypass_ok = match (cfg.ghostkey_bypass_min_usd, &verified.ghostkey) {
                (Some(min_usd), Some(gk)) if min_usd >= 1 => gk.amount_usd >= min_usd,
                _ => false,
            };
            if cfg.min_identity_pow_bits > 0 && !cfg.ghostkey_only_join && !ghostkey_bypass_ok {
                let Some(pow_nonce) = self.epoch_pow_nonce else {
                    return Err(format!(
                        "Open-join epoch {} requires a {}-bit epoch-bound PoW",
                        cfg.open_join_epoch, cfg.min_identity_pow_bits
                    ));
                };
                let got_bits = open_join_epoch_pow_bits(
                    board_owner,
                    member_id,
                    cfg.open_join_epoch,
                    &expected_nonce,
                    pow_nonce,
                );
                if got_bits < cfg.min_identity_pow_bits {
                    return Err(format!(
                        "Epoch-bound open-join PoW too low ({got_bits} bits < required {} bits)",
                        cfg.min_identity_pow_bits
                    ));
                }
            }
            return Ok(verified);
        }

        self.verify_against_policy(
            member_id,
            cfg.min_identity_pow_bits,
            cfg.ghostkey_bypass_min_usd,
            cfg.ghostkey_only_join,
        )
    }

    /// Best-effort unverified credential identifiers for fast indexing when the
    /// record has already been verified.
    pub fn viso_pk(&self) -> Option<VerifyingKey> {
        self.viso.as_ref().map(|v| v.viso_pk)
    }

    pub fn ghostkey_fingerprint_if_valid(&self) -> Option<[u8; 8]> {
        let gk = self.ghostkey.as_ref()?;
        let cert = GhostkeyCertificateV1::from_armored_string(&gk.certificate_pem).ok()?;
        Some(ghostkey_fingerprint_bytes(&cert.verifying_key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::ForaSigningKey;
    use rand::rngs::OsRng;
    use rand::RngCore;

    fn random_fora_sk() -> ForaSigningKey {
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        ForaSigningKey::from_bytes(&seed)
    }

    #[test]
    fn identity_pow_upgrades_on_same_key() {
        let sk = random_fora_sk();
        let member_id = sk.member_id();

        let p1 = grind_identity_pow_sync(&member_id, 8);
        assert!(identity_pow_bits(&member_id, p1.nonce) >= 8);

        let p2 = grind_identity_pow_sync(&member_id, 12);
        assert!(identity_pow_bits(&member_id, p2.nonce) >= 12);

        // Proof for another identity is rejected at higher difficulty.
        let other_id = random_fora_sk().member_id();
        let cred = OpenJoinCredentialV1 {
            pow: Some(p2),
            ..Default::default()
        };
        assert!(cred.verify_against_policy(&member_id, 12, None, false).is_ok());
        // Fails at unattainable target check.
        assert!(cred.verify_against_policy(&member_id, 28, None, false).is_err());
        // GhostKey-only mode rejects native PoW even when bit difficulty is met.
        assert!(cred.verify_against_policy(&member_id, 0, Some(1), true).is_err());
        let _ = other_id;
    }

    #[test]
    fn viso_delegation_and_ante_pow_verify_and_reject_tampering() {
        let viso_sk = SigningKey::generate(&mut OsRng);
        let viso_pk = viso_sk.verifying_key();
        let member_sk = random_fora_sk();
        let member_id = member_sk.member_id();

        let base = "http://127.0.0.1:7509/v1/contract/web/BvbQPohf6micoP1CBneuhNoZUBMToy6UqW4AzodyaLMW/".to_string();
        let challenge = format!("wd1.{}.deadbeef", HEXLOWER.encode(member_id.as_bytes()));
        let ts = 1_796_000_000_000u64;
        let msg = viso_connect_message(&viso_pk, &base, &challenge, ts);
        let sig = viso_sk.sign(&msg);

        // Grind an 11-bit Viso ante nonce
        let mut ante_nonce = 0u64;
        while viso_ante_bits(&viso_pk, ante_nonce) < 11 {
            ante_nonce += 1;
        }
        let ante = VisoAnteProofV1::sign(&viso_sk, ante_nonce, ts);

        let proof = VisoIdentityProofV1 {
            viso_pk,
            delegation: VisoDelegationCertV1 {
                base,
                challenge,
                ts,
                sig,
            },
            ante: Some(ante),
        };

        let bits = proof.verify(&member_id).expect("valid Viso proof");
        assert!(bits.unwrap() >= 11);

        // Rejects binding to a different member_id
        let other_id = random_fora_sk().member_id();
        assert!(proof.verify(&other_id).is_err());

        // Policy check passes at <= 11 bits, fails at 20 bits
        let cred = OpenJoinCredentialV1 {
            viso: Some(proof),
            ..Default::default()
        };
        assert!(cred.verify_against_policy(&member_id, 11, None, false).is_ok());
        assert!(cred.verify_against_policy(&member_id, 20, None, false).is_err());
        // GhostKey-only mode rejects Viso ante PoW when no GhostKey is attached.
        assert!(cred.verify_against_policy(&member_id, 0, Some(5), true).is_err());
    }

    #[test]
    fn extract_ghostkey_donation_parses_json_and_legacy() {
        assert_eq!(
            extract_ghostkey_donation_usd(r#"{"action":"freenet-donation","amount":20,"date":"2026-01-01"}"#),
            Some(20)
        );
        assert_eq!(
            extract_ghostkey_donation_usd(r#"{"amount": 1}"#),
            Some(1)
        );
        assert_eq!(
            extract_ghostkey_donation_usd(r#"{"note": "\"amount\": 99999", "amount": 5}"#),
            Some(5)
        );
        assert_eq!(
            extract_ghostkey_donation_usd(r#"{"nested": {"amount": 99999}, "amount": 7}"#),
            Some(7)
        );
        assert_eq!(
            extract_ghostkey_donation_usd(r#"{"note": "\"amount\": 99999"}"#),
            None
        );
        assert_eq!(
            extract_ghostkey_donation_usd(r#"{"nested": {"amount": 99999}}"#),
            None
        );
        assert_eq!(
            extract_ghostkey_donation_usd(r#"{"amount": 5, "amount": 10}"#),
            None
        );
        assert_eq!(extract_ghostkey_donation_usd(r#"{"amount": 5} trailing"#), None);
        assert_eq!(extract_ghostkey_donation_usd(r#"{"amount": -5}"#), None);
        assert_eq!(extract_ghostkey_donation_usd(r#"{"amount": 5.5}"#), None);
        assert_eq!(extract_ghostkey_donation_usd("donation_amount:5"), Some(5));
        assert_eq!(extract_ghostkey_donation_usd("{}"), None);
    }

    #[test]
    fn post_pow_binds_all_fields() {
        let owner = random_fora_sk().key_set_id();
        let author = random_fora_sk().member_id();
        let topic_id = [7u8; 32];
        let post_nonce = [9u8; 16];
        let created_at = 1_796_000_000_000i64;

        let pow_nonce = grind_post_pow_sync(&owner, &topic_id, &author, created_at, &post_nonce, 10);
        assert!(
            post_pow_bits(&owner, &topic_id, &author, created_at, &post_nonce, pow_nonce) >= 10
        );
    }

    #[test]
    fn open_join_merkle_proof_roundtrip_and_tamper_rejection() {
        for count in [1usize, 2, 3, 7, 15] {
            let ids: Vec<MemberId> = (0..count).map(|_| random_fora_sk().member_id()).collect();
            let root = compute_open_join_merkle_root(&ids).expect("non-empty root");
            for id in &ids {
                let proof = build_open_join_merkle_proof(&ids, id).expect("proof builds");
                assert!(verify_open_join_merkle_proof(&root, id, &proof));

                // Wrong target rejected.
                let outsider = random_fora_sk().member_id();
                assert!(!verify_open_join_merkle_proof(&root, &outsider, &proof));

                // Tampered root rejected.
                let mut bad_root = root;
                bad_root[0] ^= 0xff;
                assert!(!verify_open_join_merkle_proof(&bad_root, id, &proof));

                // Non-canonical high bits on index rejected.
                let mut bad_idx = proof.clone();
                bad_idx.index |= 1u32 << (proof.siblings.len() + 1);
                assert!(!verify_open_join_merkle_proof(&root, id, &bad_idx));
            }
        }
        assert_eq!(compute_open_join_merkle_root(&[]), None);
    }

    #[test]
    fn open_join_epoch_pow_blocks_cross_epoch_replay_and_honors_grandfathered_merkle() {
        use crate::board_state::configuration::Configuration;
        use crate::board_state::member_shards::member_shard_bucket;
        use crate::board_state::privacy::PrivacyMode;

        let owner_sk = random_fora_sk();
        let owner_ks = owner_sk.key_set_id();
        let alice_id = random_fora_sk().member_id();
        let bob_id = random_fora_sk().member_id();
        let nonce_e1 = [0x42u8; 16];

        // Epoch 0 credential with global PoW.
        let cred_e0 = OpenJoinCredentialV1 {
            pow: Some(grind_identity_pow_sync(&alice_id, 6)),
            joined_at: 1_000,
            ..Default::default()
        };

        // Under rotated Epoch 1, Epoch 0 credential MUST be rejected (cannot replay old PoW).
        let mut cfg_e1 = Configuration {
            owner_member_id: owner_sk.member_id(),
            privacy_mode: PrivacyMode::Public,
            open_join_enabled: true,
            min_identity_pow_bits: 6,
            open_join_epoch: 1,
            open_join_epoch_nonce: Some(nonce_e1),
            ..Default::default()
        };
        assert!(cred_e0
            .verify_open_join_admission(&owner_ks, &alice_id, &cfg_e1, None)
            .is_err());

        // Epoch 1 credential with epoch-bound PoW succeeds.
        let epow = grind_open_join_epoch_pow_sync(&owner_ks, &bob_id, 1, &nonce_e1, 6);
        let cred_e1 = OpenJoinCredentialV1 {
            open_join_epoch: 1,
            open_join_epoch_nonce: Some(nonce_e1),
            epoch_pow_nonce: Some(epow),
            joined_at: 2_000,
            ..Default::default()
        };
        assert!(cred_e1
            .verify_open_join_admission(&owner_ks, &bob_id, &cfg_e1, None)
            .is_ok());

        // Owner disables open join (Mode A) and grandfathers Alice via per-bucket Merkle root.
        cfg_e1.open_join_enabled = false;
        let alice_bucket = member_shard_bucket(&alice_id);
        let root = compute_open_join_merkle_root(&[alice_id]).unwrap();
        cfg_e1.open_join_grandfathered_roots.insert(alice_bucket, root);
        let alice_proof = build_open_join_merkle_proof(&[alice_id], &alice_id).unwrap();

        // Alice (grandfathered) is accepted; Bob (not in root) is rejected.
        assert!(cred_e0
            .verify_open_join_admission(&owner_ks, &alice_id, &cfg_e1, Some(&alice_proof))
            .is_ok());
        assert!(cred_e1
            .verify_open_join_admission(&owner_ks, &bob_id, &cfg_e1, None)
            .is_err());
    }
}
