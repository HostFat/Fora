//! Personal per-member DM inbox contract state.
//!
//! Kept completely outside the board contract (`0 bytes` added to the board):
//! each member's 32-byte `KeySetId` defines a deterministic personal inbox
//! contract where other members can deposit encrypted DM invite tokens.
//! Actual DM messages live in separate 1:1 `plaza-dm` contracts.

use crate::sort::CompactSort;
use crate::board_state::member_shards::{merge_owner_keys, verify_owner_keys_binding};
use crate::crypto::{
    identity_key_set_id, payload_id_hash, sig_tie_hash, ForaSigningKey, KeySetId, SignatureSet,
    VerifyingKeySet, HYBRID_DEFAULT, SIGNING_DOMAIN_DM_INBOX,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashMap, HashSet};

pub const DM_INBOX_PROTOCOL_VERSION: u16 = 1;
pub const MAX_DM_INBOX_ENTRIES: usize = 48;
pub const MAX_DM_INBOX_ENTRIES_PER_SENDER: usize = 4;
pub const MAX_DM_INBOX_DISMISSED: usize = 64;
pub const MAX_DM_INBOX_COMMITMENTS: usize = 64;
pub const MAX_DM_INBOX_CIPHERTEXT_BYTES: usize = 2048;
pub const MAX_DM_INBOX_STATE_BYTES: usize = 1024 * 1024;
/// Upper bound on inbox timestamps (2100-01-01T00:00:00Z in ms) so attackers
/// cannot pin entries permanently at `i64::MAX` or evade dismissal floors.
pub const MAX_DM_INBOX_TIMESTAMP_MS: i64 = 4_102_444_800_000;
/// Minimum leading zero bits required on `blake3(POW_DOMAIN || ... || pow_nonce)`
/// for every `DmInboxEntryV1` (~32,768 blake3 hashes, ~5-15ms in browser WASM).
pub const DM_INBOX_POW_BITS: u8 = 15;
/// Higher PoW threshold (20 bits, 32x baseline cost) granting priority tier 1
/// over baseline-PoW entries so Year-2100 low-PoW spam cannot blackhole open inboxes.
pub const DM_INBOX_PRIORITY_POW_BITS: u8 = DM_INBOX_POW_BITS + 5;

const ENTRY_ID_DOMAIN: &[u8] = b"fora-v2-dm-inbox-entry-id";
const ENTRY_SIGN_DOMAIN: &[u8] = b"fora-dm-inbox-entry-v2\0";
const DISMISS_SIGN_DOMAIN: &[u8] = b"fora-dm-inbox-dismiss-v2\0";
const POW_DOMAIN: &[u8] = b"fora-dm-inbox-pow-v2\0";
const BOARD_KEY_CONTEXT: &str = "fora-dm-inbox-board-key-v2";
const BOARD_PROOF_DOMAIN: &[u8] = b"fora-dm-inbox-board-proof-v2\0";
const POLICY_SIGN_DOMAIN: &[u8] = b"fora-dm-inbox-policy-v2\0";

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

pub(crate) fn cbor_encoded_len<T: Serialize>(value: &T) -> usize {
    let mut counter = CountingWriter(0);
    ciborium::ser::into_writer(value, &mut counter).expect("CBOR length measurement");
    counter.0
}

#[derive(Serialize)]
struct DmInboxEntryIdPayload<'a> {
    recipient_id: &'a KeySetId,
    sender_id: &'a KeySetId,
    created_at: i64,
    ephemeral_pk: &'a [u8; 32],
    nonce: &'a [u8; 12],
    ciphertext: &'a [u8],
    pow_nonce: u64,
    board_tag: Option<&'a KeySetId>,
}

/// Derive a blind, recipient-specific signing key from a private board secret
/// and the recipient's `KeySetId`.
///
/// Because the key is derived from both `board_secret` and `recipient_id`, the
/// corresponding public tag reveals nothing about which board the user belongs
/// to and is completely unlinkable across two recipients on the same board.
pub fn derive_board_commitment_key(
    board_secret: &[u8; 32],
    recipient_id: &KeySetId,
) -> ForaSigningKey {
    let mut material = [0u8; 64];
    material[..32].copy_from_slice(board_secret);
    material[32..].copy_from_slice(recipient_id.as_bytes());
    let seed = blake3::derive_key(BOARD_KEY_CONTEXT, &material);
    ForaSigningKey::from_bytes(&seed)
}

/// Derive the 32-byte blind, unlinkable board commitment tag (`KeySetId`) for
/// `(board_secret, recipient_id)`.
pub fn derive_board_commitment_tag(
    board_secret: &[u8; 32],
    recipient_id: &KeySetId,
) -> KeySetId {
    let key = derive_board_commitment_key(board_secret, recipient_id);
    identity_key_set_id(&key.token_verifying_key())
}

fn leading_zero_bits(hash: &[u8; 32]) -> u32 {
    let mut count = 0u32;
    for &byte in hash {
        if byte == 0 {
            count += 8;
        } else {
            count += byte.leading_zeros();
            break;
        }
    }
    count
}

/// Compute the domain-separated blake3 PoW digest for a DM inbox entry.
pub fn dm_inbox_pow_hash(
    recipient_id: &KeySetId,
    sender_id: &KeySetId,
    created_at: i64,
    ephemeral_pk: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    pow_nonce: u64,
) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(POW_DOMAIN);
    hasher.update(recipient_id.as_bytes());
    hasher.update(sender_id.as_bytes());
    hasher.update(&created_at.to_le_bytes());
    hasher.update(ephemeral_pk);
    hasher.update(nonce);
    hasher.update(ciphertext);
    hasher.update(&pow_nonce.to_le_bytes());
    *hasher.finalize().as_bytes()
}

/// Deterministically grind a `pow_nonce` satisfying at least `min_bits` leading
/// zero bits on `dm_inbox_pow_hash`.
pub fn grind_pow(
    recipient_id: &KeySetId,
    sender_id: &KeySetId,
    created_at: i64,
    ephemeral_pk: &[u8; 32],
    nonce: &[u8; 12],
    ciphertext: &[u8],
    min_bits: u8,
) -> u64 {
    let mut base = blake3::Hasher::new();
    base.update(POW_DOMAIN);
    base.update(recipient_id.as_bytes());
    base.update(sender_id.as_bytes());
    base.update(&created_at.to_le_bytes());
    base.update(ephemeral_pk);
    base.update(nonce);
    base.update(ciphertext);
    let required = u32::from(min_bits);
    let mut pow_nonce = 0u64;
    loop {
        let mut h = base.clone();
        h.update(&pow_nonce.to_le_bytes());
        let digest = *h.finalize().as_bytes();
        if leading_zero_bits(&digest) >= required {
            return pow_nonce;
        }
        pow_nonce = pow_nonce.wrapping_add(1);
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxParametersV1 {
    pub protocol_version: u16,
    pub recipient_id: KeySetId,
}

impl DmInboxParametersV1 {
    pub fn new(recipient_id: KeySetId) -> Self {
        Self {
            protocol_version: DM_INBOX_PROTOCOL_VERSION,
            recipient_id,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != DM_INBOX_PROTOCOL_VERSION {
            return Err(format!(
                "unsupported dm inbox protocol version {}",
                self.protocol_version
            ));
        }
        Ok(())
    }
}

/// Decrypted payload inside `DmInboxEntryV1::ciphertext`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxPayloadV1 {
    pub contract_id: [u8; 32],
    pub token: [u8; 32],
    pub key_version: u32,
    pub key: [u8; 32],
    pub board_owner: KeySetId,
    pub sender_nickname: String,
}

/// Recipient-signed inbox access policy allowing a user to optionally require
/// senders to prove membership in one of the recipient's private boards without
/// revealing which boards the recipient belongs to.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxPolicyV1 {
    pub generation: u64,
    pub require_board_commitment: bool,
    /// Canonically sorted, deduplicated blind board tags (<= MAX_DM_INBOX_COMMITMENTS).
    pub allowed_tags: Vec<KeySetId>,
    pub signature: SignatureSet,
}

impl DmInboxPolicyV1 {
    fn sign_bytes(
        recipient_id: &KeySetId,
        generation: u64,
        require_board_commitment: bool,
        allowed_tags: &[KeySetId],
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            POLICY_SIGN_DOMAIN.len() + 32 + 8 + 1 + 4 + allowed_tags.len() * 32,
        );
        buf.extend_from_slice(POLICY_SIGN_DOMAIN);
        buf.extend_from_slice(recipient_id.as_bytes());
        buf.extend_from_slice(&generation.to_le_bytes());
        buf.push(u8::from(require_board_commitment));
        buf.extend_from_slice(&(allowed_tags.len() as u32).to_le_bytes());
        for tag in allowed_tags {
            buf.extend_from_slice(tag.as_bytes());
        }
        buf
    }

    pub fn new(
        recipient_sk: &ForaSigningKey,
        generation: u64,
        require_board_commitment: bool,
        mut allowed_tags: Vec<KeySetId>,
    ) -> Self {
        allowed_tags.compact_sort();
        allowed_tags.dedup();
        allowed_tags.truncate(MAX_DM_INBOX_COMMITMENTS);
        let recipient_id = recipient_sk.key_set_id();
        let msg = Self::sign_bytes(
            &recipient_id,
            generation,
            require_board_commitment,
            &allowed_tags,
        );
        let signature = recipient_sk.sign_raw(SIGNING_DOMAIN_DM_INBOX, &msg, HYBRID_DEFAULT);
        Self {
            generation,
            require_board_commitment,
            allowed_tags,
            signature,
        }
    }

    pub fn verify(
        &self,
        recipient_id: &KeySetId,
        recipient_keys: &VerifyingKeySet,
    ) -> Result<(), String> {
        if self.generation == 0 || self.generation == u64::MAX {
            return Err("dm inbox policy generation is out of range".to_string());
        }
        if self.allowed_tags.len() > MAX_DM_INBOX_COMMITMENTS {
            return Err("dm inbox policy has too many allowed tags".to_string());
        }
        for pair in self.allowed_tags.windows(2) {
            if pair[0] >= pair[1] {
                return Err(
                    "dm inbox policy allowed_tags must be strictly sorted and unique".to_string(),
                );
            }
        }
        let msg = Self::sign_bytes(
            recipient_id,
            self.generation,
            self.require_board_commitment,
            &self.allowed_tags,
        );
        recipient_keys
            .verify_exact(HYBRID_DEFAULT, SIGNING_DOMAIN_DM_INBOX, &msg, &self.signature)
            .map_err(|e| format!("invalid dm inbox policy signature: {e}"))
    }

    /// Deterministic blake3 digest used in `DmInboxSummaryV1` for policy sync.
    pub fn digest(&self) -> [u8; 32] {
        let mut hasher = blake3::Hasher::new();
        hasher.update(POLICY_SIGN_DOMAIN);
        hasher.update(&self.generation.to_le_bytes());
        hasher.update(&[u8::from(self.require_board_commitment)]);
        hasher.update(&(self.allowed_tags.len() as u32).to_le_bytes());
        for tag in &self.allowed_tags {
            hasher.update(tag.as_bytes());
        }
        hasher.update(&sig_tie_hash(&self.signature));
        *hasher.finalize().as_bytes()
    }
}

/// Zero-knowledge blind board membership proof attached to a `DmInboxEntryV1`.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxBoardProofV1 {
    pub tag: KeySetId,
    pub tag_keys: VerifyingKeySet,
    pub signature: SignatureSet,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxEntryV1 {
    pub id: [u8; 32],
    pub sender_vk: VerifyingKeySet,
    pub created_at: i64,
    pub ephemeral_pk: [u8; 32],
    pub nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    #[serde(default)]
    pub pow_nonce: u64,
    pub signature: SignatureSet,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub board_proof: Option<DmInboxBoardProofV1>,
}

impl DmInboxEntryV1 {
    /// Derive the deterministic canonical record ID from payload fields (never
    /// from randomized PQ signature bytes), including the optional blind board
    /// commitment tag so entries with differing `board_proof` never collide.
    #[allow(clippy::too_many_arguments)]
    pub fn derive_id(
        recipient_id: &KeySetId,
        sender_id: &KeySetId,
        created_at: i64,
        ephemeral_pk: &[u8; 32],
        nonce: &[u8; 12],
        ciphertext: &[u8],
        pow_nonce: u64,
        board_tag: Option<&KeySetId>,
    ) -> [u8; 32] {
        payload_id_hash(
            ENTRY_ID_DOMAIN,
            &DmInboxEntryIdPayload {
                recipient_id,
                sender_id,
                created_at,
                ephemeral_pk,
                nonce,
                ciphertext,
                pow_nonce,
                board_tag,
            },
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_bytes(
        recipient_id: &KeySetId,
        id: &[u8; 32],
        sender_id: &KeySetId,
        created_at: i64,
        ephemeral_pk: &[u8; 32],
        nonce: &[u8; 12],
        ciphertext: &[u8],
        pow_nonce: u64,
    ) -> Vec<u8> {
        let mut buf = Vec::with_capacity(
            ENTRY_SIGN_DOMAIN.len() + 32 + 32 + 32 + 8 + 32 + 12 + ciphertext.len() + 8,
        );
        buf.extend_from_slice(ENTRY_SIGN_DOMAIN);
        buf.extend_from_slice(recipient_id.as_bytes());
        buf.extend_from_slice(id);
        buf.extend_from_slice(sender_id.as_bytes());
        buf.extend_from_slice(&created_at.to_le_bytes());
        buf.extend_from_slice(ephemeral_pk);
        buf.extend_from_slice(nonce);
        buf.extend_from_slice(ciphertext);
        buf.extend_from_slice(&pow_nonce.to_le_bytes());
        buf
    }

    fn board_proof_sign_bytes(
        recipient_id: &KeySetId,
        id: &[u8; 32],
        sender_id: &KeySetId,
        created_at: i64,
        ciphertext: &[u8],
    ) -> Vec<u8> {
        let ct_hash = blake3::hash(ciphertext);
        let mut buf = Vec::with_capacity(BOARD_PROOF_DOMAIN.len() + 32 + 32 + 32 + 8 + 32);
        buf.extend_from_slice(BOARD_PROOF_DOMAIN);
        buf.extend_from_slice(recipient_id.as_bytes());
        buf.extend_from_slice(id);
        buf.extend_from_slice(sender_id.as_bytes());
        buf.extend_from_slice(&created_at.to_le_bytes());
        buf.extend_from_slice(ct_hash.as_bytes());
        buf
    }

    pub fn sender_id(&self) -> KeySetId {
        identity_key_set_id(&self.sender_vk)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn new_with_board_proof(
        recipient_id: &KeySetId,
        sender_sk: &ForaSigningKey,
        created_at: i64,
        ephemeral_pk: [u8; 32],
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
        board_secret: Option<&[u8; 32]>,
    ) -> Self {
        let sender_vk = sender_sk.verifying_key();
        let sender_id = sender_sk.key_set_id();
        let pow_nonce = grind_pow(
            recipient_id,
            &sender_id,
            created_at,
            &ephemeral_pk,
            &nonce,
            &ciphertext,
            DM_INBOX_POW_BITS,
        );
        let board_material = board_secret.map(|secret| {
            let board_sk = derive_board_commitment_key(secret, recipient_id);
            let tag_keys = board_sk.token_verifying_key();
            let tag = identity_key_set_id(&tag_keys);
            (board_sk, tag_keys, tag)
        });
        let board_tag = board_material.as_ref().map(|(_, _, tag)| tag);
        let id = Self::derive_id(
            recipient_id,
            &sender_id,
            created_at,
            &ephemeral_pk,
            &nonce,
            &ciphertext,
            pow_nonce,
            board_tag,
        );
        let msg = Self::sign_bytes(
            recipient_id,
            &id,
            &sender_id,
            created_at,
            &ephemeral_pk,
            &nonce,
            &ciphertext,
            pow_nonce,
        );
        let signature = sender_sk.sign_raw(SIGNING_DOMAIN_DM_INBOX, &msg, HYBRID_DEFAULT);
        let board_proof = board_material.map(|(board_sk, tag_keys, tag)| {
            let proof_msg = Self::board_proof_sign_bytes(
                recipient_id,
                &id,
                &sender_id,
                created_at,
                &ciphertext,
            );
            let proof_sig =
                board_sk.sign_raw(SIGNING_DOMAIN_DM_INBOX, &proof_msg, HYBRID_DEFAULT);
            DmInboxBoardProofV1 {
                tag,
                tag_keys,
                signature: proof_sig,
            }
        });
        Self {
            id,
            sender_vk,
            created_at,
            ephemeral_pk,
            nonce,
            ciphertext,
            pow_nonce,
            signature,
            board_proof,
        }
    }

    pub fn new(
        recipient_id: &KeySetId,
        sender_sk: &ForaSigningKey,
        created_at: i64,
        ephemeral_pk: [u8; 32],
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    ) -> Self {
        Self::new_with_board_proof(
            recipient_id,
            sender_sk,
            created_at,
            ephemeral_pk,
            nonce,
            ciphertext,
            None,
        )
    }

    pub fn pow_bits(&self, params: &DmInboxParametersV1) -> u32 {
        let sender_id = self.sender_id();
        let digest = dm_inbox_pow_hash(
            &params.recipient_id,
            &sender_id,
            self.created_at,
            &self.ephemeral_pk,
            &self.nonce,
            &self.ciphertext,
            self.pow_nonce,
        );
        leading_zero_bits(&digest)
    }

    pub fn verify_pow(&self, params: &DmInboxParametersV1) -> Result<(), String> {
        if self.pow_bits(params) < u32::from(DM_INBOX_POW_BITS) {
            return Err(format!(
                "dm inbox entry proof-of-work below {DM_INBOX_POW_BITS} bits"
            ));
        }
        Ok(())
    }

    pub fn verify(&self, params: &DmInboxParametersV1) -> Result<(), String> {
        if self.created_at <= 0 || self.created_at > MAX_DM_INBOX_TIMESTAMP_MS {
            return Err("dm inbox entry created_at out of allowed range".to_string());
        }
        if self.ciphertext.is_empty() || self.ciphertext.len() > MAX_DM_INBOX_CIPHERTEXT_BYTES {
            return Err("dm inbox entry ciphertext size out of range".to_string());
        }
        let sender_id = self.sender_id();
        let expected_id = Self::derive_id(
            &params.recipient_id,
            &sender_id,
            self.created_at,
            &self.ephemeral_pk,
            &self.nonce,
            &self.ciphertext,
            self.pow_nonce,
            self.board_proof.as_ref().map(|p| &p.tag),
        );
        if self.id != expected_id {
            return Err("dm inbox entry id does not match canonical payload hash".to_string());
        }
        self.verify_pow(params)?;
        let msg = Self::sign_bytes(
            &params.recipient_id,
            &self.id,
            &sender_id,
            self.created_at,
            &self.ephemeral_pk,
            &self.nonce,
            &self.ciphertext,
            self.pow_nonce,
        );
        self.sender_vk
            .verify_exact(HYBRID_DEFAULT, SIGNING_DOMAIN_DM_INBOX, &msg, &self.signature)
            .map_err(|e| format!("invalid dm inbox entry signature: {e}"))?;
        if let Some(ref proof) = self.board_proof {
            if identity_key_set_id(&proof.tag_keys) != proof.tag {
                return Err("dm inbox board proof tag_keys does not match tag".to_string());
            }
            let proof_msg = Self::board_proof_sign_bytes(
                &params.recipient_id,
                &self.id,
                &sender_id,
                self.created_at,
                &self.ciphertext,
            );
            proof
                .tag_keys
                .verify_exact(
                    HYBRID_DEFAULT,
                    SIGNING_DOMAIN_DM_INBOX,
                    &proof_msg,
                    &proof.signature,
                )
                .map_err(|e| format!("invalid dm inbox board proof signature: {e}"))?;
        }
        Ok(())
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub struct DmInboxDismissalV1 {
    pub entry_id: [u8; 32],
    pub dismissed_at: i64,
    pub signature: SignatureSet,
}

impl DmInboxDismissalV1 {
    fn sign_bytes(entry_id: &[u8; 32], dismissed_at: i64) -> Vec<u8> {
        let mut buf = Vec::with_capacity(DISMISS_SIGN_DOMAIN.len() + 32 + 8);
        buf.extend_from_slice(DISMISS_SIGN_DOMAIN);
        buf.extend_from_slice(entry_id);
        buf.extend_from_slice(&dismissed_at.to_le_bytes());
        buf
    }

    pub fn new(entry_id: [u8; 32], dismissed_at: i64, recipient_sk: &ForaSigningKey) -> Self {
        let msg = Self::sign_bytes(&entry_id, dismissed_at);
        let signature = recipient_sk.sign_raw(SIGNING_DOMAIN_DM_INBOX, &msg, HYBRID_DEFAULT);
        Self {
            entry_id,
            dismissed_at,
            signature,
        }
    }

    pub fn verify(&self, recipient_keys: &VerifyingKeySet) -> Result<(), String> {
        if self.dismissed_at <= 0 || self.dismissed_at >= MAX_DM_INBOX_TIMESTAMP_MS {
            return Err("dm inbox dismissal timestamp out of allowed range".to_string());
        }
        let msg = Self::sign_bytes(&self.entry_id, self.dismissed_at);
        recipient_keys
            .verify_exact(HYBRID_DEFAULT, SIGNING_DOMAIN_DM_INBOX, &msg, &self.signature)
            .map_err(|e| format!("invalid dm inbox dismissal signature: {e}"))
    }
}

fn entry_proof_rank(e: &DmInboxEntryV1) -> (bool, [u8; 32], [u8; 32]) {
    match &e.board_proof {
        Some(p) => (true, p.tag.0, sig_tie_hash(&p.signature)),
        None => (false, [0u8; 32], [0u8; 32]),
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DmInboxStateV1 {
    /// Recipient's full verifying key set, bound to `params.recipient_id`.
    /// Required whenever `policy` or `dismissed` is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub entries: Vec<DmInboxEntryV1>,
    #[serde(default)]
    pub dismissed: Vec<DmInboxDismissalV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<DmInboxPolicyV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DmInboxDeltaV1 {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recipient_keys: Option<VerifyingKeySet>,
    #[serde(default)]
    pub entries: Vec<DmInboxEntryV1>,
    #[serde(default)]
    pub dismissed: Vec<DmInboxDismissalV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<DmInboxPolicyV1>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Default)]
pub struct DmInboxSummaryV1 {
    #[serde(default)]
    pub has_recipient_keys: bool,
    #[serde(default)]
    pub entry_ids: Vec<[u8; 32]>,
    #[serde(default)]
    pub dismissed: BTreeMap<[u8; 32], (i64, [u8; 32])>,
    /// Minimum retained `(created_at, id)` when `entries` is at `MAX_DM_INBOX_ENTRIES`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries_horizon: Option<(i64, [u8; 32])>,
    /// Priority tier of `entries_horizon` (`2` = policy-matched board proof, `1` = priority PoW, `0` = baseline).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub entries_horizon_tier: Option<u8>,
    /// Minimum retained `(dismissed_at, entry_id)` when `dismissed` is at `MAX_DM_INBOX_DISMISSED`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dismissed_horizon: Option<(i64, [u8; 32])>,
    /// Active policy `(generation, blake3_digest)` when a signed policy is present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<(u64, [u8; 32])>,
    /// Per-sender minimum retained `(created_at, id)` for senders currently at
    /// `MAX_DM_INBOX_ENTRIES_PER_SENDER` (prevents anti-entropy spin when per-sender capped).
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sender_horizons: BTreeMap<KeySetId, (i64, [u8; 32])>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub sender_horizon_tiers: BTreeMap<KeySetId, u8>,
    /// Serialized CBOR byte length of the summarized state (for byte-budget delta filtering).
    #[serde(default)]
    pub state_bytes: usize,
    /// Oldest retained `(created_at, id)` in `entries` when non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_entry: Option<(i64, [u8; 32])>,
}

impl DmInboxStateV1 {
    fn entry_priority_tier(
        &self,
        entry: &DmInboxEntryV1,
        params: Option<&DmInboxParametersV1>,
    ) -> u8 {
        if self.policy.as_ref().is_some_and(|p| {
            entry
                .board_proof
                .as_ref()
                .is_some_and(|bp| p.allowed_tags.binary_search(&bp.tag).is_ok())
        }) {
            return 2;
        }
        if params.is_some_and(|pr| entry.pow_bits(pr) >= u32::from(DM_INBOX_PRIORITY_POW_BITS)) {
            return 1;
        }
        0
    }

    fn entry_order_key(
        &self,
        entry: &DmInboxEntryV1,
        params: Option<&DmInboxParametersV1>,
    ) -> (u8, i64, [u8; 32]) {
        (
            self.entry_priority_tier(entry, params),
            entry.created_at,
            entry.id,
        )
    }

    /// Minimum `dismissed_at` floor when `dismissed` is at capacity.
    /// Entries older than this timestamp are dropped deterministically so evicted
    /// dismissals cannot resurrect ancient entries.
    pub fn min_dismissed_at(&self) -> Option<i64> {
        if self.dismissed.len() >= MAX_DM_INBOX_DISMISSED {
            self.dismissed.last().map(|d| d.dismissed_at)
        } else {
            None
        }
    }

    pub fn verify(&self, params: &DmInboxParametersV1) -> Result<(), String> {
        params.verify()?;
        if let Some(ref keys) = self.recipient_keys {
            verify_owner_keys_binding(keys, &params.recipient_id)?;
        }
        if self.policy.is_some() || !self.dismissed.is_empty() {
            let recipient_keys = self
                .recipient_keys
                .as_ref()
                .ok_or_else(|| "dm inbox state is missing recipient_keys".to_string())?;
            if let Some(ref policy) = self.policy {
                policy.verify(&params.recipient_id, recipient_keys)?;
            }
            if self.dismissed.len() > MAX_DM_INBOX_DISMISSED {
                return Err("too many dm inbox dismissals".to_string());
            }
            for d in &self.dismissed {
                d.verify(recipient_keys)?;
            }
        }
        let required_tags: Option<&[KeySetId]> = self
            .policy
            .as_ref()
            .filter(|p| p.require_board_commitment)
            .map(|p| p.allowed_tags.as_slice());

        if self.entries.len() > MAX_DM_INBOX_ENTRIES {
            return Err("too many dm inbox entries".to_string());
        }
        let mut seen_dismissed = HashSet::new();
        for (idx, d) in self.dismissed.iter().enumerate() {
            if !seen_dismissed.insert(d.entry_id) {
                return Err("duplicate dm inbox dismissal".to_string());
            }
            if idx > 0 {
                let prev = &self.dismissed[idx - 1];
                let prev_key = (prev.dismissed_at, prev.entry_id);
                let curr_key = (d.dismissed_at, d.entry_id);
                if prev_key <= curr_key {
                    return Err("dm inbox dismissals are not in canonical order".to_string());
                }
            }
        }
        let min_dismissed_at = self.min_dismissed_at();
        let mut seen_entries = HashSet::new();
        let mut per_sender: HashMap<KeySetId, usize> = HashMap::new();
        for (idx, e) in self.entries.iter().enumerate() {
            e.verify(params)?;
            if let Some(tags) = required_tags {
                let Some(ref proof) = e.board_proof else {
                    return Err(
                        "dm inbox entry missing required board commitment proof".to_string(),
                    );
                };
                if tags.binary_search(&proof.tag).is_err() {
                    return Err(
                        "dm inbox entry board commitment tag is not allowed by inbox policy"
                            .to_string(),
                    );
                }
            }
            if !seen_entries.insert(e.id) {
                return Err("duplicate dm inbox entry".to_string());
            }
            if seen_dismissed.contains(&e.id) {
                return Err("dismissed entry still present in dm inbox".to_string());
            }
            if let Some(floor) = min_dismissed_at {
                if e.created_at <= floor {
                    return Err(
                        "dm inbox entry older than dismissed retention floor".to_string(),
                    );
                }
            }
            if idx > 0 {
                let prev = &self.entries[idx - 1];
                let prev_key = self.entry_order_key(prev, Some(params));
                let curr_key = self.entry_order_key(e, Some(params));
                if prev_key <= curr_key {
                    return Err("dm inbox entries are not in canonical order".to_string());
                }
            }
            let count = per_sender.entry(e.sender_id()).or_insert(0);
            *count += 1;
            if *count > MAX_DM_INBOX_ENTRIES_PER_SENDER {
                return Err("too many dm inbox entries from one sender".to_string());
            }
        }
        if cbor_encoded_len(self) > MAX_DM_INBOX_STATE_BYTES {
            return Err(format!(
                "dm inbox state exceeds {MAX_DM_INBOX_STATE_BYTES} bytes"
            ));
        }
        Ok(())
    }

    pub fn apply_delta(
        &mut self,
        params: &DmInboxParametersV1,
        delta: &DmInboxDeltaV1,
    ) -> Result<(), String> {
        params.verify()?;
        let mut next_recipient_keys = self.recipient_keys.clone();
        merge_owner_keys(
            &mut next_recipient_keys,
            &delta.recipient_keys,
            &params.recipient_id,
        )?;
        if delta.policy.is_some() || !delta.dismissed.is_empty() {
            let recipient_keys = next_recipient_keys
                .as_ref()
                .ok_or_else(|| "dm inbox delta is missing recipient_keys".to_string())?;
            if let Some(ref policy) = delta.policy {
                policy.verify(&params.recipient_id, recipient_keys)?;
            }
            for d in &delta.dismissed {
                d.verify(recipient_keys)?;
            }
        }
        for e in &delta.entries {
            e.verify(params)?;
        }

        self.recipient_keys = next_recipient_keys;

        // Merge policy: keep higher generation, breaking equal-generation ties
        // deterministically by policy digest (matching `DmInboxSummaryV1::policy`).
        if let Some(ref incoming) = delta.policy {
            let take = match &self.policy {
                None => true,
                Some(existing) => {
                    (incoming.generation, incoming.digest())
                        > (existing.generation, existing.digest())
                }
            };
            if take {
                self.policy = Some(incoming.clone());
            }
        }

        let mut dismissed_by_id: HashMap<[u8; 32], DmInboxDismissalV1> =
            HashMap::with_capacity(self.dismissed.len() + delta.dismissed.len());
        for d in self.dismissed.iter().chain(delta.dismissed.iter()) {
            dismissed_by_id
                .entry(d.entry_id)
                .and_modify(|existing| {
                    let take = (d.dismissed_at, std::cmp::Reverse(sig_tie_hash(&d.signature)))
                        > (
                            existing.dismissed_at,
                            std::cmp::Reverse(sig_tie_hash(&existing.signature)),
                        );
                    if take {
                        *existing = d.clone();
                    }
                })
                .or_insert_with(|| d.clone());
        }
        let mut dismissed: Vec<DmInboxDismissalV1> = dismissed_by_id.into_values().collect();
        dismissed.compact_sort_by(|a, b| {
            (b.dismissed_at, b.entry_id)
                .cmp(&(a.dismissed_at, a.entry_id))
                .then_with(|| sig_tie_hash(&a.signature).cmp(&sig_tie_hash(&b.signature)))
        });
        dismissed.truncate(MAX_DM_INBOX_DISMISSED);
        let min_dismissed_at = if dismissed.len() >= MAX_DM_INBOX_DISMISSED {
            dismissed.last().map(|d| d.dismissed_at)
        } else {
            None
        };
        let dismissed_set: HashSet<[u8; 32]> = dismissed.iter().map(|d| d.entry_id).collect();
        self.dismissed = dismissed;

        let required_tags: Option<&[KeySetId]> = self
            .policy
            .as_ref()
            .filter(|p| p.require_board_commitment)
            .map(|p| p.allowed_tags.as_slice());

        let mut entries_by_id: HashMap<[u8; 32], DmInboxEntryV1> =
            HashMap::with_capacity(self.entries.len() + delta.entries.len());
        for e in self.entries.iter().chain(delta.entries.iter()) {
            if dismissed_set.contains(&e.id) {
                continue;
            }
            if min_dismissed_at.is_some_and(|floor| e.created_at <= floor) {
                continue;
            }
            if let Some(tags) = required_tags {
                let allowed = e
                    .board_proof
                    .as_ref()
                    .is_some_and(|proof| tags.binary_search(&proof.tag).is_ok());
                if !allowed {
                    continue;
                }
            }
            entries_by_id
                .entry(e.id)
                .and_modify(|existing| {
                    let take = (
                        e.created_at,
                        std::cmp::Reverse(sig_tie_hash(&e.signature)),
                        entry_proof_rank(e),
                    ) > (
                        existing.created_at,
                        std::cmp::Reverse(sig_tie_hash(&existing.signature)),
                        entry_proof_rank(existing),
                    );
                    if take {
                        *existing = e.clone();
                    }
                })
                .or_insert_with(|| e.clone());
        }
        let mut entries: Vec<DmInboxEntryV1> = entries_by_id.into_values().collect();
        entries.compact_sort_by(|a, b| {
            self.entry_order_key(b, Some(params))
                .cmp(&self.entry_order_key(a, Some(params)))
                .then_with(|| sig_tie_hash(&a.signature).cmp(&sig_tie_hash(&b.signature)))
        });

        // Enforce per-sender cap (keeping newest per sender) before truncating
        // globally so no single sender can evict entries from other senders.
        let mut sender_counts: HashMap<KeySetId, usize> = HashMap::new();
        entries.retain(|e| {
            let count = sender_counts.entry(e.sender_id()).or_insert(0);
            if *count >= MAX_DM_INBOX_ENTRIES_PER_SENDER {
                false
            } else {
                *count += 1;
                true
            }
        });
        entries.truncate(MAX_DM_INBOX_ENTRIES);
        self.entries = entries;

        // Deterministic byte-budget compaction: evict oldest entries (and only
        // as an extreme fallback, oldest dismissals) so worst-case valid states
        // always serialize within `MAX_DM_INBOX_STATE_BYTES`.
        while cbor_encoded_len(self) > MAX_DM_INBOX_STATE_BYTES && !self.entries.is_empty() {
            self.entries.pop();
        }
        while cbor_encoded_len(self) > MAX_DM_INBOX_STATE_BYTES && !self.dismissed.is_empty() {
            self.dismissed.pop();
        }
        Ok(())
    }

    pub fn summarize(&self) -> DmInboxSummaryV1 {
        self.summarize_inner(None)
    }

    pub fn summarize_with_params(&self, params: &DmInboxParametersV1) -> DmInboxSummaryV1 {
        self.summarize_inner(Some(params))
    }

    fn summarize_inner(&self, params: Option<&DmInboxParametersV1>) -> DmInboxSummaryV1 {
        let (entries_horizon, entries_horizon_tier) = if self.entries.len() >= MAX_DM_INBOX_ENTRIES
        {
            match self.entries.last() {
                Some(e) => {
                    let (tier, ts, id) = self.entry_order_key(e, params);
                    (Some((ts, id)), Some(tier))
                }
                None => (None, None),
            }
        } else {
            (None, None)
        };
        let dismissed_horizon = if self.dismissed.len() >= MAX_DM_INBOX_DISMISSED {
            self.dismissed.last().map(|d| (d.dismissed_at, d.entry_id))
        } else {
            None
        };
        type EntryOrderKey = (u8, i64, [u8; 32]);
        let mut sender_counts: HashMap<KeySetId, (usize, EntryOrderKey)> = HashMap::new();
        for e in &self.entries {
            let sender = e.sender_id();
            let key = self.entry_order_key(e, params);
            sender_counts
                .entry(sender)
                .and_modify(|(count, oldest)| {
                    *count += 1;
                    if key < *oldest {
                        *oldest = key;
                    }
                })
                .or_insert((1, key));
        }
        let mut sender_horizons: BTreeMap<KeySetId, (i64, [u8; 32])> = BTreeMap::new();
        let mut sender_horizon_tiers: BTreeMap<KeySetId, u8> = BTreeMap::new();
        for (sender, (count, (tier, ts, id))) in sender_counts {
            if count >= MAX_DM_INBOX_ENTRIES_PER_SENDER {
                sender_horizons.insert(sender, (ts, id));
                if tier > 0 {
                    sender_horizon_tiers.insert(sender, tier);
                }
            }
        }
        let oldest_entry = self.entries.last().map(|e| (e.created_at, e.id));
        let state_bytes = cbor_encoded_len(self);
        DmInboxSummaryV1 {
            has_recipient_keys: self.recipient_keys.is_some(),
            entry_ids: self.entries.iter().map(|e| e.id).collect(),
            dismissed: self
                .dismissed
                .iter()
                .map(|d| (d.entry_id, (d.dismissed_at, sig_tie_hash(&d.signature))))
                .collect(),
            entries_horizon,
            entries_horizon_tier,
            dismissed_horizon,
            policy: self.policy.as_ref().map(|p| (p.generation, p.digest())),
            sender_horizons,
            sender_horizon_tiers,
            state_bytes,
            oldest_entry,
        }
    }

    pub fn delta(&self, summary: &DmInboxSummaryV1) -> Option<DmInboxDeltaV1> {
        self.delta_inner(None, summary)
    }

    pub fn delta_with_params(
        &self,
        params: &DmInboxParametersV1,
        summary: &DmInboxSummaryV1,
    ) -> Option<DmInboxDeltaV1> {
        self.delta_inner(Some(params), summary)
    }

    fn delta_inner(
        &self,
        params: Option<&DmInboxParametersV1>,
        summary: &DmInboxSummaryV1,
    ) -> Option<DmInboxDeltaV1> {
        let recipient_keys = if !summary.has_recipient_keys {
            self.recipient_keys.clone()
        } else {
            None
        };
        let known_entries: HashSet<[u8; 32]> = summary.entry_ids.iter().copied().collect();
        let dismissed_floor_ts = summary.dismissed_horizon.map(|(ts, _)| ts);
        let entries_horizon_full = summary
            .entries_horizon
            .map(|(ts, id)| (summary.entries_horizon_tier.unwrap_or(0), ts, id));
        let entries: Vec<_> = self
            .entries
            .iter()
            .filter(|e| {
                if known_entries.contains(&e.id) || summary.dismissed.contains_key(&e.id) {
                    return false;
                }
                let e_key = self.entry_order_key(e, params);
                if entries_horizon_full.is_some_and(|horizon| e_key < horizon) {
                    return false;
                }
                if dismissed_floor_ts.is_some_and(|floor| e.created_at <= floor) {
                    return false;
                }
                if let Some(&(h_ts, h_id)) = summary.sender_horizons.get(&e.sender_id()) {
                    let h_tier = summary
                        .sender_horizon_tiers
                        .get(&e.sender_id())
                        .copied()
                        .unwrap_or(0);
                    if e_key < (h_tier, h_ts, h_id) {
                        return false;
                    }
                }
                if summary.state_bytes > 0
                    && summary
                        .oldest_entry
                        .is_some_and(|oldest| (e.created_at, e.id) < oldest)
                {
                    let extra_bytes = cbor_encoded_len(e)
                        .saturating_add(usize::from(summary.entry_ids.len() == 23));
                    if summary.state_bytes.saturating_add(extra_bytes) > MAX_DM_INBOX_STATE_BYTES {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();
        let dismissed: Vec<_> = self
            .dismissed
            .iter()
            .filter(|d| match summary.dismissed.get(&d.entry_id) {
                Some(&(peer_at, peer_tie)) => {
                    (d.dismissed_at, std::cmp::Reverse(sig_tie_hash(&d.signature)))
                        > (peer_at, std::cmp::Reverse(peer_tie))
                }
                None => summary
                    .dismissed_horizon
                    .is_none_or(|horizon| (d.dismissed_at, d.entry_id) >= horizon),
            })
            .cloned()
            .collect();
        let policy = match (&self.policy, summary.policy) {
            (Some(local), None) => Some(local.clone()),
            (Some(local), Some((remote_gen, remote_digest))) => {
                if (local.generation, local.digest()) > (remote_gen, remote_digest) {
                    Some(local.clone())
                } else {
                    None
                }
            }
            (None, _) => None,
        };
        if recipient_keys.is_none()
            && entries.is_empty()
            && dismissed.is_empty()
            && policy.is_none()
        {
            None
        } else {
            Some(DmInboxDeltaV1 {
                recipient_keys,
                entries,
                dismissed,
                policy,
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(seed: u8) -> ForaSigningKey {
        ForaSigningKey::from_bytes(&[seed; 32])
    }

    fn make_entry(
        recipient: &KeySetId,
        sender: &ForaSigningKey,
        created_at: i64,
        tag: u8,
    ) -> DmInboxEntryV1 {
        DmInboxEntryV1::new(
            recipient,
            sender,
            created_at,
            [tag; 32],
            [tag; 12],
            vec![tag, 1, 2, 3],
        )
    }

    #[test]
    fn pow_validates_and_rejects_bad_nonce() {
        let recipient_sk = key(1);
        let sender_sk = key(2);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());
        let entry = make_entry(&params.recipient_id, &sender_sk, 1_000, 7);
        entry.verify(&params).expect("valid PoW and signature");

        // Changing pow_nonce without re-signing fails canonical id / PoW / signature.
        let mut tampered_nonce = entry.clone();
        tampered_nonce.pow_nonce = tampered_nonce.pow_nonce.wrapping_add(1);
        assert!(tampered_nonce.verify(&params).is_err());

        // Even if re-signed by the sender with a bad pow_nonce and matching canonical ID,
        // PoW check rejects it.
        let sender_id = sender_sk.key_set_id();
        let bad_nonce = (0u64..1_000_000)
            .find(|&n| {
                let d = dm_inbox_pow_hash(
                    &params.recipient_id,
                    &sender_id,
                    entry.created_at,
                    &entry.ephemeral_pk,
                    &entry.nonce,
                    &entry.ciphertext,
                    n,
                );
                leading_zero_bits(&d) < u32::from(DM_INBOX_POW_BITS)
            })
            .expect("find bad nonce");
        let forged_id = DmInboxEntryV1::derive_id(
            &params.recipient_id,
            &sender_id,
            entry.created_at,
            &entry.ephemeral_pk,
            &entry.nonce,
            &entry.ciphertext,
            bad_nonce,
            None,
        );
        let msg = DmInboxEntryV1::sign_bytes(
            &params.recipient_id,
            &forged_id,
            &sender_id,
            entry.created_at,
            &entry.ephemeral_pk,
            &entry.nonce,
            &entry.ciphertext,
            bad_nonce,
        );
        let sig = sender_sk.sign_raw(SIGNING_DOMAIN_DM_INBOX, &msg, HYBRID_DEFAULT);
        let forged = DmInboxEntryV1 {
            id: forged_id,
            pow_nonce: bad_nonce,
            signature: sig,
            ..entry
        };
        let err = forged.verify(&params).expect_err("insufficient PoW");
        assert!(err.contains("proof-of-work"), "{err}");
    }

    #[test]
    fn verify_enforces_canonical_order_fixpoint() {
        let recipient_sk = key(10);
        let sender_a = key(11);
        let sender_b = key(12);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());
        let e1 = make_entry(&params.recipient_id, &sender_a, 1_000, 1);
        let e2 = make_entry(&params.recipient_id, &sender_b, 2_000, 2);

        let mut state = DmInboxStateV1::default();
        state
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: None,
                    entries: vec![e1.clone(), e2.clone()],
                    dismissed: Vec::new(),
                    policy: None,
                },
            )
            .expect("apply");
        state.verify(&params).expect("normalized verifies");
        assert_eq!(state.entries[0].id, e2.id);
        assert_eq!(state.entries[1].id, e1.id);

        // Reversing entries violates canonical descending order and must be rejected.
        let mut unsorted = state.clone();
        unsorted.entries.reverse();
        let err = unsorted.verify(&params).expect_err("unsorted entries rejected");
        assert!(err.contains("canonical order"), "{err}");

        // Same for dismissed ordering.
        let d1 = DmInboxDismissalV1::new([1u8; 32], 1_000, &recipient_sk);
        let d2 = DmInboxDismissalV1::new([2u8; 32], 2_000, &recipient_sk);
        state
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: Vec::new(),
                    dismissed: vec![d1, d2],
                    policy: None,
                },
            )
            .expect("apply dismissals");
        state
            .verify(&params)
            .expect("normalized with dismissals verifies");

        let mut unsorted_d = state.clone();
        unsorted_d.dismissed.reverse();
        let err = unsorted_d
            .verify(&params)
            .expect_err("unsorted dismissals rejected");
        assert!(err.contains("canonical order"), "{err}");
    }

    #[test]
    fn entries_and_dismissed_horizons_stop_anti_entropy_spin_and_prevent_resurrection() {
        let recipient_sk = key(20);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());

        // Fill peer_a to MAX_DM_INBOX_ENTRIES with timestamps 1000..1048 across 12 senders.
        let senders: Vec<ForaSigningKey> = (0..(MAX_DM_INBOX_ENTRIES / 4))
            .map(|idx| key(30 + idx as u8))
            .collect();
        let mut peer_a = DmInboxStateV1::default();
        let mut entries = Vec::new();
        for i in 0..MAX_DM_INBOX_ENTRIES {
            let sender = &senders[i / 4];
            entries.push(make_entry(
                &params.recipient_id,
                sender,
                1_000 + i as i64,
                i as u8,
            ));
        }
        peer_a
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries,
                    dismissed: Vec::new(),
                    policy: None,
                },
            )
            .expect("fill peer_a");
        assert_eq!(peer_a.entries.len(), MAX_DM_INBOX_ENTRIES);
        let summary_a = peer_a.summarize();
        assert!(summary_a.entries_horizon.is_some());
        assert_eq!(summary_a.entries_horizon.unwrap().0, 1_000);

        // peer_b holds an older entry (ts = 500) that peer_a would evict.
        let mut peer_b = DmInboxStateV1::default();
        let old_sender = key(99);
        let old_entry = make_entry(&params.recipient_id, &old_sender, 500, 99);
        peer_b
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: vec![old_entry.clone()],
                    dismissed: Vec::new(),
                    policy: None,
                },
            )
            .expect("old entry on peer_b");

        // peer_b's delta to peer_a must be None because old_entry is strictly below peer_a's horizon.
        assert!(peer_b.delta(&summary_a).is_none());

        // Now fill dismissed to MAX_DM_INBOX_DISMISSED with timestamps 2000..2064.
        let mut dismissals = Vec::new();
        for i in 0..MAX_DM_INBOX_DISMISSED {
            let mut eid = [0u8; 32];
            eid[0] = (i & 0xff) as u8;
            eid[1] = ((i >> 8) & 0xff) as u8;
            dismissals.push(DmInboxDismissalV1::new(eid, 2_000 + i as i64, &recipient_sk));
        }
        peer_a
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: None,
                    entries: Vec::new(),
                    dismissed: dismissals,
                    policy: None,
                },
            )
            .expect("fill dismissed");
        assert_eq!(peer_a.dismissed.len(), MAX_DM_INBOX_DISMISSED);
        // All entries from 1000..1048 are older than min_dismissed_at (2000), so dropped!
        assert!(peer_a.entries.is_empty());
        peer_a.verify(&params).expect("peer_a verifies");

        let summary_a_full = peer_a.summarize();
        assert_eq!(summary_a_full.dismissed_horizon.unwrap().0, 2_000);
        // peer_b has an ancient entry (ts = 500) and an ancient dismissal (ts = 1500):
        // neither should be sent to peer_a!
        let old_dismissal = DmInboxDismissalV1::new([255u8; 32], 1_500, &recipient_sk);
        peer_b
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: None,
                    entries: Vec::new(),
                    dismissed: vec![old_dismissal],
                    policy: None,
                },
            )
            .expect("old dismissal on peer_b");
        assert!(peer_b.delta(&summary_a_full).is_none());

        // Applying old_entry directly into peer_a cannot resurrect it.
        peer_a
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: None,
                    entries: vec![old_entry.clone()],
                    dismissed: Vec::new(),
                    policy: None,
                },
            )
            .expect("apply old entry");
        assert!(peer_a.entries.is_empty());

        // Manually stuffing old_entry into peer_a fails verify() (fixpoint).
        let mut forged_resurrection = peer_a.clone();
        forged_resurrection.entries.push(old_entry);
        assert!(forged_resurrection.verify(&params).is_err());
    }

    #[test]
    fn blind_board_tags_are_unlinkable_across_recipients_and_boards() {
        let alice = key(101).key_set_id();
        let bob = key(102).key_set_id();
        let board_secret_1 = [0x42u8; 32];
        let board_secret_2 = [0x99u8; 32];

        let tag_alice_b1 = derive_board_commitment_tag(&board_secret_1, &alice);
        let tag_bob_b1 = derive_board_commitment_tag(&board_secret_1, &bob);
        let tag_alice_b2 = derive_board_commitment_tag(&board_secret_2, &alice);

        // Two recipients on the exact same private board produce completely distinct tags.
        assert_ne!(tag_alice_b1, tag_bob_b1);
        // Same recipient on two different boards produces distinct tags.
        assert_ne!(tag_alice_b1, tag_alice_b2);
        // Derivation is deterministic.
        assert_eq!(
            tag_alice_b1,
            derive_board_commitment_tag(&board_secret_1, &alice)
        );
    }

    #[test]
    fn private_only_policy_accepts_valid_proof_and_prunes_unproved_or_wrong_board() {
        let recipient_sk = key(110);
        let recipient_vk = recipient_sk.verifying_key();
        let sender_member = key(111);
        let sender_outsider = key(112);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());

        let board_secret = [0xAAu8; 32];
        let wrong_secret = [0xBBu8; 32];
        let allowed_tag = derive_board_commitment_tag(&board_secret, &params.recipient_id);
        let policy = DmInboxPolicyV1::new(&recipient_sk, 1, true, vec![allowed_tag]);
        policy
            .verify(&params.recipient_id, &recipient_vk)
            .expect("valid signed policy");

        let valid_entry = DmInboxEntryV1::new_with_board_proof(
            &params.recipient_id,
            &sender_member,
            1_000,
            [1u8; 32],
            [1u8; 12],
            vec![1, 2, 3],
            Some(&board_secret),
        );
        let unproved_entry = make_entry(&params.recipient_id, &sender_outsider, 2_000, 2);
        let wrong_board_entry = DmInboxEntryV1::new_with_board_proof(
            &params.recipient_id,
            &sender_outsider,
            3_000,
            [3u8; 32],
            [3u8; 12],
            vec![4, 5, 6],
            Some(&wrong_secret),
        );

        // All three entries are individually well-formed (valid PoW + sender sig + own proof if any).
        valid_entry.verify(&params).expect("valid entry verifies");
        unproved_entry
            .verify(&params)
            .expect("unproved entry verifies");
        wrong_board_entry
            .verify(&params)
            .expect("wrong board entry verifies");

        // Apply policy + all 3 entries: total merge succeeds and keeps ONLY valid_entry.
        let mut inbox = DmInboxStateV1::default();
        inbox
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_vk),
                    entries: vec![
                        valid_entry.clone(),
                        unproved_entry.clone(),
                        wrong_board_entry.clone(),
                    ],
                    dismissed: Vec::new(),
                    policy: Some(policy),
                },
            )
            .expect("total merge succeeds");
        inbox.verify(&params).expect("resulting state verifies");
        assert_eq!(inbox.entries.len(), 1);
        assert_eq!(inbox.entries[0].id, valid_entry.id);

        // Fixpoint: manually injecting unproved or wrong-board entry into private-only state fails verify().
        let mut forged_unproved = inbox.clone();
        forged_unproved.entries.insert(0, unproved_entry);
        assert!(forged_unproved.verify(&params).is_err());

        let mut forged_wrong = inbox.clone();
        forged_wrong.entries.insert(0, wrong_board_entry.clone());
        assert!(forged_wrong.verify(&params).is_err());

        // Tampering with board_proof signature (signed by wrong key) fails entry verification.
        let mut bad_proof_entry = valid_entry.clone();
        let mut proof = bad_proof_entry.board_proof.take().expect("has proof");
        proof.signature = wrong_board_entry
            .board_proof
            .as_ref()
            .expect("wrong board has proof")
            .signature
            .clone();
        bad_proof_entry.board_proof = Some(proof);
        assert!(bad_proof_entry.verify(&params).is_err());
    }

    #[test]
    fn policy_rejects_forged_signature_generation_zero_unsorted_and_duplicates() {
        let recipient_sk = key(120);
        let attacker_sk = key(121);
        let recipient_id = recipient_sk.key_set_id();
        let recipient_vk = recipient_sk.verifying_key();

        let tag_a = derive_board_commitment_tag(&[1u8; 32], &recipient_id);
        let tag_b = derive_board_commitment_tag(&[2u8; 32], &recipient_id);

        // Forged policy signed by attacker instead of recipient.
        let forged_signer = DmInboxPolicyV1::new(&attacker_sk, 1, true, vec![tag_a]);
        assert!(forged_signer.verify(&recipient_id, &recipient_vk).is_err());

        // Generation 0 rejected even if signed by recipient.
        let zero_gen = DmInboxPolicyV1::new(&recipient_sk, 0, true, vec![tag_a]);
        assert!(zero_gen.verify(&recipient_id, &recipient_vk).is_err());

        // Unsorted allowed_tags rejected (even if validly signed over the unsorted list).
        let (lo, hi) = if tag_a < tag_b {
            (tag_a, tag_b)
        } else {
            (tag_b, tag_a)
        };
        let unsorted_tags = vec![hi, lo];
        let unsorted_msg = DmInboxPolicyV1::sign_bytes(&recipient_id, 1, true, &unsorted_tags);
        let unsorted_policy = DmInboxPolicyV1 {
            generation: 1,
            require_board_commitment: true,
            allowed_tags: unsorted_tags,
            signature: recipient_sk.sign_raw(
                SIGNING_DOMAIN_DM_INBOX,
                &unsorted_msg,
                HYBRID_DEFAULT,
            ),
        };
        assert!(unsorted_policy.verify(&recipient_id, &recipient_vk).is_err());

        // Duplicate allowed_tags rejected (even if validly signed over the duplicate list).
        let dup_tags = vec![lo, lo];
        let dup_msg = DmInboxPolicyV1::sign_bytes(&recipient_id, 1, true, &dup_tags);
        let dup_policy = DmInboxPolicyV1 {
            generation: 1,
            require_board_commitment: true,
            allowed_tags: dup_tags,
            signature: recipient_sk.sign_raw(SIGNING_DOMAIN_DM_INBOX, &dup_msg, HYBRID_DEFAULT),
        };
        assert!(dup_policy.verify(&recipient_id, &recipient_vk).is_err());

        // Too many tags (> MAX_DM_INBOX_COMMITMENTS) rejected.
        let mut too_many: Vec<KeySetId> = (0..=MAX_DM_INBOX_COMMITMENTS)
            .map(|i| {
                let mut t = [0u8; 32];
                t[0] = (i & 0xff) as u8;
                t[1] = ((i >> 8) & 0xff) as u8;
                KeySetId::from_bytes(t)
            })
            .collect();
        too_many.sort();
        too_many.dedup();
        let too_many_msg = DmInboxPolicyV1::sign_bytes(&recipient_id, 1, true, &too_many);
        let too_many_policy = DmInboxPolicyV1 {
            generation: 1,
            require_board_commitment: true,
            allowed_tags: too_many,
            signature: recipient_sk.sign_raw(
                SIGNING_DOMAIN_DM_INBOX,
                &too_many_msg,
                HYBRID_DEFAULT,
            ),
        };
        assert!(too_many_policy
            .verify(&recipient_id, &recipient_vk)
            .is_err());
    }

    #[test]
    fn total_merge_converges_between_open_peer_and_private_only_peer() {
        let recipient_sk = key(130);
        let sender_a = key(131);
        let sender_b = key(132);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());

        let board_secret = [0x77u8; 32];
        let tag = derive_board_commitment_tag(&board_secret, &params.recipient_id);
        let policy = DmInboxPolicyV1::new(&recipient_sk, 1, true, vec![tag]);

        let old_open_entry = make_entry(&params.recipient_id, &sender_a, 1_000, 1);
        let proved_entry = DmInboxEntryV1::new_with_board_proof(
            &params.recipient_id,
            &sender_b,
            2_000,
            [2u8; 32],
            [2u8; 12],
            vec![9, 8, 7],
            Some(&board_secret),
        );

        // Peer 1 still has no policy and holds an old unproved entry.
        let mut peer_open = DmInboxStateV1::default();
        peer_open
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: None,
                    entries: vec![old_open_entry.clone()],
                    dismissed: Vec::new(),
                    policy: None,
                },
            )
            .expect("peer_open");

        // Peer 2 has the private-only policy and a valid proved entry.
        let mut peer_private = DmInboxStateV1::default();
        peer_private
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: vec![proved_entry.clone()],
                    dismissed: Vec::new(),
                    policy: Some(policy.clone()),
                },
            )
            .expect("peer_private");

        // Exchange deltas in both directions (simulating concurrent anti-entropy).
        let delta_for_private = peer_open.delta(&peer_private.summarize());
        let delta_for_open = peer_private.delta(&peer_open.summarize());
        assert!(delta_for_open
            .as_ref()
            .and_then(|d| d.policy.as_ref())
            .is_some());

        if let Some(d) = delta_for_private {
            peer_private
                .apply_delta(&params, &d)
                .expect("merging old unproved entry into private inbox must succeed");
        }
        if let Some(d) = delta_for_open {
            peer_open
                .apply_delta(&params, &d)
                .expect("merging private policy into open inbox must succeed");
        }

        // Both peers converge to the exact same canonical, verified state.
        assert_eq!(peer_open, peer_private);
        peer_open.verify(&params).expect("peer_open verifies");
        peer_private.verify(&params).expect("peer_private verifies");
        assert_eq!(peer_private.entries.len(), 1);
        assert_eq!(peer_private.entries[0].id, proved_entry.id);
        assert_eq!(peer_private.policy, Some(policy));

        // Once converged, deltas in both directions are None (no anti-entropy spin).
        assert!(peer_open.delta(&peer_private.summarize()).is_none());
        assert!(peer_private.delta(&peer_open.summarize()).is_none());
    }

    #[test]
    fn worst_case_max_size_entries_compact_within_state_byte_budget() {
        let recipient_sk = key(140);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());
        let board_secret = [0x91u8; 32];
        let tag = derive_board_commitment_tag(&board_secret, &params.recipient_id);

        // Max-size policy with 64 tags.
        let mut tags = vec![tag];
        for i in 1..MAX_DM_INBOX_COMMITMENTS {
            let mut raw = [0u8; 32];
            raw[0] = i as u8;
            raw[1] = 0xCC;
            tags.push(KeySetId::from_bytes(raw));
        }
        let policy = DmInboxPolicyV1::new(&recipient_sk, 1, true, tags);

        // 64 dismissals at timestamp 100..164 (so entries at >= 1000 survive dismissal floor).
        let dismissals: Vec<DmInboxDismissalV1> = (0..MAX_DM_INBOX_DISMISSED)
            .map(|i| {
                let mut eid = [0u8; 32];
                eid[0] = i as u8;
                eid[1] = 0xDD;
                DmInboxDismissalV1::new(eid, 100 + i as i64, &recipient_sk)
            })
            .collect();

        // 48 max-size (2048-byte incompressible ciphertext) entries with board_proof across 12 senders.
        let senders: Vec<ForaSigningKey> = (0..(MAX_DM_INBOX_ENTRIES / 4))
            .map(|idx| key(150 + idx as u8))
            .collect();
        let mut entries = Vec::with_capacity(MAX_DM_INBOX_ENTRIES);
        for i in 0..MAX_DM_INBOX_ENTRIES {
            let sender = &senders[i / 4];
            let ct: Vec<u8> = (0..MAX_DM_INBOX_CIPHERTEXT_BYTES)
                .map(|j| ((i * 31 + j * 17) & 0xff) as u8)
                .collect();
            entries.push(DmInboxEntryV1::new_with_board_proof(
                &params.recipient_id,
                sender,
                1_000 + i as i64,
                [i as u8; 32],
                [i as u8; 12],
                ct,
                Some(&board_secret),
            ));
        }

        let mut state = DmInboxStateV1::default();
        state
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: entries.clone(),
                    dismissed: dismissals.clone(),
                    policy: Some(policy.clone()),
                },
            )
            .expect("apply worst-case delta");

        let mut encoded = Vec::new();
        ciborium::ser::into_writer(&state, &mut encoded).expect("cbor encode");
        assert!(
            encoded.len() <= MAX_DM_INBOX_STATE_BYTES,
            "compacted worst-case state ({} bytes) must fit within MAX_DM_INBOX_STATE_BYTES ({MAX_DM_INBOX_STATE_BYTES})",
            encoded.len()
        );
        assert_eq!(
            state.entries.len(),
            MAX_DM_INBOX_ENTRIES,
            "all worst-case entries must fit within 1 MiB budget without non-associative eviction"
        );
        assert_eq!(
            state.dismissed.len(),
            MAX_DM_INBOX_DISMISSED,
            "all worst-case dismissals must fit within 1 MiB budget"
        );
        state.verify(&params).expect("compacted state verifies");

        // Verify serde_bytes encodes the 2048-byte ciphertext as a compact CBOR bstr
        // (~1 byte per byte, not ~2 bytes per byte for CBOR integer arrays).
        let mut small_ct_entry = entries[0].clone();
        small_ct_entry.ciphertext = vec![0xFFu8; 1];
        let ct_delta = cbor_encoded_len(&entries[0]) - cbor_encoded_len(&small_ct_entry);
        assert!(
            ct_delta <= MAX_DM_INBOX_CIPHERTEXT_BYTES + 4,
            "serde_bytes should encode 2048B ciphertext as CBOR bstr (delta {ct_delta} bytes)"
        );

        // Dismissal at MAX_DM_INBOX_TIMESTAMP_MS must be rejected so dismissal floor cannot blackhole inbox.
        let max_ts_dismiss =
            DmInboxDismissalV1::new([9u8; 32], MAX_DM_INBOX_TIMESTAMP_MS, &recipient_sk);
        assert!(max_ts_dismiss.verify(&recipient_sk.verifying_key()).is_err());

        // An older entry below the count-cap horizon on `state` must NOT spin in delta sync.
        let older_entry = DmInboxEntryV1::new_with_board_proof(
            &params.recipient_id,
            &senders[0],
            500,
            [250u8; 32],
            [250u8; 12],
            vec![1, 2, 3],
            Some(&board_secret),
        );
        let mut peer_old = DmInboxStateV1::default();
        peer_old
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: vec![older_entry],
                    dismissed: Vec::new(),
                    policy: Some(policy),
                },
            )
            .expect("peer_old");
        assert!(
            peer_old.delta_with_params(&params, &state.summarize_with_params(&params)).is_none(),
            "peer holding count-evicted older entry must emit empty delta"
        );
    }

    #[test]
    fn equal_generation_policy_uses_directional_tie_breaker_without_spin() {
        let recipient_sk = key(180);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());
        let tag_a = derive_board_commitment_tag(&[1u8; 32], &params.recipient_id);
        let tag_b = derive_board_commitment_tag(&[2u8; 32], &params.recipient_id);
        let pol_a = DmInboxPolicyV1::new(&recipient_sk, 1, true, vec![tag_a]);
        let pol_b = DmInboxPolicyV1::new(&recipient_sk, 1, true, vec![tag_b]);
        assert_ne!(pol_a.digest(), pol_b.digest());

        let mut peer_a = DmInboxStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: Vec::new(),
                    dismissed: Vec::new(),
                    policy: Some(pol_a.clone()),
                },
            )
            .unwrap();
        let mut peer_b = DmInboxStateV1::default();
        peer_b
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: Vec::new(),
                    dismissed: Vec::new(),
                    policy: Some(pol_b.clone()),
                },
            )
            .unwrap();

        let d_a_to_b = peer_a.delta(&peer_b.summarize());
        let d_b_to_a = peer_b.delta(&peer_a.summarize());
        // Exactly ONE side (the higher digest winner) must emit a delta; the loser emits None.
        assert!(
            d_a_to_b.is_some() ^ d_b_to_a.is_some(),
            "equal-generation policies must have a strict directional delta winner"
        );

        if let Some(d) = d_a_to_b {
            peer_b.apply_delta(&params, &d).unwrap();
        }
        if let Some(d) = d_b_to_a {
            peer_a.apply_delta(&params, &d).unwrap();
        }
        assert_eq!(peer_a, peer_b);
        assert!(peer_a.delta(&peer_b.summarize()).is_none());
        assert!(peer_b.delta(&peer_a.summarize()).is_none());
    }

    #[test]
    fn board_proof_is_bound_to_entry_id_and_converges_cleanly() {
        let recipient_sk = key(190);
        let sender_sk = key(191);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());
        let secret_a = [0xA1u8; 32];
        let secret_b = [0xB2u8; 32];

        let unproved = DmInboxEntryV1::new_with_board_proof(
            &params.recipient_id,
            &sender_sk,
            5_000,
            [7u8; 32],
            [7u8; 12],
            vec![1, 2, 3, 4],
            None,
        );
        let proved_a = DmInboxEntryV1::new_with_board_proof(
            &params.recipient_id,
            &sender_sk,
            5_000,
            [7u8; 32],
            [7u8; 12],
            vec![1, 2, 3, 4],
            Some(&secret_a),
        );
        let proved_b = DmInboxEntryV1::new_with_board_proof(
            &params.recipient_id,
            &sender_sk,
            5_000,
            [7u8; 32],
            [7u8; 12],
            vec![1, 2, 3, 4],
            Some(&secret_b),
        );
        assert_ne!(unproved.id, proved_a.id);
        assert_ne!(proved_a.id, proved_b.id);

        // Stripping board_proof from a proved entry fails verification because id commits to board_tag.
        let mut stripped = proved_a.clone();
        stripped.board_proof = None;
        assert!(stripped.verify(&params).is_err());

        // Two peers holding proved_a vs proved_b converge cleanly via delta exchange.
        let mut p1 = DmInboxStateV1::default();
        p1.apply_delta(
            &params,
            &DmInboxDeltaV1 {
                entries: vec![proved_a],
                ..Default::default()
            },
        )
        .unwrap();
        let mut p2 = DmInboxStateV1::default();
        p2.apply_delta(
            &params,
            &DmInboxDeltaV1 {
                entries: vec![proved_b],
                ..Default::default()
            },
        )
        .unwrap();

        let d12 = p1.delta(&p2.summarize()).expect("p1 sends proved_a");
        let d21 = p2.delta(&p1.summarize()).expect("p2 sends proved_b");
        p2.apply_delta(&params, &d12).unwrap();
        p1.apply_delta(&params, &d21).unwrap();
        assert_eq!(p1, p2);
        assert_eq!(p1.entries.len(), 2);
        assert!(p1.delta(&p2.summarize()).is_none());
        assert!(p2.delta(&p1.summarize()).is_none());
    }

    #[test]
    fn per_sender_retention_floor_prevents_delta_spin_below_global_cap() {
        let recipient_sk = key(200);
        let spammer = key(201);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());

        // Peer A has MAX_DM_INBOX_ENTRIES_PER_SENDER (4) entries from `spammer` at ts 2000..2003
        // (far below global MAX_DM_INBOX_ENTRIES = 48).
        let newer: Vec<DmInboxEntryV1> = (0..MAX_DM_INBOX_ENTRIES_PER_SENDER)
            .map(|i| make_entry(&params.recipient_id, &spammer, 2_000 + i as i64, i as u8))
            .collect();
        let mut peer_a = DmInboxStateV1::default();
        peer_a
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries: newer,
                    ..Default::default()
                },
            )
            .unwrap();
        let summary_a = peer_a.summarize();
        assert!(summary_a.entries_horizon.is_none());
        assert!(summary_a.sender_horizons.contains_key(&spammer.key_set_id()));

        // Peer B holds an older 5th entry from the exact same sender at ts 1000.
        let older = make_entry(&params.recipient_id, &spammer, 1_000, 99);
        let mut peer_b = DmInboxStateV1::default();
        peer_b
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries: vec![older],
                    ..Default::default()
                },
            )
            .unwrap();

        // Peer B must NOT send the evicted 5th entry to Peer A!
        assert!(
            peer_b.delta(&summary_a).is_none(),
            "per-sender retention floor must suppress older entry from capped sender"
        );
    }

    #[test]
    fn timestamp_bounds_and_same_timestamp_dismissal_floor_are_enforced() {
        let recipient_sk = key(210);
        let sender_sk = key(211);
        let params = DmInboxParametersV1::new(recipient_sk.key_set_id());

        // Non-positive and far-future entry timestamps are rejected.
        let zero_ts = make_entry(&params.recipient_id, &sender_sk, 0, 1);
        assert!(zero_ts.verify(&params).is_err());
        let far_future = make_entry(
            &params.recipient_id,
            &sender_sk,
            MAX_DM_INBOX_TIMESTAMP_MS + 1,
            2,
        );
        assert!(far_future.verify(&params).is_err());

        // Non-positive and far-future dismissal timestamps are rejected.
        let bad_d0 = DmInboxDismissalV1::new([1u8; 32], 0, &recipient_sk);
        assert!(bad_d0.verify(&recipient_sk.verifying_key()).is_err());
        let bad_df =
            DmInboxDismissalV1::new([2u8; 32], MAX_DM_INBOX_TIMESTAMP_MS + 1, &recipient_sk);
        assert!(bad_df.verify(&recipient_sk.verifying_key()).is_err());

        // An entry whose `created_at == min_dismissed_at` is evicted and cannot resurrect.
        let mut state = DmInboxStateV1::default();
        let dismissals: Vec<DmInboxDismissalV1> = (0..MAX_DM_INBOX_DISMISSED)
            .map(|i| {
                let mut eid = [0u8; 32];
                eid[0] = i as u8;
                eid[1] = 0xEE;
                DmInboxDismissalV1::new(eid, 5_000 + i as i64, &recipient_sk)
            })
            .collect();
        state
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: Vec::new(),
                    dismissed: dismissals,
                    policy: None,
                },
            )
            .unwrap();
        assert_eq!(state.min_dismissed_at(), Some(5_000));

        let same_ts_entry = make_entry(&params.recipient_id, &sender_sk, 5_000, 9);
        state
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    entries: vec![same_ts_entry.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(state.entries.is_empty());

        let mut peer_with_same_ts = DmInboxStateV1::default();
        peer_with_same_ts
            .apply_delta(
                &params,
                &DmInboxDeltaV1 {
                    recipient_keys: Some(recipient_sk.verifying_key()),
                    entries: vec![same_ts_entry.clone()],
                    ..Default::default()
                },
            )
            .unwrap();
        assert!(peer_with_same_ts.delta(&state.summarize()).is_none());

        let mut forged = state.clone();
        forged.entries.push(same_ts_entry);
        assert!(forged.verify(&params).is_err());
    }
}
