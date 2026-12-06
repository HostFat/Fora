//! Personal Encrypted Vault state, PQ verification, deterministic CRDT merge,
//! HD key derivation, and BIP-39 24-word mnemonics for Fora.
//!
//! Architecture:
//! - One isolated Freenet contract per HD Master Seed, keyed by
//!   `VaultParametersV1 { owner_key_id }`.
//! - Stores only an opaque ChaCha20-Poly1305 ciphertext (padded to 4 KiB blocks),
//!   signed with `HYBRID_DEFAULT` (`Ed25519 + ML-DSA-65`) and ordered by a
//!   monotonic `revision: u64` with deterministic ciphertext-hash tie-breaking.
//! - Zero plaintext metadata (board IDs, profiles, GhostKeys, preferences) is ever
//!   exposed on the Freenet network.

#[cfg(feature = "bip39")]
pub mod bip39;
pub mod hd;

pub use freenet_crypto::{
    key_set_id, SignatureSet, SigningKeySet, VerifyingKeySet, HYBRID_DEFAULT,
};
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::sync::atomic::{compiler_fence, Ordering as AtomicOrdering};

pub(crate) fn wipe_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(AtomicOrdering::SeqCst);
}

pub(crate) struct ZeroizeArray<const N: usize>(pub [u8; N]);

impl<const N: usize> Drop for ZeroizeArray<N> {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

/// Format version stored in `VaultStateV1`.
pub const VAULT_FORMAT_VERSION: u16 = 1;

/// Domain for deriving `VaultParametersV1.owner_key_id` from the vault's `VerifyingKeySet`.
pub const VAULT_KEY_DOMAIN: &[u8] = b"fora-vault-v1-owner";

/// Signing domain for `VaultStateV1` PQ signatures.
pub const VAULT_SIG_DOMAIN: &[u8] = b"fora-vault-v1-state-sig";

/// ChaCha20-Poly1305 AEAD authentication tag length in bytes.
pub const VAULT_AEAD_TAG_BYTES: usize = 16;

/// Maximum padded plaintext size stored in a single vault (64 × 4 KiB blocks = 256 KiB).
pub const MAX_VAULT_PADDED_PLAINTEXT_BYTES: usize = 256 * 1024;

/// Hard cap on encrypted ciphertext bytes stored in a single vault
/// (`MAX_VAULT_PADDED_PLAINTEXT_BYTES` + 16-byte AEAD tag).
pub const MAX_VAULT_CIPHERTEXT_BYTES: usize =
    MAX_VAULT_PADDED_PLAINTEXT_BYTES + VAULT_AEAD_TAG_BYTES;

/// Hard serialized CBOR byte cap on vault contract state, summaries, and deltas (300 KiB).
pub const MAX_VAULT_STATE_BYTES: usize = 300 * 1024;

/// Upper sanity bound on timestamps (year 3000 UTC in ms).
pub const MAX_TIMESTAMP_MS: i64 = 32_503_680_000_000;

/// Derive the 32-byte `owner_key_id` for a vault's [`VerifyingKeySet`].
pub fn vault_owner_key_id(keys: &VerifyingKeySet) -> [u8; 32] {
    key_set_id(VAULT_KEY_DOMAIN, keys).expect("non-empty static domain")
}

fn validate_vault_owner_keys(keys: &VerifyingKeySet) -> Result<(), String> {
    let entries = keys.keys();
    if entries.len() != HYBRID_DEFAULT.len() {
        return Err("vault owner_keys must contain exact HYBRID_DEFAULT algorithm set".to_string());
    }
    for &alg in HYBRID_DEFAULT {
        if keys.get(alg).is_none() {
            return Err(format!(
                "vault owner_keys missing required algorithm {alg:?}"
            ));
        }
    }
    Ok(())
}

/// Derive the canonical `HYBRID_DEFAULT` (`Ed25519 + ML-DSA-65`) signing key set
/// for a Personal Vault from a 32-byte HD Master Seed.
pub fn vault_signing_key_set(master_seed: &[u8; 32]) -> SigningKeySet {
    let seed = ZeroizeArray(hd::derive_vault_sign_seed(master_seed));
    SigningKeySet::from_seed(&seed.0, HYBRID_DEFAULT)
        .expect("HYBRID_DEFAULT vault signing key set must derive from 32-byte seed")
}

/// Parameters defining a user's Personal Encrypted Vault contract instance.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VaultParametersV1 {
    pub owner_key_id: [u8; 32],
}

impl VaultParametersV1 {
    pub fn from_keys(keys: &VerifyingKeySet) -> Self {
        Self {
            owner_key_id: vault_owner_key_id(keys),
        }
    }

    pub fn from_master_seed(master_seed: &[u8; 32]) -> Self {
        let sk = vault_signing_key_set(master_seed);
        Self::from_keys(&sk.verifying_keys())
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.owner_key_id == [0u8; 32] {
            return Err("vault owner_key_id must be non-zero".to_string());
        }
        Ok(())
    }
}

/// Canonical payload signed by the vault owner's `HYBRID_DEFAULT` key set.
#[derive(Serialize)]
struct VaultSignable<'a> {
    owner_key_id: &'a [u8; 32],
    format_version: u16,
    revision: u64,
    updated_at_ms: i64,
    nonce: &'a [u8; 12],
    ciphertext_hash: &'a [u8; 32],
}

fn cbor_bytes<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(value, &mut out).expect("CBOR serialization of vault data");
    out
}

fn tie_break_from_parts(nonce: &[u8; 12], sig_hash: &[u8; 32]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fora-vault-v1-tiebreak\0");
    hasher.update(nonce);
    hasher.update(sig_hash);
    *hasher.finalize().as_bytes()
}

/// Signed, encrypted Personal Vault snapshot stored on Freenet.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VaultStateV1 {
    pub format_version: u16,
    pub owner_keys: VerifyingKeySet,
    pub revision: u64,
    pub updated_at_ms: i64,
    pub nonce: [u8; 12],
    #[serde(with = "serde_bytes")]
    pub ciphertext: Vec<u8>,
    pub signature: SignatureSet,
}

impl VaultStateV1 {
    pub fn ciphertext_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.ciphertext).as_bytes()
    }

    fn signable_bytes(
        owner_key_id: &[u8; 32],
        format_version: u16,
        revision: u64,
        updated_at_ms: i64,
        nonce: &[u8; 12],
        ciphertext_hash: &[u8; 32],
    ) -> Vec<u8> {
        cbor_bytes(&VaultSignable {
            owner_key_id,
            format_version,
            revision,
            updated_at_ms,
            nonce,
            ciphertext_hash,
        })
    }

    /// Create and sign a new `VaultStateV1` snapshot.
    pub fn new_signed(
        signing_keys: &SigningKeySet,
        revision: u64,
        updated_at_ms: i64,
        nonce: [u8; 12],
        ciphertext: Vec<u8>,
    ) -> Result<Self, String> {
        if revision == 0 {
            return Err("vault revision must be >= 1".to_string());
        }
        if ciphertext.is_empty() || ciphertext.len() > MAX_VAULT_CIPHERTEXT_BYTES {
            return Err(format!(
                "vault ciphertext must be 1..={MAX_VAULT_CIPHERTEXT_BYTES} bytes"
            ));
        }
        if !(0..=MAX_TIMESTAMP_MS).contains(&updated_at_ms) {
            return Err("vault updated_at_ms out of range".to_string());
        }
        let owner_keys = signing_keys.verifying_keys();
        validate_vault_owner_keys(&owner_keys)?;
        let owner_key_id = vault_owner_key_id(&owner_keys);
        let ciphertext_hash = *blake3::hash(&ciphertext).as_bytes();
        let payload = Self::signable_bytes(
            &owner_key_id,
            VAULT_FORMAT_VERSION,
            revision,
            updated_at_ms,
            &nonce,
            &ciphertext_hash,
        );
        let signature = signing_keys
            .sign(VAULT_SIG_DOMAIN, &payload)
            .map_err(|e| format!("failed to sign vault state: {e}"))?;
        Ok(Self {
            format_version: VAULT_FORMAT_VERSION,
            owner_keys,
            revision,
            updated_at_ms,
            nonce,
            ciphertext,
            signature,
        })
    }

    /// Verify parameters, key-set binding, size limits, and hybrid PQ signature.
    pub fn verify(&self, params: &VaultParametersV1) -> Result<(), String> {
        params.verify()?;
        if self.format_version != VAULT_FORMAT_VERSION {
            return Err(format!(
                "unsupported vault format_version {}",
                self.format_version
            ));
        }
        if self.revision == 0 {
            return Err("vault revision must be >= 1".to_string());
        }
        if !(0..=MAX_TIMESTAMP_MS).contains(&self.updated_at_ms) {
            return Err("vault updated_at_ms out of range".to_string());
        }
        if self.ciphertext.is_empty() || self.ciphertext.len() > MAX_VAULT_CIPHERTEXT_BYTES {
            return Err(format!(
                "vault ciphertext must be 1..={MAX_VAULT_CIPHERTEXT_BYTES} bytes"
            ));
        }
        validate_vault_owner_keys(&self.owner_keys)?;
        let derived_id = vault_owner_key_id(&self.owner_keys);
        if derived_id != params.owner_key_id {
            return Err("vault owner_keys do not match parameters owner_key_id".to_string());
        }
        let ciphertext_hash = self.ciphertext_hash();
        let payload = Self::signable_bytes(
            &params.owner_key_id,
            self.format_version,
            self.revision,
            self.updated_at_ms,
            &self.nonce,
            &ciphertext_hash,
        );
        self.owner_keys
            .verify_exact(HYBRID_DEFAULT, VAULT_SIG_DOMAIN, &payload, &self.signature)
            .map_err(|e| format!("invalid vault PQ signature: {e}"))?;
        Ok(())
    }

    /// Deterministic 32-byte BLAKE3 digest of `signature.to_bytes()`.
    pub fn signature_hash(&self) -> [u8; 32] {
        *blake3::hash(&self.signature.to_bytes()).as_bytes()
    }

    /// Compact 32-byte tie-break digest committing to `(nonce, blake3(signature))`
    /// so `VaultSummaryV1` and `supersedes()` share an exact total order.
    pub fn tie_break_digest(&self) -> [u8; 32] {
        let sig_hash = self.signature_hash();
        tie_break_from_parts(&self.nonce, &sig_hash)
    }

    /// Strict total ordering key for CRDT merge: higher `revision` wins;
    /// ties at equal `revision` break lazily and deterministically by
    /// `updated_at_ms`, `ciphertext_hash`, `tie_break_digest`, `nonce`,
    /// and `signature_hash` (ensuring commutativity, associativity, and
    /// idempotence without redundant hashing on non-tied comparisons).
    pub fn supersedes(&self, other: &Self) -> bool {
        match self.revision.cmp(&other.revision) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
        match self.updated_at_ms.cmp(&other.updated_at_ms) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
        match self.ciphertext_hash().cmp(&other.ciphertext_hash()) {
            Ordering::Greater => return true,
            Ordering::Less => return false,
            Ordering::Equal => {}
        }
        let self_sig_hash = self.signature_hash();
        let other_sig_hash = other.signature_hash();
        let self_tie = tie_break_from_parts(&self.nonce, &self_sig_hash);
        let other_tie = tie_break_from_parts(&other.nonce, &other_sig_hash);
        (self_tie, self.nonce, self_sig_hash) > (other_tie, other.nonce, other_sig_hash)
    }

    pub fn summary(&self) -> VaultSummaryV1 {
        VaultSummaryV1 {
            revision: self.revision,
            updated_at_ms: self.updated_at_ms,
            ciphertext_hash: self.ciphertext_hash(),
            tie_break_digest: self.tie_break_digest(),
        }
    }
}

/// Optional wrapper used as the contract's CBOR state (allows empty initial state).
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultContractStateV1 {
    pub snapshot: Option<VaultStateV1>,
}

impl VaultContractStateV1 {
    pub fn verify(&self, params: &VaultParametersV1) -> Result<(), String> {
        params.verify()?;
        if let Some(ref snap) = self.snapshot {
            snap.verify(params)?;
        }
        Ok(())
    }

    /// Merge another verified state into `self`. Returns `true` if `self` changed.
    pub fn merge_state(
        &mut self,
        params: &VaultParametersV1,
        incoming: &Self,
    ) -> Result<bool, String> {
        incoming.verify(params)?;
        let Some(ref next) = incoming.snapshot else {
            return Ok(false);
        };
        let replace = match &self.snapshot {
            None => true,
            Some(current) => next.supersedes(current),
        };
        if replace {
            self.snapshot = Some(next.clone());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    /// Apply a delta (a single signed snapshot). Returns `true` if `self` changed.
    pub fn apply_delta(
        &mut self,
        params: &VaultParametersV1,
        delta: &VaultDeltaV1,
    ) -> Result<bool, String> {
        delta.snapshot.verify(params)?;
        let replace = match &self.snapshot {
            None => true,
            Some(current) => delta.snapshot.supersedes(current),
        };
        if replace {
            self.snapshot = Some(delta.snapshot.clone());
            Ok(true)
        } else {
            Ok(false)
        }
    }

    pub fn summary(&self) -> VaultSummaryV1 {
        self.snapshot
            .as_ref()
            .map(VaultStateV1::summary)
            .unwrap_or_default()
    }

    pub fn delta_against(&self, remote: &VaultSummaryV1) -> Option<VaultDeltaV1> {
        let snap = self.snapshot.as_ref()?;
        let is_newer = match snap.revision.cmp(&remote.revision) {
            Ordering::Greater => true,
            Ordering::Less => false,
            Ordering::Equal => match snap.updated_at_ms.cmp(&remote.updated_at_ms) {
                Ordering::Greater => true,
                Ordering::Less => false,
                Ordering::Equal => match snap.ciphertext_hash().cmp(&remote.ciphertext_hash) {
                    Ordering::Greater => true,
                    Ordering::Less => false,
                    Ordering::Equal => snap.tie_break_digest() > remote.tie_break_digest,
                },
            },
        };
        if is_newer {
            Some(VaultDeltaV1 {
                snapshot: snap.clone(),
            })
        } else {
            None
        }
    }
}

/// Compact summary exchanged during Freenet state synchronization.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct VaultSummaryV1 {
    pub revision: u64,
    pub updated_at_ms: i64,
    pub ciphertext_hash: [u8; 32],
    #[serde(default)]
    pub tie_break_digest: [u8; 32],
}

/// Signed delta carrying a newer vault snapshot.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VaultDeltaV1 {
    pub snapshot: VaultStateV1,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_master(byte: u8) -> [u8; 32] {
        [byte; 32]
    }

    #[test]
    fn signed_vault_verifies_and_rejects_tampering() {
        let master = test_master(7);
        let sk = vault_signing_key_set(&master);
        let params = VaultParametersV1::from_master_seed(&master);

        let snap = VaultStateV1::new_signed(&sk, 1, 1_700_000_000_000, [1u8; 12], vec![9u8; 64])
            .expect("sign");
        snap.verify(&params).expect("valid snapshot must verify");

        // Tamper ciphertext -> signature must fail
        let mut bad_ct = snap.clone();
        bad_ct.ciphertext[0] ^= 0xff;
        assert!(bad_ct.verify(&params).is_err());

        // Wrong parameters -> owner_key_id mismatch
        let other_params = VaultParametersV1::from_master_seed(&test_master(8));
        assert!(snap.verify(&other_params).is_err());

        // Full 64-block padded payload + 16-byte AEAD tag fits inside MAX_VAULT_CIPHERTEXT_BYTES.
        let max_valid = VaultStateV1::new_signed(
            &sk,
            2,
            1_700_000_000_001,
            [2u8; 12],
            vec![0xAAu8; MAX_VAULT_CIPHERTEXT_BYTES],
        )
        .expect("max 64-block ciphertext + tag succeeds");
        max_valid.verify(&params).expect("max ciphertext verifies");

        // Oversized ciphertext -> rejected
        let oversized = VaultStateV1::new_signed(
            &sk,
            2,
            1_700_000_000_001,
            [2u8; 12],
            vec![0u8; MAX_VAULT_CIPHERTEXT_BYTES + 1],
        );
        assert!(oversized.is_err());

        // Non-HYBRID_DEFAULT key set (Ed25519-only) must be rejected by new_signed.
        let ed_only =
            SigningKeySet::from_seed(&[5u8; 32], &[freenet_crypto::AlgId::ED25519]).unwrap();
        assert!(
            VaultStateV1::new_signed(&ed_only, 1, 1_000, [1u8; 12], vec![1u8; 32]).is_err()
        );
    }

    #[test]
    fn crdt_merge_is_commutative_associative_and_idempotent() {
        let master = test_master(11);
        let sk = vault_signing_key_set(&master);
        let params = VaultParametersV1::from_master_seed(&master);

        let s1 = VaultContractStateV1 {
            snapshot: Some(
                VaultStateV1::new_signed(&sk, 1, 1000, [1u8; 12], vec![1u8; 32]).unwrap(),
            ),
        };
        // Concurrent revision 2 from two devices (same revision & timestamp, different ciphertext)
        let s2a = VaultContractStateV1 {
            snapshot: Some(
                VaultStateV1::new_signed(&sk, 2, 2000, [2u8; 12], vec![2u8; 32]).unwrap(),
            ),
        };
        let s2b = VaultContractStateV1 {
            snapshot: Some(
                VaultStateV1::new_signed(&sk, 2, 2000, [3u8; 12], vec![3u8; 32]).unwrap(),
            ),
        };

        // Commutativity: merge(s2a, s2b) == merge(s2b, s2a)
        let mut ab = s2a.clone();
        ab.merge_state(&params, &s2b).unwrap();
        let mut ba = s2b.clone();
        ba.merge_state(&params, &s2a).unwrap();
        assert_eq!(ab, ba);

        // Associativity with s1
        let mut left = s1.clone();
        left.merge_state(&params, &s2a).unwrap();
        left.merge_state(&params, &s2b).unwrap();
        let mut right = s2b.clone();
        right.merge_state(&params, &s1).unwrap();
        right.merge_state(&params, &s2a).unwrap();
        assert_eq!(left, right);

        // Idempotence: merge(x, x) == x and returns false
        let before = ab.clone();
        let changed = ab.merge_state(&params, &before).unwrap();
        assert!(!changed);
        assert_eq!(ab, before);

        // Summary / delta catches up s1 -> ab
        let delta = ab.delta_against(&s1.summary()).expect("s1 needs delta");
        let mut caught_up = s1.clone();
        assert!(caught_up.apply_delta(&params, &delta).unwrap());
        assert_eq!(caught_up, ab);
        assert!(ab.delta_against(&ab.summary()).is_none());
    }

    #[test]
    fn same_ciphertext_different_nonce_converges_commutatively_and_via_delta() {
        let master = test_master(29);
        let sk = vault_signing_key_set(&master);
        let params = VaultParametersV1::from_master_seed(&master);

        let shared_ct = vec![0x5Au8; 64];
        let s_a = VaultContractStateV1 {
            snapshot: Some(
                VaultStateV1::new_signed(&sk, 3, 5_000, [1u8; 12], shared_ct.clone()).unwrap(),
            ),
        };
        let s_b = VaultContractStateV1 {
            snapshot: Some(
                VaultStateV1::new_signed(&sk, 3, 5_000, [2u8; 12], shared_ct).unwrap(),
            ),
        };
        assert_ne!(
            s_a.snapshot.as_ref().unwrap().tie_break_digest(),
            s_b.snapshot.as_ref().unwrap().tie_break_digest()
        );

        let mut ab = s_a.clone();
        ab.merge_state(&params, &s_b).unwrap();
        let mut ba = s_b.clone();
        ba.merge_state(&params, &s_a).unwrap();
        assert_eq!(ab, ba);

        // Exactly the winning peer emits a delta toward the losing peer's summary.
        let d_ab = s_a.delta_against(&s_b.summary());
        let d_ba = s_b.delta_against(&s_a.summary());
        assert!(d_ab.is_some() ^ d_ba.is_some());
        let mut synced_a = s_a.clone();
        let mut synced_b = s_b.clone();
        if let Some(delta) = d_ab {
            synced_b.apply_delta(&params, &delta).unwrap();
        }
        if let Some(delta) = d_ba {
            synced_a.apply_delta(&params, &delta).unwrap();
        }
        assert_eq!(synced_a, synced_b);
        assert_eq!(synced_a, ab);
    }
}
