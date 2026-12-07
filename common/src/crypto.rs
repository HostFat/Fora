//! Algorithm-tagged hybrid post-quantum cryptography primitives built on
//! `freenet-crypto 0.1.1`.
//!
//! Design invariants (matching `freenet-agent-skills` `cryptography.md`):
//! - Every verifying key, signature, and KEM value is algorithm-tagged via
//!   `freenet-crypto` (`VerifyingKeySet`, `SignatureSet`, `KemPublicKey`,
//!   `KemCiphertext`).
//! - Contract parameters never embed kilobyte PQ keys: they carry a 32-byte
//!   [`KeySetId`] derived via `freenet_crypto::key_set_id`, and `validate_state`
//!   verifies that the full `VerifyingKeySet` in state hashes to it.
//! - Every signature verification uses `VerifyingKeySet::verify_exact` with the
//!   required algorithm list supplied by parameters or owner-signed
//!   configuration (never chosen by the signer).
//! - Both `ML-DSA-65` and `SLH-DSA-SHA2-128s` verifiers are compiled into all
//!   contracts. Every [`ForaSigningKey`] derives a canonical 3-algorithm
//!   [`VerifyingKeySet`] (`[ED25519, ML_DSA_65, SLH_DSA_SHA2_128S]`, 2,034 B)
//!   from a single 32-byte master seed: ordinary operations sign fast with
//!   `HYBRID_DEFAULT` (`ED25519 + ML-DSA-65`), while irreversible governance
//!   operations require `SLH-DSA-SHA2-128s` as well (and any promoted admin
//!   already holds the SLH-DSA key without changing their `MemberId`).
//! - Record IDs are derived from canonical payload hashes, never from
//!   randomized ML-DSA/SLH-DSA signature bytes.

use crate::sort::CompactSort;
use crate::board_state::member::MemberId;
use crate::util::encode_cbor;
pub use freenet_crypto::{
    contains_post_quantum, encapsulate, key_set_id, signed_message, AlgId, Error as CryptoError,
    KemCiphertext, KemPublicKey, KemSecretKey, SharedKey, Signature as TaggedSignature,
    SignatureSet, SigningKeySet, VerifyingKey as TaggedVerifyingKey, VerifyingKeySet,
    ENCAPS_COINS_LEN, HYBRID_DEFAULT,
};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;
use std::sync::OnceLock;
use zeroize::Zeroize;

/// Unified identity domain for deriving a 32-byte [`KeySetId`] (shared by board
/// owners and members so `owner_id == MemberId::from(&vks)` always holds,
/// including across ownership transfers and admin succession).
pub const IDENTITY_KEY_DOMAIN: &[u8] = b"fora-v2-identity";
/// Domain for deriving an invite token's 32-byte [`KeySetId`].
pub const INVITE_TOKEN_KEY_DOMAIN: &[u8] = b"fora-v2-invite-token";

/// Signing domains (length-prefixed by `freenet_crypto::signed_message` along
/// with each algorithm ID).
pub const SIGNING_DOMAIN_BOARD: &[u8] = b"fora-v2-board-sig";
pub const SIGNING_DOMAIN_GOVERNANCE: &[u8] = b"fora-v2-gov-sig";
pub const SIGNING_DOMAIN_TOPIC: &[u8] = b"fora-v2-topic-sig";
pub const SIGNING_DOMAIN_SECTION: &[u8] = b"fora-v2-section-sig";
pub const SIGNING_DOMAIN_DM_INBOX: &[u8] = b"fora-v2-dm-inbox-sig";

/// Hybrid KEM contexts.
pub const KEM_CONTEXT_BOARD_SECRET: &[u8] = b"fora-v2-board-secret-kem";
pub const KEM_CONTEXT_CATEGORY_SECRET: &[u8] = b"fora-v2-category-secret-kem";
pub const KEM_CONTEXT_TRASH_SECRET: &[u8] = b"fora-v2-trash-secret-kem";

/// Default required algorithms for ordinary board, section, topic, and member
/// operations (`Ed25519 + ML-DSA-65`).
pub const REQUIRED_DEFAULT: &[AlgId] = HYBRID_DEFAULT;

/// Required algorithms for irreversible board governance operations
/// (`OwnerTransfer`, `KeyDeactivation`, `required_sig_algs` changes,
/// `UpgradeV1`): `Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s`.
pub const REQUIRED_GOVERNANCE: &[AlgId] = &[
    AlgId::ED25519,
    AlgId::ML_DSA_65,
    AlgId::SLH_DSA_SHA2_128S,
];

/// Verifying key algorithms included in every board identity (`+38 B` over
/// `HYBRID_DEFAULT` because an `SLH-DSA-SHA2-128s` public key is only 32 B).
pub const IDENTITY_KEY_ALGS: &[AlgId] = REQUIRED_GOVERNANCE;

/// Verifying key algorithms included in ephemeral invite token keys.
pub const TOKEN_KEY_ALGS: &[AlgId] = HYBRID_DEFAULT;

/// Raw algorithm IDs for default `Configuration.required_sig_algs`.
pub const DEFAULT_REQUIRED_SIG_ALGS_RAW: &[u16] = &[AlgId::ED25519.0, AlgId::ML_DSA_65.0];

/// 32-byte domain-separated hash of a [`VerifyingKeySet`], used in contract
/// parameters, URLs, map keys, and compact QR invites.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Default, Serialize, Deserialize)]
pub struct KeySetId(pub [u8; 32]);

impl KeySetId {
    pub const ZERO: Self = Self([0u8; 32]);

    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    pub const fn to_bytes(&self) -> [u8; 32] {
        self.0
    }

    pub fn to_base58(&self) -> String {
        bs58::encode(self.0).into_string()
    }

    pub fn from_base58(raw: &str) -> Result<Self, String> {
        let bytes = bs58::decode(raw.trim())
            .into_vec()
            .map_err(|e| format!("invalid base58 key set id: {e}"))?;
        let arr: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "key set id must be 32 bytes".to_string())?;
        Ok(Self(arr))
    }

    pub fn short(&self) -> String {
        let encoded = self.to_base58();
        encoded.chars().take(12).collect()
    }

    pub fn to_member_id(&self) -> MemberId {
        MemberId::from_bytes(self.0)
    }
}

impl From<[u8; 32]> for KeySetId {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl From<KeySetId> for [u8; 32] {
    fn from(id: KeySetId) -> Self {
        id.0
    }
}

impl From<&VerifyingKeySet> for KeySetId {
    fn from(vks: &VerifyingKeySet) -> Self {
        identity_key_set_id(vks)
    }
}

impl From<VerifyingKeySet> for KeySetId {
    fn from(vks: VerifyingKeySet) -> Self {
        identity_key_set_id(&vks)
    }
}

impl From<MemberId> for KeySetId {
    fn from(id: MemberId) -> Self {
        Self(*id.as_bytes())
    }
}

impl AsRef<[u8]> for KeySetId {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for KeySetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_base58())
    }
}

impl fmt::Debug for KeySetId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "KeySetId({})", self.short())
    }
}

/// 32-byte master seed representing a Fora hybrid post-quantum signing and KEM
/// identity.
///
/// Serializes strictly as 32 bytes (`[u8; 32]`) so delegates, encrypted
/// backups (`FORABK01`), and compact QR invites stay small. Caches the derived
/// 3-algorithm [`VerifyingKeySet`] lazily in memory so `.verifying_key()` and
/// `.key_set_id()` are O(1) after the first call.
pub struct ForaSigningKey {
    seed: [u8; 32],
    cached_vks: OnceLock<VerifyingKeySet>,
    cached_id: OnceLock<KeySetId>,
    cached_default_sks: OnceLock<SigningKeySet>,
    cached_gov_sks: OnceLock<SigningKeySet>,
    cached_kem_pk: OnceLock<KemPublicKey>,
}

impl ForaSigningKey {
    pub const fn from_bytes(seed: &[u8; 32]) -> Self {
        Self {
            seed: *seed,
            cached_vks: OnceLock::new(),
            cached_id: OnceLock::new(),
            cached_default_sks: OnceLock::new(),
            cached_gov_sks: OnceLock::new(),
            cached_kem_pk: OnceLock::new(),
        }
    }

    pub const fn to_bytes(&self) -> [u8; 32] {
        self.seed
    }

    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.seed
    }

    fn default_signing_key_set(&self) -> &SigningKeySet {
        self.cached_default_sks
            .get_or_init(|| signing_key_set_from_seed(&self.seed, REQUIRED_DEFAULT))
    }

    fn governance_signing_key_set(&self) -> &SigningKeySet {
        self.cached_gov_sks
            .get_or_init(|| signing_key_set_from_seed(&self.seed, REQUIRED_GOVERNANCE))
    }

    /// Canonical 3-algorithm verifying key set (`Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s`).
    pub fn verifying_key(&self) -> VerifyingKeySet {
        self.cached_vks
            .get_or_init(|| self.governance_signing_key_set().verifying_keys())
            .clone()
    }

    /// 2-algorithm verifying key set (`Ed25519 + ML-DSA-65`) for ephemeral
    /// invite tokens (fast keygen, never needs SLH-DSA).
    pub fn token_verifying_key(&self) -> VerifyingKeySet {
        self.default_signing_key_set().verifying_keys()
    }

    /// 32-byte [`KeySetId`] committing to all algorithms in [`Self::verifying_key`].
    pub fn key_set_id(&self) -> KeySetId {
        *self
            .cached_id
            .get_or_init(|| identity_key_set_id(&self.verifying_key()))
    }

    /// 32-byte [`MemberId`] (identical bytes to [`Self::key_set_id`]).
    pub fn member_id(&self) -> MemberId {
        MemberId::from_bytes(self.key_set_id().0)
    }

    /// Sign a CBOR-serializable payload with `HYBRID_DEFAULT` (`Ed25519 + ML-DSA-65`).
    pub fn sign_cbor<T: Serialize>(&self, domain: &[u8], value: &T) -> SignatureSet {
        sign_cbor(domain, value, self.default_signing_key_set())
    }

    /// Sign a CBOR-serializable payload with an explicit algorithm list.
    pub fn sign_cbor_with_algs<T: Serialize>(
        &self,
        domain: &[u8],
        value: &T,
        algs: &[AlgId],
    ) -> SignatureSet {
        if algs == REQUIRED_DEFAULT {
            sign_cbor(domain, value, self.default_signing_key_set())
        } else if algs == REQUIRED_GOVERNANCE {
            sign_cbor(domain, value, self.governance_signing_key_set())
        } else {
            sign_cbor_with_seed(domain, value, &self.seed, algs)
        }
    }

    /// Sign an irreversible governance payload with `REQUIRED_GOVERNANCE`
    /// (`Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s`).
    pub fn sign_governance_cbor<T: Serialize>(&self, domain: &[u8], value: &T) -> SignatureSet {
        sign_cbor(domain, value, self.governance_signing_key_set())
    }

    /// Sign raw bytes with an explicit algorithm list.
    pub fn sign_raw(&self, domain: &[u8], payload: &[u8], algs: &[AlgId]) -> SignatureSet {
        if algs == REQUIRED_DEFAULT {
            self.default_signing_key_set()
                .sign(domain, payload)
                .expect("signing with valid SigningKeySet should not fail")
        } else if algs == REQUIRED_GOVERNANCE {
            self.governance_signing_key_set()
                .sign(domain, payload)
                .expect("signing with valid SigningKeySet should not fail")
        } else {
            signing_key_set_from_seed(&self.seed, algs)
                .sign(domain, payload)
                .expect("signing with valid SigningKeySet should not fail")
        }
    }

    /// Derive the hybrid `X25519 + ML-KEM-1024` [`KemSecretKey`] from this seed.
    pub fn kem_secret_key(&self) -> KemSecretKey {
        kem_secret_from_seed(&self.seed)
    }

    /// Derive the hybrid `X25519 + ML-KEM-1024` [`KemPublicKey`] from this seed.
    pub fn kem_public_key(&self) -> KemPublicKey {
        self.cached_kem_pk
            .get_or_init(|| self.kem_secret_key().public_key().clone())
            .clone()
    }
}

impl Clone for ForaSigningKey {
    fn clone(&self) -> Self {
        let cloned = Self::from_bytes(&self.seed);
        if let Some(vks) = self.cached_vks.get() {
            let _ = cloned.cached_vks.set(vks.clone());
        }
        if let Some(id) = self.cached_id.get() {
            let _ = cloned.cached_id.set(*id);
        }
        if let Some(kem_pk) = self.cached_kem_pk.get() {
            let _ = cloned.cached_kem_pk.set(kem_pk.clone());
        }
        cloned
    }
}

impl PartialEq for ForaSigningKey {
    fn eq(&self, other: &Self) -> bool {
        self.seed == other.seed
    }
}

impl Eq for ForaSigningKey {}

impl Drop for ForaSigningKey {
    fn drop(&mut self) {
        self.seed.zeroize();
    }
}

impl fmt::Debug for ForaSigningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ForaSigningKey(<redacted>)")
    }
}

impl Serialize for ForaSigningKey {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        self.seed.serialize(serializer)
    }
}

impl<'de> Deserialize<'de> for ForaSigningKey {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let seed = <[u8; 32]>::deserialize(deserializer)?;
        Ok(Self::from_bytes(&seed))
    }
}

/// Derive a 32-byte [`KeySetId`] for a [`VerifyingKeySet`] under `domain`.
pub fn derive_key_set_id(domain: &[u8], vks: &VerifyingKeySet) -> KeySetId {
    KeySetId(key_set_id(domain, vks).expect("non-empty static domain"))
}

/// Derive the unified 32-byte [`KeySetId`] for any Fora identity (owner or member).
pub fn identity_key_set_id(vks: &VerifyingKeySet) -> KeySetId {
    derive_key_set_id(IDENTITY_KEY_DOMAIN, vks)
}

/// Alias for [`identity_key_set_id`].
pub fn board_owner_id(vks: &VerifyingKeySet) -> KeySetId {
    identity_key_set_id(vks)
}

/// Alias for [`identity_key_set_id`].
pub fn member_key_set_id(vks: &VerifyingKeySet) -> KeySetId {
    identity_key_set_id(vks)
}

/// Derive the 32-byte [`KeySetId`] for an invite token's [`VerifyingKeySet`].
pub fn token_key_set_id(vks: &VerifyingKeySet) -> KeySetId {
    derive_key_set_id(INVITE_TOKEN_KEY_DOMAIN, vks)
}

/// Derive a 32-byte sub-seed from a master seed and salt using BLAKE3 `derive_key`.
pub fn derive_seed(context: &str, master_seed: &[u8; 32], salt: &[u8]) -> [u8; 32] {
    let mut input = Vec::with_capacity(32 + salt.len());
    input.extend_from_slice(master_seed);
    input.extend_from_slice(salt);
    let out = blake3::derive_key(context, &input);
    input.as_mut_slice().zeroize();
    out
}

/// Derive deterministic 64-byte KEM encapsulation coins via BLAKE3 XOF.
///
/// The caller MUST ensure `unique_salt` is unique per `(recipient, message/version)`
/// call — repeating coins yields the same shared key twice.
pub fn derive_kem_coins(
    context: &str,
    secret_seed: &[u8; 32],
    recipient_pk: &KemPublicKey,
    unique_salt: &[u8],
) -> [u8; ENCAPS_COINS_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(context);
    hasher.update(secret_seed);
    hasher.update(&recipient_pk.to_bytes());
    hasher.update(unique_salt);
    let mut coins = [0u8; ENCAPS_COINS_LEN];
    hasher.finalize_xof().fill(&mut coins);
    coins
}

/// Reconstruct a [`SigningKeySet`] for the given algorithms from a 32-byte seed.
pub fn signing_key_set_from_seed(seed: &[u8; 32], algs: &[AlgId]) -> SigningKeySet {
    SigningKeySet::from_seed(seed, algs).expect("valid supported algorithm list")
}

/// Reconstruct a board identity's 3-algorithm [`SigningKeySet`] (`Ed25519 + ML-DSA-65 + SLH-DSA`).
pub fn owner_signing_key_set(seed: &[u8; 32]) -> SigningKeySet {
    signing_key_set_from_seed(seed, IDENTITY_KEY_ALGS)
}

/// Reconstruct a board identity's 3-algorithm [`VerifyingKeySet`].
pub fn owner_verifying_key_set(seed: &[u8; 32]) -> VerifyingKeySet {
    owner_signing_key_set(seed).verifying_keys()
}

/// Reconstruct a hybrid [`SigningKeySet`] (`Ed25519 + ML-DSA-65`).
pub fn member_signing_key_set(seed: &[u8; 32]) -> SigningKeySet {
    signing_key_set_from_seed(seed, REQUIRED_DEFAULT)
}

/// Reconstruct the hybrid `X25519 + ML-KEM-1024` [`KemSecretKey`] from a 32-byte seed.
pub fn kem_secret_from_seed(seed: &[u8; 32]) -> KemSecretKey {
    KemSecretKey::from_seed(AlgId::X25519_ML_KEM_1024, seed)
        .expect("X25519_ML_KEM_1024 is always supported")
}

/// Validate a raw `Vec<u16>` algorithm list from configuration: must be
/// non-empty, strictly ascending (no duplicates), supported by this build,
/// and contain at least one post-quantum signature algorithm.
pub fn parse_required_sig_algs(raw: &[u16]) -> Result<Vec<AlgId>, String> {
    if raw.is_empty() {
        return Err("required_sig_algs must not be empty".to_string());
    }
    let mut algs = Vec::with_capacity(raw.len());
    let mut prev: Option<u16> = None;
    for &id in raw {
        if let Some(p) = prev {
            if id <= p {
                return Err(
                    "required_sig_algs must be strictly ascending without duplicates".to_string(),
                );
            }
        }
        prev = Some(id);
        let alg = AlgId(id);
        if !(0x0001..=0x00ff).contains(&alg.0) || !alg.is_supported() {
            return Err(format!("unsupported signature algorithm 0x{id:04x}"));
        }
        algs.push(alg);
    }
    if !contains_post_quantum(&algs) {
        return Err(
            "required_sig_algs must include at least one post-quantum algorithm".to_string(),
        );
    }
    Ok(algs)
}

/// Ensure a configuration update never drops any post-quantum signature
/// algorithm already required by the current configuration.
pub fn validate_required_alg_transition(
    current: &[AlgId],
    next: &[AlgId],
) -> Result<(), String> {
    if !contains_post_quantum(next) {
        return Err("cannot drop post-quantum signature requirement".to_string());
    }
    for &alg in current {
        if alg.is_post_quantum_signature() && !next.contains(&alg) {
            return Err(format!(
                "cannot remove already-required post-quantum algorithm {}",
                alg
            ));
        }
    }
    Ok(())
}

/// Compute the effective required algorithm list for irreversible governance
/// operations: union of `config_required` and [`REQUIRED_GOVERNANCE`]
/// (`Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s`), sorted ascending.
pub fn governance_required_algs(config_required: &[AlgId]) -> Vec<AlgId> {
    let mut out: Vec<AlgId> = config_required.to_vec();
    for &alg in REQUIRED_GOVERNANCE {
        if !out.contains(&alg) {
            out.push(alg);
        }
    }
    out.compact_sort_by_key(|a| a.0);
    out.dedup();
    out
}

/// Sign a CBOR-serializable payload with every key in `sks`.
pub fn sign_cbor<T: Serialize>(domain: &[u8], value: &T, sks: &SigningKeySet) -> SignatureSet {
    let payload = encode_cbor(value).expect("CBOR serialization should not fail");
    sks.sign(domain, &payload)
        .expect("signing with valid SigningKeySet should not fail")
}

/// Sign a CBOR-serializable payload from a 32-byte seed using only `algs`.
pub fn sign_cbor_with_seed<T: Serialize>(
    domain: &[u8],
    value: &T,
    seed: &[u8; 32],
    algs: &[AlgId],
) -> SignatureSet {
    let sks = signing_key_set_from_seed(seed, algs);
    sign_cbor(domain, value, &sks)
}

/// Verify `sigs` over the canonical CBOR encoding of `value` using
/// [`VerifyingKeySet::verify_exact`]. Rejects missing required signatures AND
/// any extra unrequested signatures.
pub fn verify_cbor_exact<T: Serialize>(
    domain: &[u8],
    value: &T,
    sigs: &SignatureSet,
    vks: &VerifyingKeySet,
    required: &[AlgId],
) -> Result<(), String> {
    let payload = encode_cbor(value)?;
    vks.verify_exact(required, domain, &payload, sigs)
        .map_err(|e| format!("signature verification failed: {e}"))
}

/// Deterministic 32-byte BLAKE3 hash of an already-`verify_exact`-validated
/// [`SignatureSet`] for CRDT tie-breaking and compact summaries.
///
/// Never use this as a primary record ID (ML-DSA and SLH-DSA signatures are
/// non-deterministic); use [`payload_id_hash`] for record IDs instead.
pub fn sig_tie_hash(sigs: &SignatureSet) -> [u8; 32] {
    *blake3::hash(&sigs.to_bytes()).as_bytes()
}

/// Compact 8-byte tie-breaker derived from [`sig_tie_hash`].
pub fn sig_tie_u64(sigs: &SignatureSet) -> u64 {
    let hash = sig_tie_hash(sigs);
    u64::from_be_bytes([
        hash[0], hash[1], hash[2], hash[3], hash[4], hash[5], hash[6], hash[7],
    ])
}

/// Deterministic 32-byte record ID derived from the canonical CBOR payload
/// under `domain` (independent of randomized signature bytes).
pub fn payload_id_hash<T: Serialize>(domain: &[u8], value: &T) -> [u8; 32] {
    let payload = encode_cbor(value).expect("CBOR serialization should not fail");
    let mut hasher = blake3::Hasher::new();
    hasher.update(domain);
    hasher.update(&payload);
    *hasher.finalize().as_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn owner_three_alg_keyset_verifies_both_ordinary_and_slh_governance_sigs() {
        let sk = ForaSigningKey::from_bytes(&[42u8; 32]);
        let owner_vks = sk.verifying_key();
        assert_eq!(owner_vks.keys().len(), 3);
        let id = sk.key_set_id();
        assert_eq!(KeySetId::from_base58(&id.to_base58()).unwrap(), id);
        assert_eq!(id.to_member_id(), sk.member_id());

        // Ordinary update signed with Ed25519 + ML-DSA-65 verifies against 3-alg VKS
        let ordinary_payload = ("section", 1u64);
        let ordinary_sig = sk.sign_cbor(SIGNING_DOMAIN_BOARD, &ordinary_payload);
        verify_cbor_exact(
            SIGNING_DOMAIN_BOARD,
            &ordinary_payload,
            &ordinary_sig,
            &owner_vks,
            REQUIRED_DEFAULT,
        )
        .expect("ordinary hybrid sig verifies");

        // Ordinary sig MUST be rejected where SLH-DSA governance is required
        assert!(verify_cbor_exact(
            SIGNING_DOMAIN_BOARD,
            &ordinary_payload,
            &ordinary_sig,
            &owner_vks,
            REQUIRED_GOVERNANCE,
        )
        .is_err());

        // Governance update signed with Ed25519 + ML-DSA-65 + SLH-DSA verifies
        let gov_payload = ("owner-transfer", 1u64);
        let gov_sig = sk.sign_governance_cbor(SIGNING_DOMAIN_GOVERNANCE, &gov_payload);
        verify_cbor_exact(
            SIGNING_DOMAIN_GOVERNANCE,
            &gov_payload,
            &gov_sig,
            &owner_vks,
            REQUIRED_GOVERNANCE,
        )
        .expect("SLH-DSA governance sig verifies");

        // verify_exact rejects extra unrequested SLH-DSA signature on ordinary check
        assert!(verify_cbor_exact(
            SIGNING_DOMAIN_GOVERNANCE,
            &gov_payload,
            &gov_sig,
            &owner_vks,
            REQUIRED_DEFAULT,
        )
        .is_err());
    }

    #[test]
    fn required_alg_transition_enforces_monotonic_pq() {
        let default = parse_required_sig_algs(DEFAULT_REQUIRED_SIG_ALGS_RAW).unwrap();
        assert_eq!(default, REQUIRED_DEFAULT);

        let upgraded = parse_required_sig_algs(&[
            AlgId::ED25519.0,
            AlgId::ML_DSA_65.0,
            AlgId::SLH_DSA_SHA2_128S.0,
        ])
        .unwrap();
        assert!(validate_required_alg_transition(&default, &upgraded).is_ok());
        assert!(validate_required_alg_transition(&upgraded, &default).is_err());
        assert!(parse_required_sig_algs(&[AlgId::ED25519.0]).is_err());
        // KEM AlgIds must never be accepted in required_sig_algs.
        assert!(parse_required_sig_algs(&[
            AlgId::ED25519.0,
            AlgId::ML_DSA_65.0,
            AlgId::X25519_ML_KEM_768.0,
        ])
        .is_err());
        assert!(parse_required_sig_algs(&[
            AlgId::ED25519.0,
            AlgId::ML_DSA_65.0,
            AlgId::X25519_ML_KEM_1024.0,
        ])
        .is_err());
    }

    #[test]
    fn hybrid_kem_roundtrips_with_deterministic_coins() {
        let alice = ForaSigningKey::from_bytes(&[7u8; 32]);
        let bob = ForaSigningKey::from_bytes(&[8u8; 32]);
        let bob_kem = bob.kem_secret_key();
        let bob_pk = bob_kem.public_key();
        bob_pk.validate().unwrap();

        let coins = derive_kem_coins("fora-test-kem", alice.as_bytes(), bob_pk, b"v0");
        let (ct, sender_key) = encapsulate(bob_pk, &coins, KEM_CONTEXT_BOARD_SECRET).unwrap();
        let receiver_key = bob_kem.decapsulate(&ct, KEM_CONTEXT_BOARD_SECRET).unwrap();
        assert_eq!(&*sender_key, &*receiver_key);
    }
}
