//! Core types and validation for the `plaza-dm` conversation contract.
//!
//! The types and validation here are the contract boundary: state, deltas,
//! membership, invites, sealed keys, messages, read state and generations.
//! Encryption and delegate storage live outside this crate; this layer only
//! verifies hybrid post-quantum signatures, authorization, sizes and monotonic
//! versions.

pub mod delegate;

pub use freenet_crypto::{
    encapsulate, key_set_id, AlgId, KemCiphertext, KemPublicKey, KemSecretKey, SharedKey,
    Signature as TaggedSignature, SignatureSet, SigningKeySet, VerifyingKeySet, ENCAPS_COINS_LEN,
    HYBRID_DEFAULT,
};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_MEMBERS: usize = 2;
pub const MAX_DEVICES_PER_MEMBER: usize = 8;
pub const MAX_INVITES: usize = 8;
pub const MAX_MESSAGES: usize = 120;
pub const MAX_KEYS: usize = 96;
pub const MAX_MESSAGE_BYTES: usize = 8192;
/// XChaCha20-Poly1305 appends a 16-byte authentication tag to the plaintext.
pub const AEAD_TAG_BYTES: usize = 16;
pub const MAX_MESSAGE_CIPHERTEXT_BYTES: usize = MAX_MESSAGE_BYTES + AEAD_TAG_BYTES;
pub const MAX_KEY_CIPHERTEXT_BYTES: usize = 4096;
pub const MAX_STATE_BYTES: usize = 1_048_576;
pub const MAX_NAME_BYTES: usize = 256;
/// Maximum continuation part index for a long DM conversation (`part = 0..=MAX_DM_PARTS`).
pub const MAX_DM_PARTS: u32 = 1024;

/// Domain for deriving a 32-byte DM identity ID via [`freenet_crypto::key_set_id`].
pub const DM_IDENTITY_KEY_DOMAIN: &[u8] = b"fora-v2-dm-identity";
/// Domain for deriving a 32-byte DM device ID via [`freenet_crypto::key_set_id`].
pub const DM_DEVICE_KEY_DOMAIN: &[u8] = b"fora-v2-dm-device";
/// Signing domain for DM records (devices, members, invites, sealed keys, messages, read cursors, generations).
pub const DM_SIGN_DOMAIN: &[u8] = b"fora-v2-dm-sig";
/// Signing domain for DM conversation metadata (`meta_signature`).
pub const DM_META_SIGN_DOMAIN: &[u8] = b"fora-v2-dm-meta";
/// Hybrid KEM combiner context for sealing conversation keys.
pub const DM_KEM_CONTEXT: &[u8] = b"fora-v2-dm-key-kem";
/// Content-hash domain for deriving deterministic [`DmMessageId`]s.
pub const DM_MSG_ID_DOMAIN: &[u8] = b"fora-v2-dm-msg-id";

/// Domain-separated derivation for deterministic continuation part secrets (`part > 0`),
/// bound to both `conversation_id` and `creator` identity so unauthorized observers
/// cannot pre-squat continuation parts `1..=MAX_DM_PARTS`.
pub const DM_PART_SECRET_CONTEXT: &str = "fora-dm-part-secret-v2";

/// Domain prefix signed by an invite's Ed25519 keypair to prove possession of
/// the 32-byte invite token without revealing it on the network.
pub const DM_JOIN_PROOF_DOMAIN: &[u8] = b"fora-dm-join-v1";

pub fn dm_part_secret(conversation_id: &[u8; 32], creator: &DmIdentityId) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(DM_PART_SECRET_CONTEXT);
    hasher.update(conversation_id);
    hasher.update(creator);
    *hasher.finalize().as_bytes()
}

/// Overwrite `buf` with zeros using volatile writes and a compiler fence so
/// secret key material cannot be elided by dead-store elimination.
pub fn wipe_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    std::sync::atomic::compiler_fence(std::sync::atomic::Ordering::SeqCst);
}

pub const CONTENT_TYPE_TEXT: u16 = 1;
pub const CONTENT_TYPE_SYSTEM: u16 = 2;
pub const CONTENT_TYPE_ATTACHMENT: u16 = 3;

pub const KEY_SUITE_X25519_MLKEM768_XCHACHA20: u16 = 1;

/// Domain-separated derivation of the DM identity seed from the profile root seed.
pub const DM_IDENTITY_CONTEXT: &str = "fora-dm-identity-v1";

pub fn derive_identity_seed(profile_seed: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(DM_IDENTITY_CONTEXT, profile_seed)
}

pub fn signing_key_set_from_seed(seed: &[u8; 32]) -> SigningKeySet {
    SigningKeySet::from_seed(seed, HYBRID_DEFAULT).expect("HYBRID_DEFAULT is always supported")
}

pub fn kem_secret_from_seed(seed: &[u8; 32]) -> KemSecretKey {
    KemSecretKey::from_seed(AlgId::X25519_ML_KEM_768, seed)
        .expect("X25519_ML_KEM_768 is always supported")
}

pub type DmIdentityId = [u8; 32];
pub type DmDeviceId = [u8; 32];
pub type DmMessageId = [u8; 32];
pub type DmContractId = [u8; 32];

fn check_hybrid_vks(vks: &VerifyingKeySet) -> Result<(), String> {
    if vks.keys().len() != HYBRID_DEFAULT.len() {
        return Err(format!(
            "verifying key set must contain exactly {} algorithms, got {}",
            HYBRID_DEFAULT.len(),
            vks.keys().len()
        ));
    }
    for &alg in HYBRID_DEFAULT {
        if vks.get(alg).is_none() {
            return Err(format!(
                "verifying key set missing required algorithm {alg}"
            ));
        }
    }
    Ok(())
}

fn sign_value<T: Serialize>(value: &T, signing_key: &SigningKeySet) -> SignatureSet {
    let payload = encode(value).expect("CBOR serialization should not fail");
    signing_key
        .sign(DM_SIGN_DOMAIN, &payload)
        .expect("signing with valid SigningKeySet should not fail")
}

fn verify_value<T: Serialize>(
    value: &T,
    signature: &SignatureSet,
    verifying_keys: &VerifyingKeySet,
) -> Result<(), String> {
    let payload = encode(value)?;
    verifying_keys
        .verify_exact(HYBRID_DEFAULT, DM_SIGN_DOMAIN, &payload, signature)
        .map_err(|error| format!("invalid signature: {error}"))
}

/// Deterministic 32-byte digest of a verified [`SignatureSet`] for CRDT tie-breaking
/// and compact summaries. Never use as a primary record ID.
pub fn sig_digest(signature: &SignatureSet) -> [u8; 32] {
    *blake3::hash(&signature.to_bytes()).as_bytes()
}

/// Canonical CBOR payload covered by the creator's `meta_signature` under
/// [`DM_META_SIGN_DOMAIN`]. Intentionally excludes the derived `state_version`.
pub fn meta_sign_bytes(meta: &DmMetaV1) -> Vec<u8> {
    let payload = (meta.conversation_id, meta.created_at, &meta.name);
    encode(&payload).expect("CBOR serialization should not fail")
}

pub fn sign_meta(meta: &DmMetaV1, creator_identity: &SigningKeySet) -> SignatureSet {
    creator_identity
        .sign(DM_META_SIGN_DOMAIN, &meta_sign_bytes(meta))
        .expect("signing with valid SigningKeySet should not fail")
}

pub fn verify_meta_signature(
    meta: &DmMetaV1,
    signature: &SignatureSet,
    creator_vks: &VerifyingKeySet,
) -> Result<(), String> {
    creator_vks
        .verify_exact(
            HYBRID_DEFAULT,
            DM_META_SIGN_DOMAIN,
            &meta_sign_bytes(meta),
            signature,
        )
        .map_err(|error| format!("invalid meta signature: {error}"))
}

fn member_summary_digest(m: &AuthorizedDmMember) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fora-dm-member-summary-v1\0");
    hasher.update(&sig_digest(&m.signature));
    for dev in &m.member.devices {
        hasher.update(&dev.device.device_id);
        hasher.update(&sig_digest(&dev.signature));
    }
    *hasher.finalize().as_bytes()
}

fn sealed_key_digest(key: &AuthorizedSealedDmKey) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fora-dm-key-digest-v2\0");
    hasher.update(&key.record.conversation_id);
    hasher.update(&key.record.key_version.to_le_bytes());
    hasher.update(&key.record.member);
    hasher.update(&key.record.device);
    hasher.update(&key.record.sealed_at.to_le_bytes());
    hasher.update(&sig_digest(&key.signature));
    *hasher.finalize().as_bytes()
}

fn sealed_key_retention_key(key: &AuthorizedSealedDmKey) -> DmKeyHorizon {
    (
        key.record.key_version,
        key.record.sealed_at,
        key.record.member,
        key.record.device,
    )
}

fn invite_retention_key(invite: &DmInvite, backs_member: bool) -> DmInviteHorizon {
    (
        backs_member,
        invite.used_at.is_some(),
        invite.created_at,
        invite.expires_at,
        invite.invite_id,
        sig_digest(&invite.signature),
    )
}

fn invite_retention_cmp(a: &DmInviteHorizon, b: &DmInviteHorizon) -> Ordering {
    (a.0, a.1, a.2, a.3, a.4, std::cmp::Reverse(a.5)).cmp(&(
        b.0,
        b.1,
        b.2,
        b.3,
        b.4,
        std::cmp::Reverse(b.5),
    ))
}

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    let mut slice = bytes;
    let value = ciborium::de::from_reader(&mut slice)
        .map_err(|error| format!("decode failed: {error}"))?;
    if !slice.is_empty() {
        return Err("trailing bytes after CBOR value".to_string());
    }
    Ok(value)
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

pub fn cbor_encoded_len<T: Serialize>(value: &T) -> usize {
    let mut counter = CountingWriter(0);
    ciborium::ser::into_writer(value, &mut counter).expect("CBOR length measurement");
    counter.0
}

pub fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    ciborium::ser::into_writer(value, &mut bytes)
        .map_err(|error| format!("encode failed: {error}"))?;
    Ok(bytes)
}

pub fn decode_state(bytes: &[u8]) -> Result<DmStateV1, String> {
    decode(bytes)
}

pub fn decode_params(bytes: &[u8]) -> Result<DmParamsV1, String> {
    decode(bytes)
}

pub fn decode_delta(bytes: &[u8]) -> Result<DmStateDeltaV1, String> {
    decode(bytes)
}

pub fn decode_summary(bytes: &[u8]) -> Result<DmStateSummaryV1, String> {
    decode(bytes)
}

pub fn identity_id_from_vks(vks: &VerifyingKeySet) -> DmIdentityId {
    key_set_id(DM_IDENTITY_KEY_DOMAIN, vks).expect("non-empty static domain")
}

pub fn device_id_from_vks(vks: &VerifyingKeySet) -> DmDeviceId {
    key_set_id(DM_DEVICE_KEY_DOMAIN, vks).expect("non-empty static domain")
}

pub fn identity_id(signing_key: &SigningKeySet) -> DmIdentityId {
    identity_id_from_vks(&signing_key.verifying_keys())
}

pub fn device_id(signing_key: &SigningKeySet) -> DmDeviceId {
    device_id_from_vks(&signing_key.verifying_keys())
}

pub fn identity_id_from_seed(identity_seed: &[u8; 32]) -> DmIdentityId {
    identity_id(&signing_key_set_from_seed(identity_seed))
}

/// Derive the 32-byte Ed25519 verifying key stored in [`DmInvite::invite_verifying_key`]
/// from a 32-byte invite token secret.
pub fn invite_verifying_key(token: &[u8; 32]) -> [u8; 32] {
    let sk = ed25519_dalek::SigningKey::from_bytes(token);
    sk.verifying_key().to_bytes()
}

const DM_JOIN_PROOF_MSG_LEN: usize = DM_JOIN_PROOF_DOMAIN.len() + 32 + 32;

/// Canonical message signed by the invite Ed25519 keypair to bind a join proof
/// strictly to `(conversation_id, member_identity)`.
pub fn dm_join_proof_message(
    conversation_id: &[u8; 32],
    member_identity: &DmIdentityId,
) -> [u8; DM_JOIN_PROOF_MSG_LEN] {
    let mut msg = [0u8; DM_JOIN_PROOF_MSG_LEN];
    let d = DM_JOIN_PROOF_DOMAIN.len();
    msg[..d].copy_from_slice(DM_JOIN_PROOF_DOMAIN);
    msg[d..d + 32].copy_from_slice(conversation_id);
    msg[d + 32..].copy_from_slice(member_identity);
    msg
}

/// Sign a 64-byte Ed25519 `join_proof` proving possession of `token` for
/// `(conversation_id, member_identity)` without exposing `token` on the wire.
pub fn sign_dm_join_proof(
    token: &[u8; 32],
    conversation_id: &[u8; 32],
    member_identity: &DmIdentityId,
) -> [u8; 64] {
    use ed25519_dalek::Signer;
    let sk = ed25519_dalek::SigningKey::from_bytes(token);
    let msg = dm_join_proof_message(conversation_id, member_identity);
    sk.sign(&msg).to_bytes()
}

/// Verify a 64-byte Ed25519 `join_proof` against `invite_vk_bytes` for
/// `(conversation_id, member_identity)`.
pub fn verify_dm_join_proof(
    invite_vk_bytes: &[u8; 32],
    conversation_id: &[u8; 32],
    member_identity: &DmIdentityId,
    proof: &[u8; 64],
) -> bool {
    let Ok(vk) = ed25519_dalek::VerifyingKey::from_bytes(invite_vk_bytes) else {
        return false;
    };
    let sig = ed25519_dalek::Signature::from_bytes(proof);
    let msg = dm_join_proof_message(conversation_id, member_identity);
    vk.verify_strict(&msg, &sig).is_ok()
}

mod bytes_vec {
    use serde::{de, Deserializer, Serializer};

    pub fn serialize<S>(value: &[u8], serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_bytes(value)
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Vec<u8>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BytesVecVisitor;
        impl<'de> de::Visitor<'de> for BytesVecVisitor {
            type Value = Vec<u8>;

            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a byte string or sequence of bytes")
            }

            fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                Ok(v.to_vec())
            }

            fn visit_byte_buf<E: de::Error>(self, v: Vec<u8>) -> Result<Self::Value, E> {
                Ok(v)
            }

            fn visit_seq<A: de::SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut out = Vec::with_capacity(seq.size_hint().unwrap_or(0).min(16 * 1024));
                while let Some(b) = seq.next_element::<u8>()? {
                    out.push(b);
                }
                Ok(out)
            }
        }
        deserializer.deserialize_any(BytesVecVisitor)
    }
}

mod opt_bytes_64 {
    use serde::{de, Deserializer, Serialize, Serializer};

    struct Bytes64<'a>(&'a [u8; 64]);

    impl Serialize for Bytes64<'_> {
        fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer,
        {
            serializer.serialize_bytes(self.0)
        }
    }

    pub fn serialize<S>(value: &Option<[u8; 64]>, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match value {
            Some(bytes) => serializer.serialize_some(&Bytes64(bytes)),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D>(deserializer: D) -> Result<Option<[u8; 64]>, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct OptBytes64Visitor;

        impl<'de> de::Visitor<'de> for OptBytes64Visitor {
            type Value = Option<[u8; 64]>;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("an optional 64-byte Ed25519 join proof")
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(None)
            }

            fn visit_some<D2>(self, deserializer: D2) -> Result<Self::Value, D2::Error>
            where
                D2: Deserializer<'de>,
            {
                struct Bytes64Visitor;

                impl<'de> de::Visitor<'de> for Bytes64Visitor {
                    type Value = [u8; 64];

                    fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                        f.write_str("64 bytes")
                    }

                    fn visit_bytes<E: de::Error>(self, v: &[u8]) -> Result<Self::Value, E> {
                        v.try_into().map_err(|_| E::invalid_length(v.len(), &self))
                    }

                    fn visit_seq<A: de::SeqAccess<'de>>(
                        self,
                        mut seq: A,
                    ) -> Result<Self::Value, A::Error> {
                        let mut out = [0u8; 64];
                        for (idx, slot) in out.iter_mut().enumerate() {
                            *slot = seq
                                .next_element()?
                                .ok_or_else(|| de::Error::invalid_length(idx, &self))?;
                        }
                        if seq.next_element::<u8>()?.is_some() {
                            return Err(de::Error::invalid_length(65, &self));
                        }
                        Ok(out)
                    }
                }

                deserializer.deserialize_any(Bytes64Visitor).map(Some)
            }
        }

        deserializer.deserialize_option(OptBytes64Visitor)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmParamsV1 {
    pub protocol_version: u16,
    pub contract_secret: [u8; 32],
    /// Part index of a paginated conversation; 0 for the root conversation contract.
    #[serde(default)]
    pub part: u32,
}

impl DmParamsV1 {
    pub fn root(contract_secret: [u8; 32]) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            contract_secret,
            part: 0,
        }
    }

    /// Deterministic parameters for a continuation message part (`part > 0`),
    /// derivable by both participants from `(state.meta.conversation_id, creator)`.
    pub fn for_part(conversation_id: [u8; 32], creator: DmIdentityId, part: u32) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            contract_secret: dm_part_secret(&conversation_id, &creator),
            part,
        }
    }

    pub fn verify(&self) -> Result<(), String> {
        if self.protocol_version != PROTOCOL_VERSION {
            return Err("unsupported protocol version".to_string());
        }
        if self.part > MAX_DM_PARTS {
            return Err("dm part index out of range".to_string());
        }
        Ok(())
    }
}

impl Default for DmParamsV1 {
    fn default() -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            contract_secret: [0u8; 32],
            part: 0,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum DmRole {
    Creator,
    Member,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmMetaV1 {
    pub conversation_id: [u8; 32],
    pub created_at: i64,
    /// Monotonic state version. Every accepted update increases it.
    pub state_version: u32,
    /// Optional conversation name, already sealed by the client.
    pub name: Option<Vec<u8>>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmDevice {
    pub device_id: DmDeviceId,
    /// Algorithm-tagged hybrid verifying keys bound to `device_id` via `key_set_id`.
    pub verifying_keys: VerifyingKeySet,
    /// Algorithm-tagged hybrid KEM public key (`AlgId::X25519_ML_KEM_768`).
    pub kem_pk: KemPublicKey,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedDmDevice {
    #[serde(default)]
    pub conversation_id: [u8; 32],
    pub device: DmDevice,
    pub signature: SignatureSet,
}

impl AuthorizedDmDevice {
    pub fn new(
        conversation_id: [u8; 32],
        device: DmDevice,
        identity_signing_key: &SigningKeySet,
    ) -> Self {
        let signature = sign_value(&(conversation_id, &device), identity_signing_key);
        Self {
            conversation_id,
            device,
            signature,
        }
    }

    pub fn verify_with_identity(
        &self,
        conversation_id: &[u8; 32],
        identity_vks: &VerifyingKeySet,
    ) -> Result<(), String> {
        if self.conversation_id != *conversation_id {
            return Err("device authorization belongs to another conversation".to_string());
        }
        if let Some(revoked_at) = self.device.revoked_at {
            if revoked_at < self.device.created_at {
                return Err("device revoked_at cannot precede created_at".to_string());
            }
        }
        check_hybrid_vks(&self.device.verifying_keys)?;
        if self.device.device_id != device_id_from_vks(&self.device.verifying_keys) {
            return Err("device id does not match its verifying keys".to_string());
        }
        if self.device.kem_pk.alg() != AlgId::X25519_ML_KEM_768 {
            return Err("unsupported device KEM algorithm".to_string());
        }
        self.device
            .kem_pk
            .validate()
            .map_err(|error| format!("invalid device KEM public key: {error}"))?;
        verify_value(
            &(self.conversation_id, &self.device),
            &self.signature,
            identity_vks,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmMember {
    pub identity: DmIdentityId,
    /// Algorithm-tagged hybrid verifying keys bound to `identity` via `key_set_id`.
    pub verifying_keys: VerifyingKeySet,
    pub version: u32,
    pub role: DmRole,
    pub joined_at: i64,
    pub devices: Vec<AuthorizedDmDevice>,
    pub left_at: Option<i64>,
    #[serde(default)]
    pub conversation_id: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none", with = "opt_bytes_64")]
    pub join_proof: Option<[u8; 64]>,
}

/// Header fields covered by [`AuthorizedDmMember::signature`].
/// `devices` is excluded because each [`AuthorizedDmDevice`] carries its own
/// independent identity signature, enabling symmetric CRDT device-set union
/// across concurrent versions.
#[derive(Serialize)]
struct DmMemberSigningPayload<'a> {
    identity: &'a DmIdentityId,
    verifying_keys: &'a VerifyingKeySet,
    version: u32,
    role: &'a DmRole,
    joined_at: i64,
    left_at: Option<i64>,
    conversation_id: &'a [u8; 32],
    #[serde(skip_serializing_if = "Option::is_none", serialize_with = "opt_bytes_64::serialize")]
    join_proof: Option<[u8; 64]>,
}

impl DmMember {
    fn signing_payload(&self) -> DmMemberSigningPayload<'_> {
        DmMemberSigningPayload {
            identity: &self.identity,
            verifying_keys: &self.verifying_keys,
            version: self.version,
            role: &self.role,
            joined_at: self.joined_at,
            left_at: self.left_at,
            conversation_id: &self.conversation_id,
            join_proof: self.join_proof,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedDmMember {
    pub member: DmMember,
    pub signature: SignatureSet,
}

impl AuthorizedDmMember {
    pub fn new(mut member: DmMember, identity_signing_key: &SigningKeySet) -> Self {
        member.devices.sort_by_key(|d| d.device.device_id);
        let signature = sign_value(&member.signing_payload(), identity_signing_key);
        Self { member, signature }
    }

    pub fn verify(&self) -> Result<(), String> {
        if let Some(left_at) = self.member.left_at {
            if left_at < self.member.joined_at {
                return Err("member left_at cannot precede joined_at".to_string());
            }
        }
        check_hybrid_vks(&self.member.verifying_keys)?;
        if self.member.identity != identity_id_from_vks(&self.member.verifying_keys) {
            return Err("member identity does not match its verifying keys".to_string());
        }
        verify_value(
            &self.member.signing_payload(),
            &self.signature,
            &self.member.verifying_keys,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmMembersV1 {
    pub members: Vec<AuthorizedDmMember>,
}

/// Unsigned invite payload signed by the creator's identity key set.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmInvitePayload {
    pub invite_id: [u8; 32],
    #[serde(default)]
    pub conversation_id: [u8; 32],
    pub created_by: DmIdentityId,
    pub invite_verifying_key: [u8; 32],
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub used_by: Option<DmIdentityId>,
    pub bound_identity: Option<DmIdentityId>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmInvite {
    pub invite_id: [u8; 32],
    #[serde(default)]
    pub conversation_id: [u8; 32],
    pub created_by: DmIdentityId,
    pub invite_verifying_key: [u8; 32],
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub used_by: Option<DmIdentityId>,
    pub bound_identity: Option<DmIdentityId>,
    pub signature: SignatureSet,
}

impl DmInvite {
    pub fn unsigned_payload(&self) -> DmInvitePayload {
        DmInvitePayload {
            invite_id: self.invite_id,
            conversation_id: self.conversation_id,
            created_by: self.created_by,
            invite_verifying_key: self.invite_verifying_key,
            created_at: self.created_at,
            expires_at: self.expires_at,
            used_at: self.used_at,
            used_by: self.used_by,
            bound_identity: self.bound_identity,
        }
    }

    pub fn new(
        invite_id: [u8; 32],
        conversation_id: [u8; 32],
        created_by: &SigningKeySet,
        token: &[u8; 32],
        created_at: i64,
        expires_at: i64,
        bound_identity: Option<DmIdentityId>,
    ) -> Self {
        let payload = DmInvitePayload {
            invite_id,
            conversation_id,
            created_by: identity_id(created_by),
            invite_verifying_key: invite_verifying_key(token),
            created_at,
            expires_at,
            used_at: None,
            used_by: None,
            bound_identity,
        };
        let signature = sign_value(&payload, created_by);
        Self {
            invite_id: payload.invite_id,
            conversation_id: payload.conversation_id,
            created_by: payload.created_by,
            invite_verifying_key: payload.invite_verifying_key,
            created_at: payload.created_at,
            expires_at: payload.expires_at,
            used_at: payload.used_at,
            used_by: payload.used_by,
            bound_identity: payload.bound_identity,
            signature,
        }
    }

    pub fn verify(&self, creator_vks: &VerifyingKeySet) -> Result<(), String> {
        if self.created_by != identity_id_from_vks(creator_vks) {
            return Err("invite creator does not match verifying keys".to_string());
        }
        if self.invite_verifying_key == [0u8; 32] {
            return Err("empty invite verifying key".to_string());
        }
        ed25519_dalek::VerifyingKey::from_bytes(&self.invite_verifying_key)
            .map_err(|_| "invalid invite verifying key".to_string())?;
        if self.expires_at <= self.created_at {
            return Err("invite does not expire after creation".to_string());
        }
        verify_value(&self.unsigned_payload(), &self.signature, creator_vks)
    }

    /// Mark the invite as used and re-sign it with the creator's key. The
    /// first accepted use wins; clients merge older records only while
    /// `used_at` is still empty.
    pub fn mark_used(
        &mut self,
        used_by: DmIdentityId,
        used_at: i64,
        creator_signing_key: &SigningKeySet,
    ) {
        self.used_at = Some(used_at);
        self.used_by = Some(used_by);
        self.signature = sign_value(&self.unsigned_payload(), creator_signing_key);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmInvitesV1 {
    pub invites: Vec<DmInvite>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SealedDmKey {
    #[serde(default)]
    pub conversation_id: [u8; 32],
    pub key_version: u32,
    pub member: DmIdentityId,
    pub device: DmDeviceId,
    pub suite: u16,
    /// Hybrid X25519 + ML-KEM-768 ciphertext from `freenet-crypto`.
    pub kem_ciphertext: KemCiphertext,
    /// XChaCha20-Poly1305 ciphertext of the 32-byte conversation key.
    #[serde(with = "bytes_vec")]
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 24],
    pub sealed_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedSealedDmKey {
    pub record: SealedDmKey,
    pub signer: DmDeviceId,
    pub signature: SignatureSet,
}

impl AuthorizedSealedDmKey {
    pub fn new(record: SealedDmKey, signer: &SigningKeySet) -> Self {
        let signature = sign_value(&record, signer);
        Self {
            record,
            signer: device_id(signer),
            signature,
        }
    }

    pub fn verify(&self, signer_vks: &VerifyingKeySet) -> Result<(), String> {
        if self.signer != device_id_from_vks(signer_vks) {
            return Err("sealed key signer does not match".to_string());
        }
        if self.record.kem_ciphertext.alg() != AlgId::X25519_ML_KEM_768 {
            return Err("unsupported sealed key KEM algorithm".to_string());
        }
        verify_value(&self.record, &self.signature, signer_vks)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmKeysV1 {
    pub keys: Vec<AuthorizedSealedDmKey>,
}

/// Unsigned message payload covered by both the content-hash [`DmMessageId`] and
/// the device's hybrid [`SignatureSet`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmMessagePayload {
    #[serde(default)]
    pub conversation_id: [u8; 32],
    #[serde(default)]
    pub part: u32,
    pub author: DmIdentityId,
    pub device: DmDeviceId,
    pub key_version: u32,
    pub created_at: i64,
    pub content_type: u16,
    #[serde(with = "bytes_vec")]
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 24],
    pub reply_to: Option<DmMessageId>,
    pub declared_len: u32,
}

/// Derive a deterministic 32-byte message ID from canonical CBOR payload bytes.
/// Independent of signature bytes (ML-DSA signatures may be randomized).
pub fn dm_message_id(payload: &DmMessagePayload) -> DmMessageId {
    let cbor = encode(payload).expect("CBOR serialization should not fail");
    let mut hasher = blake3::Hasher::new();
    hasher.update(DM_MSG_ID_DOMAIN);
    hasher.update(&cbor);
    *hasher.finalize().as_bytes()
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmMessage {
    pub id: DmMessageId,
    #[serde(default)]
    pub conversation_id: [u8; 32],
    #[serde(default)]
    pub part: u32,
    pub author: DmIdentityId,
    pub device: DmDeviceId,
    pub key_version: u32,
    pub created_at: i64,
    pub content_type: u16,
    #[serde(with = "bytes_vec")]
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 24],
    pub reply_to: Option<DmMessageId>,
    pub declared_len: u32,
}

impl DmMessage {
    pub fn unsigned_payload(&self) -> DmMessagePayload {
        DmMessagePayload {
            conversation_id: self.conversation_id,
            part: self.part,
            author: self.author,
            device: self.device,
            key_version: self.key_version,
            created_at: self.created_at,
            content_type: self.content_type,
            ciphertext: self.ciphertext.clone(),
            nonce: self.nonce,
            reply_to: self.reply_to,
            declared_len: self.declared_len,
        }
    }

    pub fn expected_id(&self) -> DmMessageId {
        dm_message_id(&self.unsigned_payload())
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedDmMessage {
    pub message: DmMessage,
    pub signature: SignatureSet,
}

impl AuthorizedDmMessage {
    pub fn new(mut message: DmMessage, device_signing_key: &SigningKeySet) -> Self {
        let dev_id = device_id(device_signing_key);
        if message.device != dev_id {
            // Keep the constructor honest even in tests.
            message.device = dev_id;
        }
        let payload = message.unsigned_payload();
        message.id = dm_message_id(&payload);
        let signature = sign_value(&payload, device_signing_key);
        Self { message, signature }
    }

    pub fn verify(&self, device_vks: &VerifyingKeySet) -> Result<(), String> {
        if self.message.device != device_id_from_vks(device_vks) {
            return Err("message device does not match the signing key".to_string());
        }
        let payload = self.message.unsigned_payload();
        if self.message.id != dm_message_id(&payload) {
            return Err("message id does not match its content hash".to_string());
        }
        verify_value(&payload, &self.signature, device_vks)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmMessagesV1 {
    pub messages: Vec<AuthorizedDmMessage>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmReadEntry {
    #[serde(default)]
    pub conversation_id: [u8; 32],
    pub member: DmIdentityId,
    pub device: DmDeviceId,
    pub last_message: DmMessageId,
    pub version: u32,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthorizedDmRead {
    pub entry: DmReadEntry,
    pub signature: SignatureSet,
}

impl AuthorizedDmRead {
    pub fn new(entry: DmReadEntry, device_signing_key: &SigningKeySet) -> Self {
        let signature = sign_value(&entry, device_signing_key);
        Self { entry, signature }
    }

    pub fn verify(&self, device_vks: &VerifyingKeySet) -> Result<(), String> {
        if self.entry.device != device_id_from_vks(device_vks) {
            return Err("read entry device does not match signing key".to_string());
        }
        verify_value(&self.entry, &self.signature, device_vks)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmReadV1 {
    pub entries: Vec<AuthorizedDmRead>,
}

/// Unsigned generation payload signed by a member device under [`DM_SIGN_DOMAIN`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmGenerationPayload {
    #[serde(default)]
    pub conversation_id: [u8; 32],
    pub generation: u32,
    pub previous_contract: Option<DmContractId>,
    pub next_contract: Option<DmContractId>,
    pub closed_at: Option<i64>,
    pub signer: DmDeviceId,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmGenerationV1 {
    #[serde(default)]
    pub conversation_id: [u8; 32],
    pub generation: u32,
    pub previous_contract: Option<DmContractId>,
    pub next_contract: Option<DmContractId>,
    pub closed_at: Option<i64>,
    pub signer: DmDeviceId,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature: Option<SignatureSet>,
}

impl DmGenerationV1 {
    pub fn unsigned_payload(&self) -> DmGenerationPayload {
        DmGenerationPayload {
            conversation_id: self.conversation_id,
            generation: self.generation,
            previous_contract: self.previous_contract,
            next_contract: self.next_contract,
            closed_at: self.closed_at,
            signer: self.signer,
        }
    }

    pub fn new(
        conversation_id: [u8; 32],
        generation: u32,
        previous_contract: Option<DmContractId>,
        next_contract: Option<DmContractId>,
        closed_at: Option<i64>,
        signer: &SigningKeySet,
    ) -> Self {
        let payload = DmGenerationPayload {
            conversation_id,
            generation,
            previous_contract,
            next_contract,
            closed_at,
            signer: device_id(signer),
        };
        let signature = Some(sign_value(&payload, signer));
        Self {
            conversation_id: payload.conversation_id,
            generation: payload.generation,
            previous_contract: payload.previous_contract,
            next_contract: payload.next_contract,
            closed_at: payload.closed_at,
            signer: payload.signer,
            signature,
        }
    }

    pub fn verify(&self, signer_vks: &VerifyingKeySet) -> Result<(), String> {
        let Some(signature) = &self.signature else {
            return Err("missing generation signature".to_string());
        };
        if self.signer != device_id_from_vks(signer_vks) {
            return Err("generation signer does not match".to_string());
        }
        verify_value(&self.unsigned_payload(), signature, signer_vks)
    }
}

/// Canonical CBOR payload covered by a device's `DmGenerationV1::signature`
/// under [`DM_SIGN_DOMAIN`]. Allows clients to sign a generation/part pointer
/// via `DmDelegateRequestMsg::SignDevice` with `domain: DM_SIGN_DOMAIN.to_vec()`.
pub fn generation_sign_bytes(value: &DmGenerationV1) -> Vec<u8> {
    encode(&value.unsigned_payload()).expect("CBOR serialization should not fail")
}

pub type DmKeyHorizon = (u32, i64, DmIdentityId, DmDeviceId);
pub type DmMessageHorizon = (i64, DmMessageId);
/// Minimum retained invite priority `(backs_member, is_used, created_at, expires_at, invite_id, sig_digest)`
/// when `invites` is at `MAX_INVITES` (note: smaller `sig_digest` has higher priority).
pub type DmInviteHorizon = (bool, bool, i64, i64, [u8; 32], [u8; 32]);

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmStateV1 {
    pub meta: DmMetaV1,
    pub members: DmMembersV1,
    pub invites: DmInvitesV1,
    pub keys: DmKeysV1,
    pub messages: DmMessagesV1,
    pub read: DmReadV1,
    pub generation: DmGenerationV1,
    /// Creator identity signature over `meta_sign_bytes(&meta)` under [`DM_META_SIGN_DOMAIN`].
    /// Required when `meta.name.is_some()` and verified whenever present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_signature: Option<SignatureSet>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmStateDeltaV1 {
    pub meta: Option<DmMetaV1>,
    pub members: Option<Vec<AuthorizedDmMember>>,
    pub invites: Option<Vec<DmInvite>>,
    pub keys: Option<Vec<AuthorizedSealedDmKey>>,
    pub messages: Option<Vec<AuthorizedDmMessage>>,
    pub read: Option<Vec<AuthorizedDmRead>>,
    pub generation: Option<DmGenerationV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_signature: Option<SignatureSet>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct DmStateSummaryV1 {
    pub state_version: u32,
    #[serde(default)]
    pub state_hash: [u8; 32],
    #[serde(default)]
    pub meta_present: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_hash: Option<[u8; 32]>,
    #[serde(default)]
    pub meta_signed: bool,
    /// `identity -> (member.version, sig_digest)`
    #[serde(default)]
    pub members: BTreeMap<DmIdentityId, (u32, [u8; 32])>,
    /// `invite_id -> (is_used, sig_digest)`
    #[serde(default)]
    pub invites: BTreeMap<[u8; 32], (bool, [u8; 32])>,
    /// Minimum retained invite priority when `invites` is at cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub invite_horizon: Option<DmInviteHorizon>,
    /// Digests of retained sealed keys.
    #[serde(default)]
    pub key_digests: BTreeSet<[u8; 32]>,
    /// Minimum retained `(key_version, sealed_at, member, device)` when `keys` is at cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_horizon: Option<DmKeyHorizon>,
    /// Retained messages mapped as `message_id -> sig_digest` so identical payloads
    /// with distinct randomized PQ signatures still converge via tie-breaking.
    #[serde(default)]
    pub message_ids: BTreeMap<DmMessageId, [u8; 32]>,
    /// Minimum retained `(created_at, id)` when `messages` is at cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_horizon: Option<DmMessageHorizon>,
    /// `(member, device) -> (version, updated_at, sig_digest)`
    #[serde(default)]
    pub read_cursors: BTreeMap<(DmIdentityId, DmDeviceId), (u32, i64, [u8; 32])>,
    /// Signed generation pointer `(generation, sig_digest)` if non-default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<(u32, [u8; 32])>,
    /// Serialized CBOR byte length of the summarized state (for byte-budget delta filtering).
    #[serde(default)]
    pub state_bytes: usize,
    /// Oldest retained `(created_at, id)` in `messages` when non-empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oldest_message: Option<DmMessageHorizon>,
}

impl DmStateV1 {
    pub fn new(
        conversation_id: [u8; 32],
        identity: &SigningKeySet,
        device: &SigningKeySet,
        kem_pk: KemPublicKey,
        now: i64,
    ) -> Self {
        let identity_vks = identity.verifying_keys();
        let identity_id = identity_id_from_vks(&identity_vks);
        let device_vks = device.verifying_keys();
        let device_id = device_id_from_vks(&device_vks);
        let device = DmDevice {
            device_id,
            verifying_keys: device_vks,
            kem_pk,
            created_at: now,
            revoked_at: None,
        };
        let member = DmMember {
            identity: identity_id,
            verifying_keys: identity_vks,
            version: 0,
            role: DmRole::Creator,
            joined_at: now,
            devices: vec![AuthorizedDmDevice::new(conversation_id, device, identity)],
            left_at: None,
            conversation_id,
            join_proof: None,
        };
        let meta = DmMetaV1 {
            conversation_id,
            created_at: now,
            state_version: 1,
            name: None,
        };
        let meta_signature = Some(sign_meta(&meta, identity));
        Self {
            meta,
            members: DmMembersV1 {
                members: vec![AuthorizedDmMember::new(member, identity)],
            },
            invites: DmInvitesV1::default(),
            keys: DmKeysV1::default(),
            messages: DmMessagesV1::default(),
            read: DmReadV1::default(),
            generation: DmGenerationV1::default(),
            meta_signature,
        }
    }

    pub fn meta_sign_bytes(&self) -> Vec<u8> {
        meta_sign_bytes(&self.meta)
    }

    pub fn set_signed_name(
        &mut self,
        name: Option<Vec<u8>>,
        creator_identity: &SigningKeySet,
    ) -> Result<(), String> {
        if let Some(ref bytes) = name {
            if bytes.len() > MAX_NAME_BYTES {
                return Err("conversation name is too large".to_string());
            }
        }
        self.meta.name = name;
        self.meta_signature = Some(sign_meta(&self.meta, creator_identity));
        Ok(())
    }

    pub fn member(&self, identity: &DmIdentityId) -> Option<&DmMember> {
        self.members
            .members
            .iter()
            .find(|member| &member.member.identity == identity)
            .map(|member| &member.member)
    }

    /// Return the conversation creator's `DmIdentityId`, if initialized.
    pub fn creator_identity(&self) -> Option<DmIdentityId> {
        self.members
            .members
            .iter()
            .find(|m| matches!(m.member.role, DmRole::Creator))
            .map(|m| m.member.identity)
    }

    pub fn device(&self, member: &DmIdentityId, device: &DmDeviceId) -> Option<&DmDevice> {
        self.member(member)?
            .devices
            .iter()
            .find(|authorized| &authorized.device.device_id == device)
            .map(|authorized| &authorized.device)
    }

    pub fn device_any(&self, device: &DmDeviceId) -> Option<&DmDevice> {
        for authorized in &self.members.members {
            if let Some(dev) = authorized
                .member
                .devices
                .iter()
                .find(|candidate| &candidate.device.device_id == device)
            {
                return Some(&dev.device);
            }
        }
        None
    }

    pub fn device_vks(
        &self,
        member: &DmIdentityId,
        device: &DmDeviceId,
        at: i64,
    ) -> Result<&VerifyingKeySet, String> {
        let member = self
            .member(member)
            .ok_or_else(|| "member not found".to_string())?;
        if member.left_at.is_some_and(|left| left <= at) {
            return Err("member had already left".to_string());
        }
        let device = member
            .devices
            .iter()
            .find(|authorized| &authorized.device.device_id == device)
            .ok_or_else(|| "device not found".to_string())?;
        if device.device.created_at > at {
            return Err("device did not exist yet".to_string());
        }
        if device
            .device
            .revoked_at
            .is_some_and(|revoked| revoked <= at)
        {
            return Err("device was already revoked".to_string());
        }
        Ok(&device.device.verifying_keys)
    }

    /// Any member's device can sign a key-sealing record or a generation
    /// pointer. Find the owning member first, then apply the same time rules.
    pub fn device_vks_any(
        &self,
        device: &DmDeviceId,
        at: i64,
    ) -> Result<&VerifyingKeySet, String> {
        for authorized in &self.members.members {
            if authorized
                .member
                .devices
                .iter()
                .any(|candidate| &candidate.device.device_id == device)
            {
                return self.device_vks(&authorized.member.identity, device, at);
            }
        }
        Err("device not found".to_string())
    }

    fn device_vks_ignoring_revocation(
        &self,
        member: &DmIdentityId,
        device: &DmDeviceId,
        at: i64,
    ) -> Option<&VerifyingKeySet> {
        let member = self.member(member)?;
        let device = member
            .devices
            .iter()
            .find(|authorized| &authorized.device.device_id == device)?;
        if device.device.created_at > at {
            return None;
        }
        Some(&device.device.verifying_keys)
    }

    fn device_vks_any_ignoring_revocation(
        &self,
        device: &DmDeviceId,
        at: Option<i64>,
    ) -> Option<&VerifyingKeySet> {
        for authorized in &self.members.members {
            if let Some(dev) = authorized
                .member
                .devices
                .iter()
                .find(|candidate| &candidate.device.device_id == device)
            {
                if at.is_some_and(|t| dev.device.created_at > t) {
                    return None;
                }
                return Some(&dev.device.verifying_keys);
            }
        }
        None
    }

    fn device_vks_for_generation(
        &self,
        device: &DmDeviceId,
        closed_at: Option<i64>,
    ) -> Result<&VerifyingKeySet, String> {
        if let Some(at) = closed_at {
            return self.device_vks_any(device, at);
        }
        for authorized in &self.members.members {
            if let Some(dev) = authorized
                .member
                .devices
                .iter()
                .find(|candidate| &candidate.device.device_id == device)
            {
                if authorized.member.left_at.is_some() {
                    return Err("member has already left".to_string());
                }
                if dev.device.revoked_at.is_some() {
                    return Err("device was already revoked".to_string());
                }
                return Ok(&dev.device.verifying_keys);
            }
        }
        Err("device not found".to_string())
    }

    fn derived_state_version(&self) -> u32 {
        let member_versions: u64 = self
            .members
            .members
            .iter()
            .map(|m| m.member.version as u64)
            .sum();
        let extra_members = self.members.members.len().saturating_sub(1) as u64;
        let invites = self.invites.invites.len() as u64;
        let used_invites = self
            .invites
            .invites
            .iter()
            .filter(|i| i.used_at.is_some())
            .count() as u64;
        let keys = self.keys.keys.len() as u64;
        let messages = self.messages.messages.len() as u64;
        let read_versions: u64 = self
            .read
            .entries
            .iter()
            .map(|r| r.entry.version as u64)
            .sum();
        let generation = self.generation.generation as u64;
        let total = 1u64
            .saturating_add(member_versions)
            .saturating_add(extra_members)
            .saturating_add(invites)
            .saturating_add(used_invites)
            .saturating_add(keys)
            .saturating_add(messages)
            .saturating_add(read_versions)
            .saturating_add(generation);
        total.min((u32::MAX - 1) as u64) as u32
    }

    /// Highest active conversation part tracked in `part == 0`'s signed generation pointer.
    pub fn active_part(&self) -> u32 {
        self.generation.generation.min(MAX_DM_PARTS)
    }

    /// True when this part is full (reached `MAX_MESSAGES` or 85% of `MAX_STATE_BYTES`)
    /// and new messages should rotate into `part + 1`.
    pub fn needs_next_part(&self) -> bool {
        if self.messages.messages.len() >= MAX_MESSAGES {
            return true;
        }
        encode(self)
            .map(|bytes| bytes.len() >= (MAX_STATE_BYTES * 85) / 100)
            .unwrap_or(false)
    }

    /// Build the initial self-verifying state for a continuation message part (`part > 0`)
    /// from the root conversation state (`part == 0`).
    ///
    /// Keeps `meta`, `meta_signature`, `members`, and only the invites required to verify
    /// non-creator members (`verify_member_invites`), while leaving `keys`, `messages`,
    /// `read`, and `generation` empty.
    pub fn new_continuation_part(&self) -> Self {
        let non_creator_members: Vec<&DmMember> = self
            .members
            .members
            .iter()
            .map(|m| &m.member)
            .filter(|m| !matches!(m.role, DmRole::Creator))
            .collect();
        let needed_invites: Vec<DmInvite> = self
            .invites
            .invites
            .iter()
            .filter(|invite| {
                non_creator_members.iter().any(|member| {
                    invite.used_by == Some(member.identity)
                        || member.join_proof.is_some_and(|proof| {
                            verify_dm_join_proof(
                                &invite.invite_verifying_key,
                                &self.meta.conversation_id,
                                &member.identity,
                                &proof,
                            )
                        })
                })
            })
            .cloned()
            .collect();
        let mut part_state = Self {
            meta: self.meta.clone(),
            members: self.members.clone(),
            invites: DmInvitesV1 {
                invites: needed_invites,
            },
            keys: DmKeysV1::default(),
            messages: DmMessagesV1::default(),
            read: DmReadV1::default(),
            generation: DmGenerationV1::default(),
            meta_signature: self.meta_signature.clone(),
        };
        part_state.meta.state_version = part_state.derived_state_version();
        part_state
    }

    pub fn verify(&self, params: &DmParamsV1) -> Result<(), String> {
        params.verify()?;
        if self.meta.state_version == u32::MAX {
            return Err("state version exhausted".to_string());
        }
        if let Some(name) = &self.meta.name {
            if name.len() > MAX_NAME_BYTES {
                return Err("conversation name is too large".to_string());
            }
        }
        self.verify_members()?;
        self.verify_meta()?;
        if params.part > 0 {
            let creator_id = self
                .creator_identity()
                .ok_or_else(|| "conversation has no creator".to_string())?;
            if params.contract_secret != dm_part_secret(&self.meta.conversation_id, &creator_id) {
                return Err(
                    "continuation part contract_secret does not match (conversation_id, creator)"
                        .to_string(),
                );
            }
            if !self.keys.keys.is_empty() {
                return Err("continuation part must not store sealed keys".to_string());
            }
            if !self.read.entries.is_empty() {
                return Err("continuation part must not store read cursors".to_string());
            }
        }
        self.verify_invites()?;
        self.verify_member_invites()?;
        self.verify_keys()?;
        self.verify_messages(params)?;
        self.verify_read()?;
        self.verify_generation()?;
        if self.generation.generation > MAX_DM_PARTS {
            return Err("generation exceeds MAX_DM_PARTS".to_string());
        }
        if self.meta.state_version != self.derived_state_version() {
            return Err("state version does not match derived version".to_string());
        }
        if cbor_encoded_len(self) > MAX_STATE_BYTES {
            return Err(format!("dm state exceeds {MAX_STATE_BYTES} bytes"));
        }
        Ok(())
    }

    fn verify_meta(&self) -> Result<(), String> {
        let creator = self
            .members
            .members
            .iter()
            .find(|m| matches!(m.member.role, DmRole::Creator))
            .ok_or_else(|| "conversation has no creator".to_string())?;
        if self.meta.conversation_id != creator.member.conversation_id {
            return Err("meta conversation_id does not match signed creator".to_string());
        }
        if self.meta.created_at != creator.member.joined_at {
            return Err("meta created_at does not match signed creator".to_string());
        }
        if self.meta.name.is_some() && self.meta_signature.is_none() {
            return Err("conversation name requires creator meta signature".to_string());
        }
        if let Some(sig) = &self.meta_signature {
            verify_meta_signature(&self.meta, sig, &creator.member.verifying_keys)?;
        }
        Ok(())
    }

    fn verify_members(&self) -> Result<(), String> {
        if self.members.members.is_empty() {
            return Err("conversation has no members".to_string());
        }
        if self.members.members.len() > MAX_MEMBERS {
            return Err("too many members".to_string());
        }
        let mut identities = HashSet::new();
        let mut devices = HashSet::new();
        let mut creators = 0usize;
        for (idx, authorized) in self.members.members.iter().enumerate() {
            authorized.verify()?;
            let member = &authorized.member;
            if member.conversation_id != self.meta.conversation_id {
                return Err("member belongs to another conversation".to_string());
            }
            if !identities.insert(member.identity) {
                return Err("duplicate member identity".to_string());
            }
            if idx > 0 && self.members.members[idx - 1].member.identity >= member.identity {
                return Err("members are not in canonical order".to_string());
            }
            if matches!(member.role, DmRole::Creator) {
                creators += 1;
            }
            if member.devices.len() > MAX_DEVICES_PER_MEMBER {
                return Err("too many devices for a member".to_string());
            }
            for (d_idx, device) in member.devices.iter().enumerate() {
                if !devices.insert(device.device.device_id) {
                    return Err("duplicate device id".to_string());
                }
                if d_idx > 0
                    && member.devices[d_idx - 1].device.device_id >= device.device.device_id
                {
                    return Err("member devices are not in canonical order".to_string());
                }
                device.verify_with_identity(
                    &self.meta.conversation_id,
                    &member.verifying_keys,
                )?;
            }
        }
        if creators != 1 {
            return Err("conversation must have exactly one creator".to_string());
        }
        Ok(())
    }

    fn verify_invites(&self) -> Result<(), String> {
        if self.invites.invites.len() > MAX_INVITES {
            return Err("too many invites".to_string());
        }
        let mut ids = HashSet::new();
        for (idx, invite) in self.invites.invites.iter().enumerate() {
            if !ids.insert(invite.invite_id) {
                return Err("duplicate invite id".to_string());
            }
            if idx > 0 && self.invites.invites[idx - 1].invite_id >= invite.invite_id {
                return Err("invites are not in canonical order".to_string());
            }
            let creator = self
                .member(&invite.created_by)
                .ok_or_else(|| "invite creator is not a member".to_string())?;
            if !matches!(creator.role, DmRole::Creator) {
                return Err("only the conversation creator can issue invites".to_string());
            }
            if invite.conversation_id != self.meta.conversation_id {
                return Err("invite belongs to another conversation".to_string());
            }
            invite.verify(&creator.verifying_keys)?;
            if invite.used_at.is_some() != invite.used_by.is_some() {
                return Err("used invite must specify both used_at and used_by".to_string());
            }
            if let Some(used_at) = invite.used_at {
                if used_at < invite.created_at || used_at > invite.expires_at {
                    return Err("invite use timestamp is outside its validity window".to_string());
                }
            }
            if let Some(used_by) = invite.used_by {
                if self.member(&used_by).is_none() {
                    return Err("invite was used by a non-member".to_string());
                }
                if let Some(bound) = invite.bound_identity {
                    if bound != used_by {
                        return Err("invite was used by a non-bound identity".to_string());
                    }
                }
            }
        }
        Ok(())
    }

    /// Every non-creator member must be backed by a valid, unexpired invite
    /// (either marked used by the creator or matched via the member's signed
    /// Ed25519 `join_proof`).
    fn verify_member_invites(&self) -> Result<(), String> {
        let creator_id = self
            .creator_identity()
            .ok_or_else(|| "conversation has no creator".to_string())?;
        for authorized in &self.members.members {
            let member = &authorized.member;
            if matches!(member.role, DmRole::Creator) {
                continue;
            }
            let has_valid_invite = self.invites.invites.iter().any(|invite| {
                invite.created_by == creator_id
                    && invite.conversation_id == self.meta.conversation_id
                    && invite.created_at <= member.joined_at
                    && member.joined_at <= invite.expires_at
                    && invite
                        .bound_identity
                        .is_none_or(|bound| bound == member.identity)
                    && invite
                        .used_by
                        .is_none_or(|used_by| used_by == member.identity)
                    && (invite.used_by == Some(member.identity)
                        || member.join_proof.is_some_and(|proof| {
                            verify_dm_join_proof(
                                &invite.invite_verifying_key,
                                &self.meta.conversation_id,
                                &member.identity,
                                &proof,
                            )
                        }))
            });
            if !has_valid_invite {
                return Err("member join requires a valid unexpired invite".to_string());
            }
        }
        Ok(())
    }

    fn verify_keys(&self) -> Result<(), String> {
        if self.keys.keys.len() > MAX_KEYS {
            return Err("too many sealed keys".to_string());
        }
        let mut seen = HashSet::new();
        for (idx, authorized) in self.keys.keys.iter().enumerate() {
            let record = &authorized.record;
            if record.conversation_id != self.meta.conversation_id {
                return Err("sealed key belongs to another conversation".to_string());
            }
            if record.suite != KEY_SUITE_X25519_MLKEM768_XCHACHA20 {
                return Err("unsupported key suite".to_string());
            }
            if record.ciphertext.len() > MAX_KEY_CIPHERTEXT_BYTES {
                return Err("sealed key is too large".to_string());
            }
            if record.kem_ciphertext.alg() != AlgId::X25519_ML_KEM_768 {
                return Err("unsupported sealed key KEM algorithm".to_string());
            }
            let signer_vks = self.device_vks_any(&authorized.signer, record.sealed_at)?;
            authorized.verify(signer_vks)?;
            if self.device(&record.member, &record.device).is_none() {
                return Err("sealed key targets a missing device".to_string());
            }
            let key_id = (record.key_version, record.member, record.device);
            if !seen.insert(key_id) {
                return Err("duplicate sealed key".to_string());
            }
            if idx > 0 {
                let prev = &self.keys.keys[idx - 1].record;
                let prev_id = (prev.key_version, prev.member, prev.device);
                if prev_id >= key_id {
                    return Err("sealed keys are not in canonical order".to_string());
                }
            }
        }
        Ok(())
    }

    fn verify_messages(&self, params: &DmParamsV1) -> Result<(), String> {
        if self.messages.messages.len() > MAX_MESSAGES {
            return Err("message cap reached".to_string());
        }
        let ids: HashSet<_> = self
            .messages
            .messages
            .iter()
            .map(|message| message.message.id)
            .collect();
        if ids.len() != self.messages.messages.len() {
            return Err("duplicate message id".to_string());
        }
        for (idx, authorized) in self.messages.messages.iter().enumerate() {
            let message = &authorized.message;
            if message.conversation_id != self.meta.conversation_id {
                return Err("message belongs to another conversation".to_string());
            }
            if message.part != params.part {
                return Err("message belongs to another conversation part".to_string());
            }
            if message.declared_len as usize > MAX_MESSAGE_BYTES
                || message.ciphertext.len() > MAX_MESSAGE_CIPHERTEXT_BYTES
            {
                return Err("message is too large".to_string());
            }
            if !(CONTENT_TYPE_TEXT..=CONTENT_TYPE_ATTACHMENT).contains(&message.content_type) {
                return Err("unsupported message content type".to_string());
            }
            if let Some(reply) = message.reply_to {
                if reply == message.id {
                    return Err("message cannot reply to itself".to_string());
                }
            }
            if idx > 0 {
                let prev = &self.messages.messages[idx - 1].message;
                if (prev.created_at, prev.id) >= (message.created_at, message.id) {
                    return Err("messages are not in canonical order".to_string());
                }
            }
            let vks = self.device_vks(&message.author, &message.device, message.created_at)?;
            authorized.verify(vks)?;
        }
        Ok(())
    }

    fn verify_read(&self) -> Result<(), String> {
        if self.read.entries.len() > MAX_MEMBERS * MAX_DEVICES_PER_MEMBER {
            return Err("too many read entries".to_string());
        }
        let mut seen = HashSet::new();
        for (idx, authorized) in self.read.entries.iter().enumerate() {
            let entry = &authorized.entry;
            if entry.conversation_id != self.meta.conversation_id {
                return Err("read entry belongs to another conversation".to_string());
            }
            let key = (entry.member, entry.device);
            if !seen.insert(key) {
                return Err("duplicate read entry".to_string());
            }
            if idx > 0 {
                let prev = &self.read.entries[idx - 1].entry;
                if (prev.member, prev.device) >= key {
                    return Err("read entries are not in canonical order".to_string());
                }
            }
            let vks = self.device_vks(&entry.member, &entry.device, entry.updated_at)?;
            authorized.verify(vks)?;
        }
        Ok(())
    }

    fn verify_generation(&self) -> Result<(), String> {
        let generation = &self.generation;
        if generation == &DmGenerationV1::default() {
            return Ok(());
        }
        if generation.conversation_id != self.meta.conversation_id {
            return Err("generation belongs to another conversation".to_string());
        }
        let vks = self.device_vks_for_generation(&generation.signer, generation.closed_at)?;
        generation.verify(vks)
    }

    pub fn meta_digest(&self) -> [u8; 32] {
        let payload = (
            self.meta.conversation_id,
            self.meta.created_at,
            &self.meta.name,
            self.meta_signature.as_ref().map(sig_digest),
        );
        let bytes = encode(&payload).unwrap_or_default();
        *blake3::hash(&bytes).as_bytes()
    }

    pub fn content_hash(&self) -> [u8; 32] {
        let payload = (
            self.meta_digest(),
            &self.members,
            &self.invites,
            &self.keys,
            &self.messages,
            &self.read,
            &self.generation,
        );
        let bytes = encode(&payload).unwrap_or_default();
        *blake3::hash(&bytes).as_bytes()
    }

    fn invite_backs_non_creator(&self, invite: &DmInvite) -> bool {
        self.members
            .members
            .iter()
            .filter(|am| !matches!(am.member.role, DmRole::Creator))
            .any(|am| {
                invite.used_by == Some(am.member.identity)
                    || am.member.join_proof.is_some_and(|proof| {
                        verify_dm_join_proof(
                            &invite.invite_verifying_key,
                            &self.meta.conversation_id,
                            &am.member.identity,
                            &proof,
                        )
                    })
            })
    }

    pub fn summarize(&self) -> DmStateSummaryV1 {
        let initialized = !self.members.members.is_empty() || self.meta.state_version > 0;
        let members = self
            .members
            .members
            .iter()
            .map(|m| (m.member.identity, (m.member.version, member_summary_digest(m))))
            .collect();
        let invites = self
            .invites
            .invites
            .iter()
            .map(|i| (i.invite_id, (i.used_at.is_some(), sig_digest(&i.signature))))
            .collect();
        let invite_horizon = if self.invites.invites.len() >= MAX_INVITES {
            self.invites
                .invites
                .iter()
                .map(|i| invite_retention_key(i, self.invite_backs_non_creator(i)))
                .min_by(invite_retention_cmp)
        } else {
            None
        };
        let key_digests = self.keys.keys.iter().map(sealed_key_digest).collect();
        let key_horizon = if self.keys.keys.len() >= MAX_KEYS {
            self.keys.keys.iter().map(sealed_key_retention_key).min()
        } else {
            None
        };
        let message_ids = self
            .messages
            .messages
            .iter()
            .map(|m| (m.message.id, sig_digest(&m.signature)))
            .collect();
        let message_horizon = if self.messages.messages.len() >= MAX_MESSAGES {
            self.messages
                .messages
                .iter()
                .map(|m| (m.message.created_at, m.message.id))
                .min()
        } else {
            None
        };
        let read_cursors = self
            .read
            .entries
            .iter()
            .map(|r| {
                (
                    (r.entry.member, r.entry.device),
                    (r.entry.version, r.entry.updated_at, sig_digest(&r.signature)),
                )
            })
            .collect();
        let generation = if self.generation != DmGenerationV1::default() {
            self.generation
                .signature
                .as_ref()
                .map(|sig| (self.generation.generation, sig_digest(sig)))
        } else {
            None
        };
        let oldest_message = self
            .messages
            .messages
            .first()
            .map(|m| (m.message.created_at, m.message.id));
        let state_bytes = cbor_encoded_len(self);
        DmStateSummaryV1 {
            state_version: self.meta.state_version,
            state_hash: self.content_hash(),
            meta_present: initialized,
            meta_hash: initialized.then(|| self.meta_digest()),
            meta_signed: self.meta_signature.is_some(),
            members,
            invites,
            invite_horizon,
            key_digests,
            key_horizon,
            message_ids,
            message_horizon,
            read_cursors,
            generation,
            state_bytes,
            oldest_message,
        }
    }

    pub fn full_delta(&self, state_version: u32) -> DmStateDeltaV1 {
        DmStateDeltaV1 {
            meta: Some(DmMetaV1 {
                state_version,
                ..self.meta.clone()
            }),
            members: Some(self.members.members.clone()),
            invites: Some(self.invites.invites.clone()),
            keys: Some(self.keys.keys.clone()),
            messages: Some(self.messages.messages.clone()),
            read: Some(self.read.entries.clone()),
            generation: Some(self.generation.clone()),
            meta_signature: self.meta_signature.clone(),
        }
    }

    pub fn delta(&self, summary: &DmStateSummaryV1) -> Option<DmStateDeltaV1> {
        let current_hash = self.content_hash();
        if summary.state_hash != [0u8; 32] && summary.state_hash == current_hash {
            return None;
        }
        let is_self_initialized = !self.members.members.is_empty() || self.meta.state_version > 0;
        if !is_self_initialized {
            return None;
        }

        let my_meta_digest = self.meta_digest();
        let need_meta = !summary.meta_present
            || (self.meta_signature.is_some()
                && (!summary.meta_signed || summary.meta_hash != Some(my_meta_digest)));

        let missing_members: Vec<AuthorizedDmMember> = self
            .members
            .members
            .iter()
            .filter(|m| {
                let my_digest = member_summary_digest(m);
                match summary.members.get(&m.member.identity) {
                    None => true,
                    Some(&(peer_ver, peer_digest)) => {
                        m.member.version > peer_ver || my_digest != peer_digest
                    }
                }
            })
            .cloned()
            .collect();

        let missing_invites: Vec<DmInvite> = self
            .invites
            .invites
            .iter()
            .filter(|i| {
                let my_used = i.used_at.is_some();
                let my_sig = sig_digest(&i.signature);
                match summary.invites.get(&i.invite_id) {
                    None => {
                        if let Some(ref horizon) = summary.invite_horizon {
                            let my_key =
                                invite_retention_key(i, self.invite_backs_non_creator(i));
                            if invite_retention_cmp(&my_key, horizon) == Ordering::Less {
                                return false;
                            }
                        }
                        true
                    }
                    Some(&(peer_used, peer_sig)) => {
                        if peer_used && !my_used {
                            false
                        } else {
                            my_used != peer_used || my_sig != peer_sig
                        }
                    }
                }
            })
            .cloned()
            .collect();

        let missing_keys: Vec<AuthorizedSealedDmKey> = self
            .keys
            .keys
            .iter()
            .filter(|k| {
                if summary.key_digests.contains(&sealed_key_digest(k)) {
                    return false;
                }
                if let Some(horizon) = summary.key_horizon {
                    if sealed_key_retention_key(k) < horizon {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        let missing_messages: Vec<AuthorizedDmMessage> = self
            .messages
            .messages
            .iter()
            .filter(|m| match summary.message_ids.get(&m.message.id) {
                Some(&peer_sig) => sig_digest(&m.signature) < peer_sig,
                None => {
                    if let Some(horizon) = summary.message_horizon {
                        if (m.message.created_at, m.message.id) < horizon {
                            return false;
                        }
                    }
                    if summary.state_bytes > 0
                        && summary
                            .oldest_message
                            .is_some_and(|oldest| (m.message.created_at, m.message.id) < oldest)
                    {
                        let extra_bytes = cbor_encoded_len(m);
                        if summary.state_bytes.saturating_add(extra_bytes) > MAX_STATE_BYTES {
                            return false;
                        }
                    }
                    true
                }
            })
            .cloned()
            .collect();

        let missing_read: Vec<AuthorizedDmRead> = self
            .read
            .entries
            .iter()
            .filter(|r| {
                let my_sig = sig_digest(&r.signature);
                match summary.read_cursors.get(&(r.entry.member, r.entry.device)) {
                    None => true,
                    Some(&(peer_ver, peer_ts, peer_sig)) => {
                        r.entry.version > peer_ver
                            || (r.entry.version == peer_ver
                                && (r.entry.updated_at > peer_ts
                                    || (r.entry.updated_at == peer_ts && my_sig != peer_sig)))
                    }
                }
            })
            .cloned()
            .collect();

        let missing_generation = if self.generation != DmGenerationV1::default() {
            if let Some(sig) = &self.generation.signature {
                let my_sig = sig_digest(sig);
                match summary.generation {
                    None => Some(self.generation.clone()),
                    Some((peer_gen, peer_sig)) => {
                        if self.generation.generation > peer_gen
                            || (self.generation.generation == peer_gen && my_sig != peer_sig)
                        {
                            Some(self.generation.clone())
                        } else {
                            None
                        }
                    }
                }
            } else {
                None
            }
        } else {
            None
        };

        let delta = DmStateDeltaV1 {
            meta: need_meta.then(|| self.meta.clone()),
            members: (!missing_members.is_empty()).then_some(missing_members),
            invites: (!missing_invites.is_empty()).then_some(missing_invites),
            keys: (!missing_keys.is_empty()).then_some(missing_keys),
            messages: (!missing_messages.is_empty()).then_some(missing_messages),
            read: (!missing_read.is_empty()).then_some(missing_read),
            generation: missing_generation,
            meta_signature: if need_meta {
                self.meta_signature.clone()
            } else {
                None
            },
        };

        if delta.meta.is_none()
            && delta.members.is_none()
            && delta.invites.is_none()
            && delta.keys.is_none()
            && delta.messages.is_none()
            && delta.read.is_none()
            && delta.generation.is_none()
            && delta.meta_signature.is_none()
        {
            None
        } else {
            Some(delta)
        }
    }

    fn compact_to_byte_budget(&mut self) {
        while cbor_encoded_len(self) > MAX_STATE_BYTES && self.messages.messages.len() > 1 {
            self.messages.messages.remove(0);
        }
    }

    fn prune_revoked_records(&mut self) {
        let valid_keys: Vec<AuthorizedSealedDmKey> = self
            .keys
            .keys
            .iter()
            .filter(|k| self.device_vks_any(&k.signer, k.record.sealed_at).is_ok())
            .cloned()
            .collect();
        self.keys.keys = valid_keys;

        let valid_messages: Vec<AuthorizedDmMessage> = self
            .messages
            .messages
            .iter()
            .filter(|m| {
                self.device_vks(&m.message.author, &m.message.device, m.message.created_at)
                    .is_ok()
            })
            .cloned()
            .collect();
        self.messages.messages = valid_messages;

        let valid_reads: Vec<AuthorizedDmRead> = self
            .read
            .entries
            .iter()
            .filter(|r| {
                self.device_vks(&r.entry.member, &r.entry.device, r.entry.updated_at)
                    .is_ok()
            })
            .cloned()
            .collect();
        self.read.entries = valid_reads;

        if self.generation != DmGenerationV1::default()
            && self
                .device_vks_for_generation(&self.generation.signer, self.generation.closed_at)
                .is_err()
        {
            self.generation = DmGenerationV1::default();
        }
    }

    /// Cheap structural post-merge checks without re-verifying already-verified
    /// existing PQ signatures.
    fn verify_structural_after_merge(
        &self,
        params: &DmParamsV1,
        verify_meta_sig: bool,
        check_member_invites: bool,
    ) -> Result<(), String> {
        params.verify()?;
        if self.meta.state_version == u32::MAX {
            return Err("state version exhausted".to_string());
        }
        if let Some(name) = &self.meta.name {
            if name.len() > MAX_NAME_BYTES {
                return Err("conversation name is too large".to_string());
            }
        }
        if self.members.members.is_empty() {
            return Err("conversation has no members".to_string());
        }
        if self.members.members.len() > MAX_MEMBERS {
            return Err("too many members".to_string());
        }
        let mut all_devices = HashSet::new();
        let mut creators = 0usize;
        for authorized in &self.members.members {
            let member = &authorized.member;
            if member.conversation_id != self.meta.conversation_id {
                return Err("member belongs to another conversation".to_string());
            }
            if matches!(member.role, DmRole::Creator) {
                creators += 1;
            }
            if member.devices.len() > MAX_DEVICES_PER_MEMBER {
                return Err("too many devices for a member".to_string());
            }
            for dev in &member.devices {
                if !all_devices.insert(dev.device.device_id) {
                    return Err("duplicate device id".to_string());
                }
            }
        }
        if creators != 1 {
            return Err("conversation must have exactly one creator".to_string());
        }
        if verify_meta_sig {
            self.verify_meta()?;
        } else {
            let creator = self
                .members
                .members
                .iter()
                .find(|m| matches!(m.member.role, DmRole::Creator))
                .ok_or_else(|| "conversation has no creator".to_string())?;
            if self.meta.conversation_id != creator.member.conversation_id {
                return Err("meta conversation_id does not match signed creator".to_string());
            }
            if self.meta.created_at != creator.member.joined_at {
                return Err("meta created_at does not match signed creator".to_string());
            }
            if self.meta.name.is_some() && self.meta_signature.is_none() {
                return Err("conversation name requires creator meta signature".to_string());
            }
        }
        if params.part > 0 {
            let creator_id = self
                .creator_identity()
                .ok_or_else(|| "conversation has no creator".to_string())?;
            if params.contract_secret != dm_part_secret(&self.meta.conversation_id, &creator_id) {
                return Err(
                    "continuation part contract_secret does not match (conversation_id, creator)"
                        .to_string(),
                );
            }
            if !self.keys.keys.is_empty() {
                return Err("continuation part must not store sealed keys".to_string());
            }
            if !self.read.entries.is_empty() {
                return Err("continuation part must not store read cursors".to_string());
            }
        }
        for invite in &self.invites.invites {
            if let Some(used_by) = invite.used_by {
                if self.member(&used_by).is_none() {
                    return Err("invite was used by a non-member".to_string());
                }
            }
        }
        if check_member_invites {
            self.verify_member_invites()?;
        }
        if self.read.entries.len() > MAX_MEMBERS * MAX_DEVICES_PER_MEMBER {
            return Err("too many read entries".to_string());
        }
        if self.generation.generation > MAX_DM_PARTS {
            return Err("generation exceeds MAX_DM_PARTS".to_string());
        }
        if cbor_encoded_len(self) > MAX_STATE_BYTES {
            return Err(format!("dm state exceeds {MAX_STATE_BYTES} bytes"));
        }
        Ok(())
    }

    pub fn apply_delta(
        &mut self,
        params: &DmParamsV1,
        delta: &DmStateDeltaV1,
    ) -> Result<(), String> {
        params.verify()?;
        let is_uninitialized =
            self.members.members.is_empty() && self.meta.state_version == 0;
        let has_signed_payload = delta.meta_signature.is_some()
            || delta.members.as_ref().is_some_and(|v| !v.is_empty())
            || delta.invites.as_ref().is_some_and(|v| !v.is_empty())
            || delta.keys.as_ref().is_some_and(|v| !v.is_empty())
            || delta.messages.as_ref().is_some_and(|v| !v.is_empty())
            || delta.read.as_ref().is_some_and(|v| !v.is_empty())
            || delta
                .generation
                .as_ref()
                .is_some_and(|g| g != &DmGenerationV1::default());

        let mut next = self.clone();
        if let Some(meta) = &delta.meta {
            if !has_signed_payload {
                return Err("unsigned meta-only delta is not allowed".to_string());
            }
            if meta.state_version == u32::MAX {
                return Err("state version exhausted".to_string());
            }
            if is_uninitialized {
                if let Some(name) = &meta.name {
                    if name.len() > MAX_NAME_BYTES {
                        return Err("conversation name is too large".to_string());
                    }
                }
                next.meta = meta.clone();
            } else {
                if meta.conversation_id != self.meta.conversation_id {
                    return Err("conversation id mismatch".to_string());
                }
                if meta.created_at != self.meta.created_at {
                    return Err("conversation created_at is immutable".to_string());
                }
                if meta.name != self.meta.name {
                    return Err("conversation name is immutable".to_string());
                }
            }
        }

        let members_changed = delta.members.as_ref().is_some_and(|v| !v.is_empty());
        if let Some(members) = &delta.members {
            next.merge_members_inner(members, true)?;
        }
        if let Some(incoming_sig) = &delta.meta_signature {
            if next.meta_signature.as_ref() != Some(incoming_sig) {
                let creator = next
                    .members
                    .members
                    .iter()
                    .find(|m| matches!(m.member.role, DmRole::Creator))
                    .ok_or_else(|| "conversation has no creator".to_string())?;
                verify_meta_signature(&next.meta, incoming_sig, &creator.member.verifying_keys)?;
                match &next.meta_signature {
                    None => next.meta_signature = Some(incoming_sig.clone()),
                    Some(existing_sig) => {
                        if sig_digest(incoming_sig) < sig_digest(existing_sig) {
                            next.meta_signature = Some(incoming_sig.clone());
                        }
                    }
                }
            }
        }
        if members_changed {
            next.prune_revoked_records();
        }
        let mut accepted_any = members_changed || delta.meta_signature.is_some();
        let mut first_revoked_err: Option<String> = None;
        if let Some(invites) = &delta.invites {
            if !invites.is_empty() {
                next.merge_invites_inner(invites, true)?;
                accepted_any = true;
            }
        }
        if let Some(keys) = &delta.keys {
            let (acc, rev) = next.merge_keys_inner(keys, true, true)?;
            accepted_any |= acc;
            if first_revoked_err.is_none() {
                first_revoked_err = rev;
            }
        }
        if let Some(messages) = &delta.messages {
            let (acc, rev) = next.merge_messages_inner(params, messages, true, true)?;
            accepted_any |= acc;
            if first_revoked_err.is_none() {
                first_revoked_err = rev;
            }
        }
        if let Some(read) = &delta.read {
            let (acc, rev) = next.merge_read_inner(read, true, true)?;
            accepted_any |= acc;
            if first_revoked_err.is_none() {
                first_revoked_err = rev;
            }
        }
        if let Some(generation) = &delta.generation {
            let (acc, rev) = next.merge_generation_inner(generation, true, true)?;
            accepted_any |= acc;
            if first_revoked_err.is_none() {
                first_revoked_err = rev;
            }
        }
        if !accepted_any {
            if let Some(err) = first_revoked_err {
                return Err(err);
            }
        }
        next.compact_to_byte_budget();
        next.meta.state_version = next.derived_state_version();
        let verify_meta_sig = is_uninitialized || delta.meta.is_some();
        let check_member_invites =
            is_uninitialized || members_changed || delta.invites.is_some();
        next.verify_structural_after_merge(params, verify_meta_sig, check_member_invites)?;
        *self = next;
        Ok(())
    }

    pub fn merge(&mut self, params: &DmParamsV1, other: &DmStateV1) -> Result<(), String> {
        params.verify()?;
        if other.meta.conversation_id != self.meta.conversation_id {
            return Err("conversation id mismatch".to_string());
        }
        if other.meta.created_at != self.meta.created_at {
            return Err("conversation created_at is immutable".to_string());
        }
        if other.meta.name != self.meta.name {
            return Err("conversation name is immutable".to_string());
        }
        // Validate `other` once in its own pre-merge context before merging.
        // Every record in `other` is therefore already cryptographically verified,
        // and any record invalidated by a concurrent device revocation or member
        // departure in `self` (or vice versa) is deterministically dropped so
        // `merge(A, B) == merge(B, A)` always holds.
        other.verify(params)?;

        let mut next = self.clone();
        if let Some(incoming_sig) = &other.meta_signature {
            match &next.meta_signature {
                None => next.meta_signature = Some(incoming_sig.clone()),
                Some(existing_sig) => {
                    if sig_digest(incoming_sig) < sig_digest(existing_sig) {
                        next.meta_signature = Some(incoming_sig.clone());
                    }
                }
            }
        }
        next.merge_members_inner(&other.members.members, false)?;
        next.prune_revoked_records();
        next.merge_invites_inner(&other.invites.invites, false)?;
        let _ = next.merge_keys_inner(&other.keys.keys, false, true)?;
        let _ = next.merge_messages_inner(params, &other.messages.messages, false, true)?;
        let _ = next.merge_read_inner(&other.read.entries, false, true)?;
        let _ = next.merge_generation_inner(&other.generation, false, true)?;
        next.compact_to_byte_budget();
        next.meta.state_version = next.derived_state_version();
        next.verify_structural_after_merge(params, false, true)?;
        *self = next;
        Ok(())
    }

    fn merge_members_inner(
        &mut self,
        incoming: &[AuthorizedDmMember],
        verify_sigs: bool,
    ) -> Result<(), String> {
        let member_header_rank = |m: &AuthorizedDmMember| {
            (
                m.member.left_at.is_some(),
                std::cmp::Reverse(m.member.left_at.unwrap_or(i64::MAX)),
                m.member.version,
                std::cmp::Reverse(sig_digest(&m.signature)),
            )
        };
        let device_rank = |d: &AuthorizedDmDevice| {
            (
                d.device.revoked_at.is_some(),
                std::cmp::Reverse(d.device.revoked_at.unwrap_or(i64::MAX)),
                std::cmp::Reverse(sig_digest(&d.signature)),
            )
        };

        for authorized in incoming {
            if authorized.member.conversation_id != self.meta.conversation_id {
                return Err("member belongs to another conversation".to_string());
            }
            if verify_sigs {
                authorized.verify()?;
                for dev in &authorized.member.devices {
                    dev.verify_with_identity(
                        &self.meta.conversation_id,
                        &authorized.member.verifying_keys,
                    )?;
                }
            }
            let identity = authorized.member.identity;
            if let Some(existing) = self
                .members
                .members
                .iter_mut()
                .find(|existing| existing.member.identity == identity)
            {
                if authorized.member.role != existing.member.role {
                    return Err("member role is immutable".to_string());
                }
                if authorized.member.joined_at != existing.member.joined_at {
                    return Err("member joined_at is immutable".to_string());
                }
                if authorized.member.conversation_id != existing.member.conversation_id {
                    return Err("member conversation_id is immutable".to_string());
                }
                if authorized.member.verifying_keys != existing.member.verifying_keys {
                    return Err("member verifying keys are immutable".to_string());
                }

                // Symmetrically union the independently-signed `AuthorizedDmDevice`
                // sets by `device_id` (preferring revoked / earliest revocation /
                // deterministic signature digest) so `merge(A, B) == merge(B, A)` even
                // when concurrent updates happen at different member versions.
                let mut merged_devices: BTreeMap<DmDeviceId, AuthorizedDmDevice> = BTreeMap::new();
                for dev in existing
                    .member
                    .devices
                    .iter()
                    .chain(authorized.member.devices.iter())
                {
                    match merged_devices.get_mut(&dev.device.device_id) {
                        None => {
                            merged_devices.insert(dev.device.device_id, dev.clone());
                        }
                        Some(cur) => {
                            if cur.device.verifying_keys != dev.device.verifying_keys
                                || cur.device.kem_pk != dev.device.kem_pk
                                || cur.device.created_at != dev.device.created_at
                            {
                                return Err(
                                    "existing device identity fields are immutable".to_string(),
                                );
                            }
                            if device_rank(dev) > device_rank(cur) {
                                *cur = dev.clone();
                            }
                        }
                    }
                }
                if merged_devices.len() > MAX_DEVICES_PER_MEMBER {
                    return Err("too many devices for a member".to_string());
                }
                if member_header_rank(authorized) > member_header_rank(existing) {
                    *existing = authorized.clone();
                }
                existing.member.devices = merged_devices.into_values().collect();
            } else {
                let mut merged_devices: BTreeMap<DmDeviceId, AuthorizedDmDevice> = BTreeMap::new();
                for dev in &authorized.member.devices {
                    match merged_devices.get_mut(&dev.device.device_id) {
                        None => {
                            merged_devices.insert(dev.device.device_id, dev.clone());
                        }
                        Some(cur) => {
                            if cur.device.verifying_keys != dev.device.verifying_keys
                                || cur.device.kem_pk != dev.device.kem_pk
                                || cur.device.created_at != dev.device.created_at
                            {
                                return Err(
                                    "existing device identity fields are immutable".to_string(),
                                );
                            }
                            if device_rank(dev) > device_rank(cur) {
                                *cur = dev.clone();
                            }
                        }
                    }
                }
                if merged_devices.len() > MAX_DEVICES_PER_MEMBER {
                    return Err("too many devices for a member".to_string());
                }
                let mut canonical = authorized.clone();
                canonical.member.devices = merged_devices.into_values().collect();
                self.members.members.push(canonical);
            }
        }
        self.members
            .members
            .sort_by_key(|member| member.member.identity);
        Ok(())
    }

    fn merge_invites_inner(
        &mut self,
        incoming: &[DmInvite],
        verify_sigs: bool,
    ) -> Result<(), String> {
        for invite in incoming {
            let creator = self
                .member(&invite.created_by)
                .ok_or_else(|| "invite creator is not a member".to_string())?;
            if !matches!(creator.role, DmRole::Creator) {
                return Err("only the conversation creator can issue invites".to_string());
            }
            if invite.conversation_id != self.meta.conversation_id {
                return Err("invite belongs to another conversation".to_string());
            }
            if verify_sigs {
                invite.verify(&creator.verifying_keys)?;
            }
            if invite.used_at.is_some() != invite.used_by.is_some() {
                return Err("used invite must specify both used_at and used_by".to_string());
            }
            if let Some(used_at) = invite.used_at {
                if used_at < invite.created_at || used_at > invite.expires_at {
                    return Err("invite use timestamp is outside its validity window".to_string());
                }
            }
            if let Some(used_by) = invite.used_by {
                if self.member(&used_by).is_none() {
                    return Err("invite was used by a non-member".to_string());
                }
                if let Some(bound) = invite.bound_identity {
                    if bound != used_by {
                        return Err("invite was used by a non-bound identity".to_string());
                    }
                }
            }
            if let Some(existing) = self
                .invites
                .invites
                .iter_mut()
                .find(|existing| existing.invite_id == invite.invite_id)
            {
                match (existing.used_at, invite.used_at) {
                    (Some(existing_at), Some(incoming_at)) => {
                        let incoming_wins = (
                            incoming_at,
                            invite.used_by,
                            sig_digest(&invite.signature),
                        ) < (
                            existing_at,
                            existing.used_by,
                            sig_digest(&existing.signature),
                        );
                        if incoming_wins {
                            *existing = invite.clone();
                        }
                    }
                    (Some(_), None) => {}
                    (None, Some(_)) => {
                        *existing = invite.clone();
                    }
                    (None, None) => {
                        if sig_digest(&invite.signature) < sig_digest(&existing.signature) {
                            *existing = invite.clone();
                        }
                    }
                }
            } else {
                self.invites.invites.push(invite.clone());
            }
        }
        // Deterministically evict excess unused/oldest invites down to MAX_INVITES
        // while always preserving invites that back existing non-creator members.
        if self.invites.invites.len() > MAX_INVITES {
            let conv_id = self.meta.conversation_id;
            let non_creators: Vec<(DmIdentityId, Option<[u8; 64]>)> = self
                .members
                .members
                .iter()
                .filter(|am| !matches!(am.member.role, DmRole::Creator))
                .map(|am| (am.member.identity, am.member.join_proof))
                .collect();
            let mut keyed: Vec<(DmInviteHorizon, DmInvite)> = self
                .invites
                .invites
                .drain(..)
                .map(|inv| {
                    let backs_member = non_creators.iter().any(|(member_id, join_proof)| {
                        inv.used_by == Some(*member_id)
                            || join_proof.is_some_and(|proof| {
                                verify_dm_join_proof(
                                    &inv.invite_verifying_key,
                                    &conv_id,
                                    member_id,
                                    &proof,
                                )
                            })
                    });
                    (invite_retention_key(&inv, backs_member), inv)
                })
                .collect();
            keyed.sort_by(|a, b| invite_retention_cmp(&b.0, &a.0));
            keyed.truncate(MAX_INVITES);
            self.invites.invites = keyed.into_iter().map(|(_, inv)| inv).collect();
        }
        self.invites.invites.sort_by_key(|invite| invite.invite_id);
        Ok(())
    }

    fn merge_keys_inner(
        &mut self,
        incoming: &[AuthorizedSealedDmKey],
        verify_sigs: bool,
        skip_revoked: bool,
    ) -> Result<(bool, Option<String>), String> {
        let mut accepted = false;
        let mut first_revoked_err: Option<String> = None;
        for authorized in incoming {
            let record = &authorized.record;
            if record.conversation_id != self.meta.conversation_id {
                return Err("sealed key belongs to another conversation".to_string());
            }
            if record.suite != KEY_SUITE_X25519_MLKEM768_XCHACHA20 {
                return Err("unsupported key suite".to_string());
            }
            if record.ciphertext.len() > MAX_KEY_CIPHERTEXT_BYTES {
                return Err("sealed key is too large".to_string());
            }
            if record.kem_ciphertext.alg() != AlgId::X25519_ML_KEM_768 {
                return Err("unsupported sealed key KEM algorithm".to_string());
            }
            let signer_vks = match self.device_vks_any(&authorized.signer, record.sealed_at) {
                Ok(vks) => vks,
                Err(err) if skip_revoked => {
                    if let Some(rev_vks) = self
                        .device_vks_any_ignoring_revocation(&authorized.signer, Some(record.sealed_at))
                    {
                        if verify_sigs {
                            authorized.verify(rev_vks)?;
                        }
                        if first_revoked_err.is_none() {
                            first_revoked_err = Some(err);
                        }
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
            if verify_sigs {
                authorized.verify(signer_vks)?;
            }
            if self.device(&record.member, &record.device).is_none() {
                return Err("sealed key targets a missing device".to_string());
            }
            accepted = true;
            if let Some(existing) = self.keys.keys.iter_mut().find(|existing| {
                existing.record.key_version == record.key_version
                    && existing.record.member == record.member
                    && existing.record.device == record.device
            }) {
                let take = record.sealed_at > existing.record.sealed_at
                    || (record.sealed_at == existing.record.sealed_at
                        && sig_digest(&authorized.signature) < sig_digest(&existing.signature));
                if take {
                    *existing = authorized.clone();
                }
                continue;
            }
            self.keys.keys.push(authorized.clone());
        }
        // Total merge: when the union exceeds MAX_KEYS, retain the newest MAX_KEYS
        // deterministically by (key_version, sealed_at, member, device) descending,
        // then store in canonical ascending order by (key_version, member, device).
        if self.keys.keys.len() > MAX_KEYS {
            self.keys.keys.sort_by(|a, b| {
                sealed_key_retention_key(b).cmp(&sealed_key_retention_key(a))
            });
            self.keys.keys.truncate(MAX_KEYS);
        }
        self.keys
            .keys
            .sort_by_key(|key| (key.record.key_version, key.record.member, key.record.device));
        Ok((accepted, first_revoked_err))
    }

    fn merge_messages_inner(
        &mut self,
        params: &DmParamsV1,
        incoming: &[AuthorizedDmMessage],
        verify_sigs: bool,
        skip_revoked: bool,
    ) -> Result<(bool, Option<String>), String> {
        if incoming.len() > MAX_MESSAGES {
            return Err("message cap reached; create a new generation".to_string());
        }
        let mut accepted = false;
        let mut first_revoked_err: Option<String> = None;
        for authorized in incoming {
            let message = &authorized.message;
            if message.conversation_id != self.meta.conversation_id {
                return Err("message belongs to another conversation".to_string());
            }
            if message.part != params.part {
                return Err("message belongs to another conversation part".to_string());
            }
            if let Some(existing_idx) = self
                .messages
                .messages
                .iter()
                .position(|existing| existing.message.id == authorized.message.id)
            {
                if self.messages.messages[existing_idx].signature == authorized.signature {
                    accepted = true;
                    continue;
                }
                let vks = match self.device_vks(&message.author, &message.device, message.created_at)
                {
                    Ok(vks) => vks,
                    Err(err) if skip_revoked => {
                        if let Some(rev_vks) = self.device_vks_ignoring_revocation(
                            &message.author,
                            &message.device,
                            message.created_at,
                        ) {
                            if verify_sigs {
                                authorized.verify(rev_vks)?;
                            }
                            if first_revoked_err.is_none() {
                                first_revoked_err = Some(err);
                            }
                            continue;
                        }
                        return Err(err);
                    }
                    Err(err) => return Err(err),
                };
                if verify_sigs {
                    authorized.verify(vks)?;
                }
                accepted = true;
                if sig_digest(&authorized.signature)
                    < sig_digest(&self.messages.messages[existing_idx].signature)
                {
                    self.messages.messages[existing_idx] = authorized.clone();
                }
                continue;
            }
            if message.declared_len as usize > MAX_MESSAGE_BYTES
                || message.ciphertext.len() > MAX_MESSAGE_CIPHERTEXT_BYTES
            {
                return Err("message is too large".to_string());
            }
            if !(CONTENT_TYPE_TEXT..=CONTENT_TYPE_ATTACHMENT).contains(&message.content_type) {
                return Err("unsupported message content type".to_string());
            }
            if message.reply_to == Some(message.id) {
                return Err("message cannot reply to itself".to_string());
            }
            let vks = match self.device_vks(&message.author, &message.device, message.created_at) {
                Ok(vks) => vks,
                Err(err) if skip_revoked => {
                    if let Some(rev_vks) = self.device_vks_ignoring_revocation(
                        &message.author,
                        &message.device,
                        message.created_at,
                    ) {
                        if verify_sigs {
                            authorized.verify(rev_vks)?;
                        }
                        if first_revoked_err.is_none() {
                            first_revoked_err = Some(err);
                        }
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
            if verify_sigs {
                authorized.verify(vks)?;
            }
            accepted = true;
            self.messages.messages.push(authorized.clone());
        }
        // Keep the newest MAX_MESSAGES by (created_at, id) descending, then
        // store in canonical ascending order.
        self.messages.messages.sort_by(|a, b| {
            (b.message.created_at, b.message.id).cmp(&(a.message.created_at, a.message.id))
        });
        self.messages.messages.truncate(MAX_MESSAGES);
        self.messages.messages.reverse();
        Ok((accepted, first_revoked_err))
    }

    fn merge_read_inner(
        &mut self,
        incoming: &[AuthorizedDmRead],
        verify_sigs: bool,
        skip_revoked: bool,
    ) -> Result<(bool, Option<String>), String> {
        let mut accepted = false;
        let mut first_revoked_err: Option<String> = None;
        for authorized in incoming {
            let entry = &authorized.entry;
            if entry.conversation_id != self.meta.conversation_id {
                return Err("read entry belongs to another conversation".to_string());
            }
            let vks = match self.device_vks(&entry.member, &entry.device, entry.updated_at) {
                Ok(vks) => vks,
                Err(err) if skip_revoked => {
                    if let Some(rev_vks) = self.device_vks_ignoring_revocation(
                        &entry.member,
                        &entry.device,
                        entry.updated_at,
                    ) {
                        if verify_sigs {
                            authorized.verify(rev_vks)?;
                        }
                        if first_revoked_err.is_none() {
                            first_revoked_err = Some(err);
                        }
                        continue;
                    }
                    return Err(err);
                }
                Err(err) => return Err(err),
            };
            if verify_sigs {
                authorized.verify(vks)?;
            }
            accepted = true;
            if let Some(existing) = self.read.entries.iter_mut().find(|existing| {
                existing.entry.member == entry.member && existing.entry.device == entry.device
            }) {
                let take = entry.version > existing.entry.version
                    || (entry.version == existing.entry.version
                        && (entry.updated_at > existing.entry.updated_at
                            || (entry.updated_at == existing.entry.updated_at
                                && sig_digest(&authorized.signature)
                                    < sig_digest(&existing.signature))));
                if take {
                    *existing = authorized.clone();
                }
            } else {
                self.read.entries.push(authorized.clone());
            }
        }
        self.read
            .entries
            .sort_by_key(|entry| (entry.entry.member, entry.entry.device));
        Ok((accepted, first_revoked_err))
    }

    fn merge_generation_inner(
        &mut self,
        incoming: &DmGenerationV1,
        verify_sigs: bool,
        skip_revoked: bool,
    ) -> Result<(bool, Option<String>), String> {
        if incoming == &DmGenerationV1::default() {
            return Ok((false, None));
        }
        if incoming.conversation_id != self.meta.conversation_id {
            return Err("generation belongs to another conversation".to_string());
        }
        let vks = match self.device_vks_for_generation(&incoming.signer, incoming.closed_at) {
            Ok(vks) => vks,
            Err(err) if skip_revoked => {
                if let Some(rev_vks) =
                    self.device_vks_any_ignoring_revocation(&incoming.signer, incoming.closed_at)
                {
                    if verify_sigs {
                        incoming.verify(rev_vks)?;
                    }
                    return Ok((false, Some(err)));
                }
                return Err(err);
            }
            Err(err) => return Err(err),
        };
        if verify_sigs {
            incoming.verify(vks)?;
        }
        let incoming_sig = incoming
            .signature
            .as_ref()
            .ok_or_else(|| "missing generation signature".to_string())?;
        let replace = if self.generation == DmGenerationV1::default()
            || incoming.generation > self.generation.generation
        {
            true
        } else if incoming.generation == self.generation.generation {
            match &self.generation.signature {
                None => true,
                Some(existing_sig) => sig_digest(incoming_sig) < sig_digest(existing_sig),
            }
        } else {
            false
        };
        if replace {
            self.generation = incoming.clone();
        }
        Ok((true, None))
    }
}
