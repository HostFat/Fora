//! Skeleton of the `plaza-dm` conversation contract.
//!
//! The types and validation here are the contract boundary: state, deltas,
//! membership, invites, sealed keys, messages, read state and generations.
//! Encryption and delegate storage live outside this crate; this layer only
//! verifies signatures, authorization, sizes and monotonic versions.

pub mod delegate;

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

pub const PROTOCOL_VERSION: u16 = 1;
pub const MAX_MEMBERS: usize = 2;
pub const MAX_DEVICES_PER_MEMBER: usize = 8;
pub const MAX_INVITES: usize = 8;
pub const MAX_MESSAGES: usize = 500;
pub const MAX_KEYS: usize = 256;
pub const MAX_MESSAGE_BYTES: usize = 8192;
/// XChaCha20-Poly1305 appends a 16-byte authentication tag to the plaintext.
pub const AEAD_TAG_BYTES: usize = 16;
pub const MAX_MESSAGE_CIPHERTEXT_BYTES: usize = MAX_MESSAGE_BYTES + AEAD_TAG_BYTES;
pub const MAX_KEY_CIPHERTEXT_BYTES: usize = 4096;
pub const MAX_KEM_CIPHERTEXT_BYTES: usize = 2048;
pub const MAX_KEM_EK_BYTES: usize = 2048;
pub const MAX_STATE_BYTES: usize = 1_048_576;
pub const MAX_NAME_BYTES: usize = 256;
/// Maximum continuation part index for a long DM conversation (`part = 0..=MAX_DM_PARTS`).
pub const MAX_DM_PARTS: u32 = 1024;

const DM_SIGN_DOMAIN: &[u8] = b"fora-dm-sig-v2\0";
const DM_META_SIGN_DOMAIN: &[u8] = b"fora-dm-meta-v1\0";
/// Domain-separated derivation for deterministic continuation part secrets (`part > 0`).
pub const DM_PART_SECRET_CONTEXT: &str = "fora-dm-part-secret-v1";

pub fn dm_part_secret(conversation_id: &[u8; 32]) -> [u8; 32] {
    blake3::derive_key(DM_PART_SECRET_CONTEXT, conversation_id)
}

pub const CONTENT_TYPE_TEXT: u16 = 1;
pub const CONTENT_TYPE_SYSTEM: u16 = 2;
pub const CONTENT_TYPE_ATTACHMENT: u16 = 3;

pub const KEY_SUITE_X25519_MLKEM768_XCHACHA20: u16 = 1;

/// Domain-separated derivation of the DM identity from the profile root seed.
pub const DM_IDENTITY_CONTEXT: &str = "fora-dm-identity-v1";

pub fn derive_identity_signing_key(profile_seed: &[u8; 32]) -> SigningKey {
    let seed = blake3::derive_key(DM_IDENTITY_CONTEXT, profile_seed);
    SigningKey::from_bytes(&seed)
}

pub type DmIdentityId = [u8; 32];
pub type DmDeviceId = [u8; 32];
pub type DmMessageId = [u8; 32];
pub type DmContractId = [u8; 32];

fn zero_signature() -> Signature {
    Signature::from_bytes(&[0u8; 64])
}

fn sign_value<T: Serialize>(value: &T, signing_key: &SigningKey) -> Signature {
    let mut bytes = DM_SIGN_DOMAIN.to_vec();
    let _ = ciborium::ser::into_writer(value, &mut bytes);
    signing_key.sign(&bytes)
}

fn verify_value<T: Serialize>(
    value: &T,
    signature: &Signature,
    verifying_key: &VerifyingKey,
) -> Result<(), String> {
    let mut bytes = DM_SIGN_DOMAIN.to_vec();
    ciborium::ser::into_writer(value, &mut bytes)
        .map_err(|error| format!("serialization failed: {error}"))?;
    verifying_key
        .verify(&bytes, signature)
        .map_err(|error| format!("invalid signature: {error}"))
}

fn sig_digest(signature: &Signature) -> [u8; 32] {
    *blake3::hash(&signature.to_bytes()).as_bytes()
}

/// Domain-separated canonical bytes covered by the creator's `meta_signature`.
/// Intentionally excludes the derived `state_version`.
pub fn meta_sign_bytes(meta: &DmMetaV1) -> Vec<u8> {
    let mut bytes = DM_META_SIGN_DOMAIN.to_vec();
    let payload = (meta.conversation_id, meta.created_at, &meta.name);
    let _ = ciborium::ser::into_writer(&payload, &mut bytes);
    bytes
}

pub fn sign_meta(meta: &DmMetaV1, creator_identity: &SigningKey) -> Signature {
    creator_identity.sign(&meta_sign_bytes(meta))
}

pub fn verify_meta_signature(
    meta: &DmMetaV1,
    signature: &Signature,
    creator_vk: &VerifyingKey,
) -> Result<(), String> {
    creator_vk
        .verify(&meta_sign_bytes(meta), signature)
        .map_err(|error| format!("invalid meta signature: {error}"))
}

fn sealed_key_digest(key: &AuthorizedSealedDmKey) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new();
    hasher.update(b"fora-dm-key-digest-v1\0");
    hasher.update(&key.record.key_version.to_le_bytes());
    hasher.update(&key.record.member);
    hasher.update(&key.record.device);
    hasher.update(&key.record.sealed_at.to_le_bytes());
    hasher.update(&key.signature.to_bytes());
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

fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Result<T, String> {
    ciborium::de::from_reader(bytes).map_err(|error| format!("decode failed: {error}"))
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

pub fn vk_from_bytes(bytes: &[u8; 32]) -> Result<VerifyingKey, String> {
    VerifyingKey::from_bytes(bytes).map_err(|error| format!("invalid verifying key: {error}"))
}

pub fn identity_id(signing_key: &SigningKey) -> DmIdentityId {
    signing_key.verifying_key().to_bytes()
}

pub fn device_id(signing_key: &SigningKey) -> DmDeviceId {
    signing_key.verifying_key().to_bytes()
}

pub fn token_hash(token: &[u8; 32]) -> [u8; 32] {
    *blake3::hash(token).as_bytes()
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
    /// derivable by both participants from `state.meta.conversation_id`.
    pub fn for_part(conversation_id: [u8; 32], part: u32) -> Self {
        Self {
            protocol_version: PROTOCOL_VERSION,
            contract_secret: dm_part_secret(&conversation_id),
            part,
        }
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

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmMetaV1 {
    pub conversation_id: [u8; 32],
    pub created_at: i64,
    /// Monotonic state version. Every accepted update increases it.
    pub state_version: u32,
    /// Optional conversation name, already sealed by the client.
    pub name: Option<Vec<u8>>,
}

impl Default for DmMetaV1 {
    fn default() -> Self {
        Self {
            conversation_id: [0u8; 32],
            created_at: 0,
            state_version: 0,
            name: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DmDevice {
    pub device_id: DmDeviceId,
    pub signing_key: [u8; 32],
    /// X25519 public key used for the classical half of the hybrid seal.
    pub x25519_pk: [u8; 32],
    pub kem_ek: Vec<u8>,
    pub created_at: i64,
    pub revoked_at: Option<i64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizedDmDevice {
    pub device: DmDevice,
    pub signature: Signature,
}

impl AuthorizedDmDevice {
    pub fn new(device: DmDevice, identity_signing_key: &SigningKey) -> Self {
        let signature = sign_value(&device, identity_signing_key);
        Self { device, signature }
    }

    pub fn verify_with_identity(&self, identity: &DmIdentityId) -> Result<(), String> {
        if self.device.device_id != self.device.signing_key {
            return Err("device id does not match its signing key".to_string());
        }
        verify_value(&self.device, &self.signature, &vk_from_bytes(identity)?)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DmMember {
    pub identity: DmIdentityId,
    pub version: u32,
    pub role: DmRole,
    pub joined_at: i64,
    pub devices: Vec<AuthorizedDmDevice>,
    pub left_at: Option<i64>,
    #[serde(default)]
    pub conversation_id: [u8; 32],
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub join_token: Option<[u8; 32]>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizedDmMember {
    pub member: DmMember,
    pub signature: Signature,
}

impl AuthorizedDmMember {
    pub fn new(member: DmMember, identity_signing_key: &SigningKey) -> Self {
        let signature = sign_value(&member, identity_signing_key);
        Self { member, signature }
    }

    pub fn verify(&self) -> Result<(), String> {
        verify_value(
            &self.member,
            &self.signature,
            &vk_from_bytes(&self.member.identity)?,
        )
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct DmMembersV1 {
    pub members: Vec<AuthorizedDmMember>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DmInvite {
    pub invite_id: [u8; 32],
    pub created_by: DmIdentityId,
    pub token_hash: [u8; 32],
    pub created_at: i64,
    pub expires_at: i64,
    pub used_at: Option<i64>,
    pub used_by: Option<DmIdentityId>,
    pub bound_identity: Option<DmIdentityId>,
    pub signature: Signature,
}

impl DmInvite {
    pub fn new(
        invite_id: [u8; 32],
        created_by: &SigningKey,
        token: &[u8; 32],
        created_at: i64,
        expires_at: i64,
        bound_identity: Option<DmIdentityId>,
    ) -> Self {
        let mut invite = Self {
            invite_id,
            created_by: identity_id(created_by),
            token_hash: token_hash(token),
            created_at,
            expires_at,
            used_at: None,
            used_by: None,
            bound_identity,
            signature: zero_signature(),
        };
        invite.signature = sign_value(&unsigned_invite(&invite), created_by);
        invite
    }

    pub fn verify(&self, creator: &DmIdentityId) -> Result<(), String> {
        if self.token_hash == [0u8; 32] {
            return Err("empty invite token hash".to_string());
        }
        if self.expires_at <= self.created_at {
            return Err("invite does not expire after creation".to_string());
        }
        verify_value(
            &unsigned_invite(self),
            &self.signature,
            &vk_from_bytes(creator)?,
        )
    }

    /// Mark the invite as used and re-sign it with the creator's key. The
    /// first accepted use wins; clients merge older records only while
    /// `used_at` is still empty.
    pub fn mark_used(
        &mut self,
        used_by: DmIdentityId,
        used_at: i64,
        creator_signing_key: &SigningKey,
    ) {
        self.used_at = Some(used_at);
        self.used_by = Some(used_by);
        self.signature = sign_value(&unsigned_invite(self), creator_signing_key);
    }
}

fn unsigned_invite(invite: &DmInvite) -> DmInvite {
    let mut copy = invite.clone();
    copy.signature = zero_signature();
    copy
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct DmInvitesV1 {
    pub invites: Vec<DmInvite>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SealedDmKey {
    pub key_version: u32,
    pub member: DmIdentityId,
    pub device: DmDeviceId,
    pub suite: u16,
    /// Ephemeral X25519 key used for the ECDH half.
    pub ephemeral_x25519_pk: [u8; 32],
    /// ML-KEM-768 ciphertext.
    pub kem_ciphertext: Vec<u8>,
    /// XChaCha20-Poly1305 ciphertext of the 32-byte conversation key.
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 24],
    pub sealed_at: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizedSealedDmKey {
    pub record: SealedDmKey,
    pub signer: DmDeviceId,
    pub signature: Signature,
}

impl AuthorizedSealedDmKey {
    pub fn new(record: SealedDmKey, signer: &SigningKey) -> Self {
        let signature = sign_value(&record, signer);
        Self {
            record,
            signer: device_id(signer),
            signature,
        }
    }

    pub fn verify(&self, signer_vk: &VerifyingKey) -> Result<(), String> {
        if self.signer != signer_vk.to_bytes() {
            return Err("sealed key signer does not match".to_string());
        }
        verify_value(&self.record, &self.signature, signer_vk)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct DmKeysV1 {
    pub keys: Vec<AuthorizedSealedDmKey>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DmMessage {
    pub id: DmMessageId,
    pub author: DmIdentityId,
    pub device: DmDeviceId,
    pub key_version: u32,
    pub created_at: i64,
    pub content_type: u16,
    pub ciphertext: Vec<u8>,
    pub nonce: [u8; 24],
    pub reply_to: Option<DmMessageId>,
    pub declared_len: u32,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizedDmMessage {
    pub message: DmMessage,
    pub signature: Signature,
}

impl AuthorizedDmMessage {
    pub fn new(mut message: DmMessage, device_signing_key: &SigningKey) -> Self {
        if message.device != device_id(device_signing_key) {
            // Keep the constructor honest even in tests.
            message.device = device_id(device_signing_key);
        }
        message.id = [0u8; 32];
        let signature = sign_value(&message, device_signing_key);
        message.id = *blake3::hash(&signature.to_bytes()).as_bytes();
        Self { message, signature }
    }

    fn unsigned(&self) -> DmMessage {
        let mut copy = self.message.clone();
        copy.id = [0u8; 32];
        copy
    }

    pub fn verify(&self, device_vk: &VerifyingKey) -> Result<(), String> {
        if self.message.id != *blake3::hash(&self.signature.to_bytes()).as_bytes() {
            return Err("message id does not match its signature".to_string());
        }
        if self.message.device != device_vk.to_bytes() {
            return Err("message device does not match the signing key".to_string());
        }
        verify_value(&self.unsigned(), &self.signature, device_vk)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct DmMessagesV1 {
    pub messages: Vec<AuthorizedDmMessage>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DmReadEntry {
    pub member: DmIdentityId,
    pub device: DmDeviceId,
    pub last_message: DmMessageId,
    pub version: u32,
    pub updated_at: i64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AuthorizedDmRead {
    pub entry: DmReadEntry,
    pub signature: Signature,
}

impl AuthorizedDmRead {
    pub fn new(entry: DmReadEntry, device_signing_key: &SigningKey) -> Self {
        let signature = sign_value(&entry, device_signing_key);
        Self { entry, signature }
    }

    pub fn verify(&self, device_vk: &VerifyingKey) -> Result<(), String> {
        verify_value(&self.entry, &self.signature, device_vk)
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct DmReadV1 {
    pub entries: Vec<AuthorizedDmRead>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DmGenerationV1 {
    pub generation: u32,
    pub previous_contract: Option<DmContractId>,
    pub next_contract: Option<DmContractId>,
    pub closed_at: Option<i64>,
    pub signer: DmDeviceId,
    pub signature: Signature,
}

impl Default for DmGenerationV1 {
    fn default() -> Self {
        Self {
            generation: 0,
            previous_contract: None,
            next_contract: None,
            closed_at: None,
            signer: [0u8; 32],
            signature: zero_signature(),
        }
    }
}

impl DmGenerationV1 {
    pub fn new(
        generation: u32,
        previous_contract: Option<DmContractId>,
        next_contract: Option<DmContractId>,
        closed_at: Option<i64>,
        signer: &SigningKey,
    ) -> Self {
        let mut value = Self {
            generation,
            previous_contract,
            next_contract,
            closed_at,
            signer: device_id(signer),
            signature: zero_signature(),
        };
        value.signature = sign_value(&unsigned_generation(&value), signer);
        value
    }

    pub fn verify(&self, signer_vk: &VerifyingKey) -> Result<(), String> {
        if self.signer != signer_vk.to_bytes() {
            return Err("generation signer does not match".to_string());
        }
        verify_value(&unsigned_generation(self), &self.signature, signer_vk)
    }
}

fn unsigned_generation(value: &DmGenerationV1) -> DmGenerationV1 {
    let mut copy = value.clone();
    copy.signature = zero_signature();
    copy
}

/// Domain-separated canonical bytes covered by a device's `DmGenerationV1::signature`.
/// Allows clients to sign a generation/part pointer via `DmDelegateRequestMsg::SignDevice`.
pub fn generation_sign_bytes(value: &DmGenerationV1) -> Vec<u8> {
    let mut bytes = DM_SIGN_DOMAIN.to_vec();
    let _ = ciborium::ser::into_writer(&unsigned_generation(value), &mut bytes);
    bytes
}

pub type DmKeyHorizon = (u32, i64, DmIdentityId, DmDeviceId);
pub type DmMessageHorizon = (i64, DmMessageId);

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DmStateV1 {
    pub meta: DmMetaV1,
    pub members: DmMembersV1,
    pub invites: DmInvitesV1,
    pub keys: DmKeysV1,
    pub messages: DmMessagesV1,
    pub read: DmReadV1,
    pub generation: DmGenerationV1,
    /// Creator identity signature over `meta_sign_bytes(&meta)`. Required when
    /// `meta.name.is_some()` and verified whenever present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_signature: Option<Signature>,
}

impl Default for DmStateV1 {
    fn default() -> Self {
        Self {
            meta: DmMetaV1::default(),
            members: DmMembersV1::default(),
            invites: DmInvitesV1::default(),
            keys: DmKeysV1::default(),
            messages: DmMessagesV1::default(),
            read: DmReadV1::default(),
            generation: DmGenerationV1::default(),
            meta_signature: None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize, Default)]
pub struct DmStateDeltaV1 {
    pub meta: Option<DmMetaV1>,
    pub members: Option<Vec<AuthorizedDmMember>>,
    pub invites: Option<Vec<DmInvite>>,
    pub keys: Option<Vec<AuthorizedSealedDmKey>>,
    pub messages: Option<Vec<AuthorizedDmMessage>>,
    pub read: Option<Vec<AuthorizedDmRead>>,
    pub generation: Option<DmGenerationV1>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub meta_signature: Option<Signature>,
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
    /// Digests of retained sealed keys.
    #[serde(default)]
    pub key_digests: BTreeSet<[u8; 32]>,
    /// Minimum retained `(key_version, sealed_at, member, device)` when `keys` is at cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_horizon: Option<DmKeyHorizon>,
    /// Retained message IDs.
    #[serde(default)]
    pub message_ids: BTreeSet<DmMessageId>,
    /// Minimum retained `(created_at, id)` when `messages` is at cap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message_horizon: Option<DmMessageHorizon>,
    /// `(member, device) -> (version, updated_at, sig_digest)`
    #[serde(default)]
    pub read_cursors: BTreeMap<(DmIdentityId, DmDeviceId), (u32, i64, [u8; 32])>,
    /// Signed generation pointer `(generation, sig_digest)` if non-default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub generation: Option<(u32, [u8; 32])>,
}

pub type DmSummaryV1 = DmStateSummaryV1;
pub type DmDeltaV1 = DmStateDeltaV1;

impl DmStateV1 {
    pub fn new(
        conversation_id: [u8; 32],
        identity: &SigningKey,
        device: &SigningKey,
        x25519_pk: [u8; 32],
        kem_ek: Vec<u8>,
        now: i64,
    ) -> Self {
        let identity_id = identity_id(identity);
        let device = DmDevice {
            device_id: device_id(device),
            signing_key: device.verifying_key().to_bytes(),
            x25519_pk,
            kem_ek,
            created_at: now,
            revoked_at: None,
        };
        let member = DmMember {
            identity: identity_id,
            version: 0,
            role: DmRole::Creator,
            joined_at: now,
            devices: vec![AuthorizedDmDevice::new(device, identity)],
            left_at: None,
            conversation_id,
            join_token: None,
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

    pub fn sign_meta(&mut self, creator_identity: &SigningKey) {
        self.meta_signature = Some(sign_meta(&self.meta, creator_identity));
    }

    pub fn set_signed_name(
        &mut self,
        name: Option<Vec<u8>>,
        creator_identity: &SigningKey,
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

    pub fn device(&self, member: &DmIdentityId, device: &DmDeviceId) -> Option<&DmDevice> {
        self.member(member)?
            .devices
            .iter()
            .find(|authorized| &authorized.device.device_id == device)
            .map(|authorized| &authorized.device)
    }

    pub fn device_vk(
        &self,
        member: &DmIdentityId,
        device: &DmDeviceId,
        at: i64,
    ) -> Result<VerifyingKey, String> {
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
        vk_from_bytes(&device.device.signing_key)
    }

    /// Any member's device can sign a key-sealing record or a generation
    /// pointer. Find the owning member first, then apply the same time rules.
    pub fn device_vk_any(&self, device: &DmDeviceId, at: i64) -> Result<VerifyingKey, String> {
        for authorized in &self.members.members {
            if authorized
                .member
                .devices
                .iter()
                .any(|candidate| &candidate.device.device_id == device)
            {
                return self.device_vk(&authorized.member.identity, device, at);
            }
        }
        Err("device not found".to_string())
    }

    fn device_vk_for_generation(
        &self,
        device: &DmDeviceId,
        closed_at: Option<i64>,
    ) -> Result<VerifyingKey, String> {
        if let Some(at) = closed_at {
            return self.device_vk_any(device, at);
        }
        for authorized in &self.members.members {
            if let Some(dev) = authorized
                .member
                .devices
                .iter()
                .find(|candidate| &candidate.device.device_id == device)
            {
                let at = self.meta.created_at.max(dev.device.created_at);
                return self.device_vk(&authorized.member.identity, device, at);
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
                        || member
                            .join_token
                            .is_some_and(|token| token_hash(&token) == invite.token_hash)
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
            meta_signature: self.meta_signature,
        };
        part_state.meta.state_version = part_state.derived_state_version();
        part_state
    }

    pub fn verify(&self, params: &DmParamsV1) -> Result<(), String> {
        if params.protocol_version != PROTOCOL_VERSION {
            return Err("unsupported protocol version".to_string());
        }
        if params.part > MAX_DM_PARTS {
            return Err("dm part index out of range".to_string());
        }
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
            if params.contract_secret != dm_part_secret(&self.meta.conversation_id) {
                return Err(
                    "continuation part contract_secret does not match conversation_id".to_string(),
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
        self.verify_messages()?;
        self.verify_read()?;
        self.verify_generation()?;
        if self.generation.generation > MAX_DM_PARTS {
            return Err("generation exceeds MAX_DM_PARTS".to_string());
        }
        if self.meta.state_version != self.derived_state_version() {
            return Err("state version does not match derived version".to_string());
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
            let creator_vk = vk_from_bytes(&creator.member.identity)?;
            verify_meta_signature(&self.meta, sig, &creator_vk)?;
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
            for device in &member.devices {
                if !devices.insert(device.device.device_id) {
                    return Err("duplicate device id".to_string());
                }
                device.verify_with_identity(&member.identity)?;
                if device.device.kem_ek.len() > MAX_KEM_EK_BYTES {
                    return Err("device kem key is too large".to_string());
                }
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
            invite.verify(&creator.identity)?;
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
    /// `join_token` preimage).
    fn verify_member_invites(&self) -> Result<(), String> {
        let creator_id = self
            .members
            .members
            .iter()
            .find(|m| matches!(m.member.role, DmRole::Creator))
            .map(|m| m.member.identity)
            .ok_or_else(|| "conversation has no creator".to_string())?;
        for authorized in &self.members.members {
            let member = &authorized.member;
            if matches!(member.role, DmRole::Creator) {
                continue;
            }
            let has_valid_invite = self.invites.invites.iter().any(|invite| {
                invite.created_by == creator_id
                    && invite.created_at <= member.joined_at
                    && member.joined_at <= invite.expires_at
                    && invite
                        .bound_identity
                        .is_none_or(|bound| bound == member.identity)
                    && invite
                        .used_by
                        .is_none_or(|used_by| used_by == member.identity)
                    && (invite.used_by == Some(member.identity)
                        || member
                            .join_token
                            .is_some_and(|token| token_hash(&token) == invite.token_hash))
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
            if record.suite != KEY_SUITE_X25519_MLKEM768_XCHACHA20 {
                return Err("unsupported key suite".to_string());
            }
            if record.ciphertext.len() > MAX_KEY_CIPHERTEXT_BYTES {
                return Err("sealed key is too large".to_string());
            }
            if record.kem_ciphertext.is_empty()
                || record.kem_ciphertext.len() > MAX_KEM_CIPHERTEXT_BYTES
            {
                return Err("invalid ML-KEM ciphertext size".to_string());
            }
            let signer_vk = self.device_vk_any(&authorized.signer, record.sealed_at)?;
            authorized.verify(&signer_vk)?;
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

    fn verify_messages(&self) -> Result<(), String> {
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
            let vk = self.device_vk(&message.author, &message.device, message.created_at)?;
            authorized.verify(&vk)?;
        }
        Ok(())
    }

    fn verify_read(&self) -> Result<(), String> {
        if self.read.entries.len() > MAX_MEMBERS * MAX_DEVICES_PER_MEMBER {
            return Err("too many read entries".to_string());
        }
        let messages: HashSet<_> = self
            .messages
            .messages
            .iter()
            .map(|message| message.message.id)
            .collect();
        let mut seen = HashSet::new();
        for (idx, authorized) in self.read.entries.iter().enumerate() {
            let entry = &authorized.entry;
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
            let vk = self.device_vk(&entry.member, &entry.device, entry.updated_at)?;
            authorized.verify(&vk)?;
            if entry.last_message != [0u8; 32] && !messages.contains(&entry.last_message) {
                return Err("read state points to an unknown message".to_string());
            }
        }
        Ok(())
    }

    fn verify_generation(&self) -> Result<(), String> {
        let generation = &self.generation;
        if generation == &DmGenerationV1::default() {
            return Ok(());
        }
        let vk = self.device_vk_for_generation(&generation.signer, generation.closed_at)?;
        generation.verify(&vk)
    }

    pub fn meta_digest(&self) -> [u8; 32] {
        let payload = (
            self.meta.conversation_id,
            self.meta.created_at,
            &self.meta.name,
            self.meta_signature.map(|s| s.to_bytes().to_vec()),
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

    pub fn summarize(&self) -> DmStateSummaryV1 {
        let initialized = !self.members.members.is_empty() || self.meta.state_version > 0;
        let members = self
            .members
            .members
            .iter()
            .map(|m| (m.member.identity, (m.member.version, sig_digest(&m.signature))))
            .collect();
        let invites = self
            .invites
            .invites
            .iter()
            .map(|i| (i.invite_id, (i.used_at.is_some(), sig_digest(&i.signature))))
            .collect();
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
            .map(|m| m.message.id)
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
            Some((
                self.generation.generation,
                sig_digest(&self.generation.signature),
            ))
        } else {
            None
        };
        DmStateSummaryV1 {
            state_version: self.meta.state_version,
            state_hash: self.content_hash(),
            meta_present: initialized,
            meta_hash: initialized.then(|| self.meta_digest()),
            meta_signed: self.meta_signature.is_some(),
            members,
            invites,
            key_digests,
            key_horizon,
            message_ids,
            message_horizon,
            read_cursors,
            generation,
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
            meta_signature: self.meta_signature,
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
                let my_sig = sig_digest(&m.signature);
                match summary.members.get(&m.member.identity) {
                    None => true,
                    Some(&(peer_ver, peer_sig)) => {
                        m.member.version > peer_ver
                            || (m.member.version == peer_ver && my_sig != peer_sig)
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
                    None => true,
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
            .filter(|m| {
                if summary.message_ids.contains(&m.message.id) {
                    return false;
                }
                if let Some(horizon) = summary.message_horizon {
                    if (m.message.created_at, m.message.id) < horizon {
                        return false;
                    }
                }
                true
            })
            .cloned()
            .collect();

        let missing_read: Vec<AuthorizedDmRead> = self
            .read
            .entries
            .iter()
            .filter(|r| {
                if r.entry.last_message != [0u8; 32] {
                    if let Some(horizon) = summary.message_horizon {
                        if let Some(target) = self
                            .messages
                            .messages
                            .iter()
                            .find(|m| m.message.id == r.entry.last_message)
                        {
                            if (target.message.created_at, target.message.id) < horizon {
                                return false;
                            }
                        }
                    }
                }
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
            let my_sig = sig_digest(&self.generation.signature);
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
        };

        let delta = DmStateDeltaV1 {
            meta: need_meta.then(|| self.meta.clone()),
            members: (!missing_members.is_empty()).then_some(missing_members),
            invites: (!missing_invites.is_empty()).then_some(missing_invites),
            keys: (!missing_keys.is_empty()).then_some(missing_keys),
            messages: (!missing_messages.is_empty()).then_some(missing_messages),
            read: (!missing_read.is_empty()).then_some(missing_read),
            generation: missing_generation,
            meta_signature: if need_meta { self.meta_signature } else { None },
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

    pub fn apply_delta(
        &mut self,
        params: &DmParamsV1,
        delta: &DmStateDeltaV1,
    ) -> Result<(), String> {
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
        if let Some(incoming_sig) = delta.meta_signature {
            match next.meta_signature {
                None => next.meta_signature = Some(incoming_sig),
                Some(existing_sig) => {
                    if incoming_sig.to_bytes() < existing_sig.to_bytes() {
                        next.meta_signature = Some(incoming_sig);
                    }
                }
            }
        }

        if let Some(members) = &delta.members {
            next.merge_members(members)?;
        }
        if let Some(invites) = &delta.invites {
            next.merge_invites(invites)?;
        }
        if let Some(keys) = &delta.keys {
            next.merge_keys(keys)?;
        }
        if let Some(messages) = &delta.messages {
            next.merge_messages(messages)?;
        }
        if let Some(read) = &delta.read {
            next.merge_read(read)?;
        }
        if let Some(generation) = &delta.generation {
            next.merge_generation(generation)?;
        }
        // If message truncation evicted a message referenced by a read watermark,
        // prune the dangling read entry so verification stays consistent.
        let kept_msg_ids: HashSet<DmMessageId> = next
            .messages
            .messages
            .iter()
            .map(|m| m.message.id)
            .collect();
        next.read.entries.retain(|r| {
            r.entry.last_message == [0u8; 32] || kept_msg_ids.contains(&r.entry.last_message)
        });
        next.meta.state_version = next.derived_state_version();
        next.verify(params)?;
        *self = next;
        Ok(())
    }

    pub fn merge(&mut self, params: &DmParamsV1, other: &DmStateV1) -> Result<(), String> {
        if other.meta.conversation_id != self.meta.conversation_id {
            return Err("conversation id mismatch".to_string());
        }
        let delta = other.full_delta(other.meta.state_version);
        self.apply_delta(params, &delta)
    }

    fn merge_members(&mut self, incoming: &[AuthorizedDmMember]) -> Result<(), String> {
        for authorized in incoming {
            authorized.verify()?;
            let identity = authorized.member.identity;
            if let Some(existing) = self
                .members
                .members
                .iter_mut()
                .find(|existing| existing.member.identity == identity)
            {
                if authorized.member.version > existing.member.version {
                    if authorized.member.role != existing.member.role {
                        return Err("member role is immutable".to_string());
                    }
                    if authorized.member.joined_at != existing.member.joined_at {
                        return Err("member joined_at is immutable".to_string());
                    }
                    if authorized.member.conversation_id != existing.member.conversation_id {
                        return Err("member conversation_id is immutable".to_string());
                    }
                    if existing.member.left_at.is_some()
                        && authorized.member.left_at != existing.member.left_at
                    {
                        return Err("member left_at cannot be cleared or modified".to_string());
                    }
                    for old_dev in &existing.member.devices {
                        let Some(new_dev) = authorized
                            .member
                            .devices
                            .iter()
                            .find(|d| d.device.device_id == old_dev.device.device_id)
                        else {
                            return Err("member update cannot drop historical devices".to_string());
                        };
                        if new_dev.device.signing_key != old_dev.device.signing_key
                            || new_dev.device.created_at != old_dev.device.created_at
                        {
                            return Err("existing device identity fields are immutable".to_string());
                        }
                        if old_dev.device.revoked_at.is_some()
                            && new_dev.device.revoked_at != old_dev.device.revoked_at
                        {
                            return Err(
                                "revoked device cannot be un-revoked or modified".to_string(),
                            );
                        }
                    }
                    *existing = authorized.clone();
                } else if authorized.member.version == existing.member.version
                    && authorized.member != existing.member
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
                    for old_dev in &existing.member.devices {
                        if let Some(new_dev) = authorized
                            .member
                            .devices
                            .iter()
                            .find(|d| d.device.device_id == old_dev.device.device_id)
                        {
                            if new_dev.device.signing_key != old_dev.device.signing_key
                                || new_dev.device.created_at != old_dev.device.created_at
                            {
                                return Err(
                                    "existing device identity fields are immutable".to_string(),
                                );
                            }
                        }
                    }
                    // Total monotonic order so equal-version conflicts can never
                    // un-leave a member, un-revoke a device, or drop historical
                    // devices via a lower-sorting signature, while staying
                    // commutative across peers.
                    let rank = |m: &AuthorizedDmMember| {
                        let mut revoked: Vec<(DmDeviceId, std::cmp::Reverse<i64>)> = m
                            .member
                            .devices
                            .iter()
                            .filter_map(|d| {
                                d.device
                                    .revoked_at
                                    .map(|ts| (d.device.device_id, std::cmp::Reverse(ts)))
                            })
                            .collect();
                        revoked.sort_by_key(|(id, rev_ts)| (*id, rev_ts.0));
                        (
                            m.member.left_at.is_some(),
                            std::cmp::Reverse(m.member.left_at.unwrap_or(i64::MAX)),
                            revoked.len(),
                            revoked,
                            m.member.devices.len(),
                            std::cmp::Reverse(m.signature.to_bytes()),
                        )
                    };
                    if rank(authorized) > rank(existing) {
                        *existing = authorized.clone();
                    }
                }
            } else {
                self.members.members.push(authorized.clone());
            }
        }
        self.members
            .members
            .sort_by_key(|member| member.member.identity);
        Ok(())
    }

    fn merge_invites(&mut self, incoming: &[DmInvite]) -> Result<(), String> {
        for invite in incoming {
            let creator = self
                .member(&invite.created_by)
                .ok_or_else(|| "invite creator is not a member".to_string())?;
            if !matches!(creator.role, DmRole::Creator) {
                return Err("only the conversation creator can issue invites".to_string());
            }
            invite.verify(&creator.identity)?;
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
                            invite.signature.to_bytes(),
                        ) < (
                            existing_at,
                            existing.used_by,
                            existing.signature.to_bytes(),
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
                        if invite.signature.to_bytes() < existing.signature.to_bytes() {
                            *existing = invite.clone();
                        }
                    }
                }
            } else {
                self.invites.invites.push(invite.clone());
            }
        }
        self.invites.invites.sort_by_key(|invite| invite.invite_id);
        Ok(())
    }

    fn merge_keys(&mut self, incoming: &[AuthorizedSealedDmKey]) -> Result<(), String> {
        for authorized in incoming {
            let record = &authorized.record;
            if record.suite != KEY_SUITE_X25519_MLKEM768_XCHACHA20 {
                return Err("unsupported key suite".to_string());
            }
            if record.ciphertext.len() > MAX_KEY_CIPHERTEXT_BYTES {
                return Err("sealed key is too large".to_string());
            }
            if record.kem_ciphertext.is_empty()
                || record.kem_ciphertext.len() > MAX_KEM_CIPHERTEXT_BYTES
            {
                return Err("invalid ML-KEM ciphertext size".to_string());
            }
            let signer_vk = self.device_vk_any(&authorized.signer, record.sealed_at)?;
            authorized.verify(&signer_vk)?;
            if self.device(&record.member, &record.device).is_none() {
                return Err("sealed key targets a missing device".to_string());
            }
            if let Some(existing) = self.keys.keys.iter_mut().find(|existing| {
                existing.record.key_version == record.key_version
                    && existing.record.member == record.member
                    && existing.record.device == record.device
            }) {
                let take = record.sealed_at > existing.record.sealed_at
                    || (record.sealed_at == existing.record.sealed_at
                        && authorized.signature.to_bytes() < existing.signature.to_bytes());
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
        Ok(())
    }

    fn merge_messages(&mut self, incoming: &[AuthorizedDmMessage]) -> Result<(), String> {
        if incoming.len() > MAX_MESSAGES {
            return Err("message cap reached; create a new generation".to_string());
        }
        for authorized in incoming {
            if self
                .messages
                .messages
                .iter()
                .any(|existing| existing.message.id == authorized.message.id)
            {
                continue;
            }
            let message = &authorized.message;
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
            let vk = self.device_vk(&message.author, &message.device, message.created_at)?;
            authorized.verify(&vk)?;
            self.messages.messages.push(authorized.clone());
        }
        // Keep the newest MAX_MESSAGES by (created_at, id) descending, then
        // store in canonical ascending order.
        self.messages.messages.sort_by(|a, b| {
            (b.message.created_at, b.message.id).cmp(&(a.message.created_at, a.message.id))
        });
        self.messages.messages.truncate(MAX_MESSAGES);
        self.messages.messages.reverse();
        Ok(())
    }

    fn merge_read(&mut self, incoming: &[AuthorizedDmRead]) -> Result<(), String> {
        for authorized in incoming {
            let entry = &authorized.entry;
            let vk = self.device_vk(&entry.member, &entry.device, entry.updated_at)?;
            authorized.verify(&vk)?;
            if let Some(existing) = self.read.entries.iter_mut().find(|existing| {
                existing.entry.member == entry.member && existing.entry.device == entry.device
            }) {
                let take = entry.version > existing.entry.version
                    || (entry.version == existing.entry.version
                        && (entry.updated_at > existing.entry.updated_at
                            || (entry.updated_at == existing.entry.updated_at
                                && authorized.signature.to_bytes()
                                    < existing.signature.to_bytes())));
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
        Ok(())
    }

    fn merge_generation(&mut self, incoming: &DmGenerationV1) -> Result<(), String> {
        if incoming == &DmGenerationV1::default() {
            return Ok(());
        }
        let vk = self.device_vk_for_generation(&incoming.signer, incoming.closed_at)?;
        incoming.verify(&vk)?;
        if incoming.generation > self.generation.generation
            || (incoming.generation == self.generation.generation
                && incoming.signature.to_bytes() < self.generation.signature.to_bytes())
        {
            self.generation = incoming.clone();
        }
        Ok(())
    }
}
