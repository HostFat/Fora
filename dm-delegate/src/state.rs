//! Persistent DM state owned by the delegate.
//!
//! One entry per derived DM identity lets a device hold the DMs of several
//! Plaza profiles. Devices, conversation keys, index and block list are scoped
//! to the identity; operations remain pure and testable without a runtime.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use fora_dm_core::delegate::*;
use fora_dm_core::{
    device_id_from_vks, identity_id_from_seed, kem_secret_from_seed, sign_dm_join_proof,
    sign_meta, signing_key_set_from_seed, wipe_bytes, AlgId, AuthorizedDmDevice,
    AuthorizedDmMember, AuthorizedDmMessage, AuthorizedSealedDmKey, DmContractId, DmDevice,
    DmDeviceId, DmIdentityId, DmInvite, DmMember, DmMembersV1, DmMessage, DmMessageId, DmMetaV1,
    DmRole, DmStateV1, KemPublicKey, SealedDmKey, SharedKey, VerifyingKeySet,
    CONTENT_TYPE_ATTACHMENT, CONTENT_TYPE_SYSTEM, CONTENT_TYPE_TEXT, DM_KEM_CONTEXT,
    ENCAPS_COINS_LEN, KEY_SUITE_X25519_MLKEM768_XCHACHA20, MAX_MESSAGE_BYTES,
    MAX_MESSAGE_CIPHERTEXT_BYTES,
};
use serde::{Deserialize, Serialize};

const MAX_DELEGATE_IDENTITIES: usize = 64;
const MAX_DELEGATE_DEVICES: usize = 64;
const MAX_DELEGATE_CONVERSATIONS: usize = 2_048;
const MAX_DELEGATE_KEYS: usize = 4_096;
const MAX_DELEGATE_BLOCKED: usize = 1_024;
const MAX_DELEGATE_TITLE_BYTES: usize = 256;
const MAX_DELEGATE_DRAFT_BYTES: usize = 8_192;
const MAX_BACKUP_BYTES: usize = 4 * 1024 * 1024;
const MAX_SIGN_DOMAIN_BYTES: usize = 64;
const MAX_SIGN_PAYLOAD_BYTES: usize = 64 * 1024;
const DM_KEM_COINS_CONTEXT: &str = "fora-v2-dm-kem-coins";
const MIGRATED_KEM_SEED_CONTEXT: &str = "fora-v2-dm-migrated-kem-seed";

/// Stack-allocated 32-byte key wrapper that wipes its contents via volatile
/// writes on drop (including across early-return error paths).
struct ZeroizingKey([u8; 32]);

impl Drop for ZeroizingKey {
    fn drop(&mut self) {
        wipe_bytes(&mut self.0);
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LocalDevice {
    pub device: DmDevice,
    pub label: String,
    pub signing_seed: [u8; 32],
    pub kem_seed: [u8; 32],
}

impl std::fmt::Debug for LocalDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDevice")
            .field("device", &self.device)
            .field("label", &self.label)
            .field("signing_seed", &"<redacted>")
            .field("kem_seed", &"<redacted>")
            .finish()
    }
}

impl Drop for LocalDevice {
    fn drop(&mut self) {
        wipe_bytes(&mut self.signing_seed);
        wipe_bytes(&mut self.kem_seed);
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LocalKey {
    pub contract_key: DmContractId,
    pub key_version: u32,
    pub key: [u8; 32],
    pub created_at: i64,
}

impl std::fmt::Debug for LocalKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalKey")
            .field("contract_key", &self.contract_key)
            .field("key_version", &self.key_version)
            .field("key", &"<redacted>")
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl Drop for LocalKey {
    fn drop(&mut self) {
        wipe_bytes(&mut self.key);
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DmIdentityStateV1 {
    pub identity_seed: [u8; 32],
    /// Cached 32-byte `DmIdentityId` derived from `identity_seed` so identity
    /// lookup does not re-run ML-DSA-65 keygen on every delegate RPC.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_id: Option<DmIdentityId>,
    pub devices: Vec<LocalDevice>,
    pub conversations: Vec<DmConversationInfo>,
    pub keys: Vec<LocalKey>,
    pub blocked: Vec<DmIdentityId>,
}

impl std::fmt::Debug for DmIdentityStateV1 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmIdentityStateV1")
            .field("identity_seed", &"<redacted>")
            .field("devices", &self.devices.len())
            .field("conversations", &self.conversations.len())
            .field("keys", &self.keys.len())
            .field("blocked", &self.blocked.len())
            .finish()
    }
}

impl Drop for DmIdentityStateV1 {
    fn drop(&mut self) {
        wipe_bytes(&mut self.identity_seed);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DmDelegateStateV1 {
    #[serde(default)]
    pub storage_version: u16,
    pub version: u32,
    /// Last identity initialized on this device. Used by join links that open
    /// without a selected board.
    #[serde(default)]
    pub active_identity: Option<DmIdentityId>,
    pub identities: Vec<DmIdentityStateV1>,
}

impl Default for DmDelegateStateV1 {
    fn default() -> Self {
        Self {
            storage_version: DM_DELEGATE_STORAGE_VERSION,
            version: 0,
            active_identity: None,
            identities: Vec::new(),
        }
    }
}

// ---------------------------------------------------------------------------
// Legacy v2 storage & backup migration (Ed25519 + split X25519/ML-KEM -> v3)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct LegacyDmDeviceV2 {
    #[allow(dead_code)]
    device_id: DmDeviceId,
    #[allow(dead_code)]
    signing_key: [u8; 32],
    #[allow(dead_code)]
    x25519_pk: [u8; 32],
    #[allow(dead_code)]
    kem_ek: Vec<u8>,
    created_at: i64,
    revoked_at: Option<i64>,
}

#[derive(Deserialize)]
struct LegacyLocalDeviceV2 {
    device: LegacyDmDeviceV2,
    label: String,
    signing_seed: [u8; 32],
    x25519_seed: [u8; 32],
    kem_seed: Vec<u8>,
}

impl Drop for LegacyLocalDeviceV2 {
    fn drop(&mut self) {
        wipe_bytes(&mut self.signing_seed);
        wipe_bytes(&mut self.x25519_seed);
        wipe_bytes(&mut self.kem_seed);
    }
}

#[derive(Deserialize)]
struct LegacyIdentityStateV2 {
    identity_seed: [u8; 32],
    devices: Vec<LegacyLocalDeviceV2>,
    conversations: Vec<DmConversationInfo>,
    keys: Vec<LocalKey>,
    blocked: Vec<DmIdentityId>,
}

impl Drop for LegacyIdentityStateV2 {
    fn drop(&mut self) {
        wipe_bytes(&mut self.identity_seed);
    }
}

#[derive(Deserialize)]
struct LegacyDmDelegateStateV2 {
    version: u32,
    #[serde(default)]
    active_identity: Option<DmIdentityId>,
    identities: Vec<LegacyIdentityStateV2>,
}

#[derive(Deserialize)]
struct LegacyDmIdentityBackupV2 {
    identity_seed: [u8; 32],
    devices: Vec<LegacyLocalDeviceV2>,
    conversations: Vec<DmConversationInfo>,
    keys: Vec<DmKeyBackup>,
    blocked: Vec<DmIdentityId>,
}

impl Drop for LegacyDmIdentityBackupV2 {
    fn drop(&mut self) {
        wipe_bytes(&mut self.identity_seed);
    }
}

#[derive(Deserialize)]
struct LegacyDmBackupV2 {
    version: u16,
    identities: Vec<LegacyDmIdentityBackupV2>,
    #[serde(default)]
    active_identity: Option<DmIdentityId>,
}

fn derive_migrated_kem_seed(x25519_seed: &[u8; 32], kem_seed: &[u8]) -> [u8; 32] {
    let mut hasher = blake3::Hasher::new_derive_key(MIGRATED_KEM_SEED_CONTEXT);
    hasher.update(x25519_seed);
    hasher.update(kem_seed);
    *hasher.finalize().as_bytes()
}

fn migrate_legacy_device_v2(mut old: LegacyLocalDeviceV2) -> Option<LocalDevice> {
    // Revoked v2 devices already had their seeds wiped to all zeros and cannot
    // be re-derived into hybrid v3 keys.
    if old.signing_seed == [0u8; 32] {
        return None;
    }
    let mut kem_seed = derive_migrated_kem_seed(&old.x25519_seed, &old.kem_seed);
    let sks = signing_key_set_from_seed(&old.signing_seed);
    let verifying_keys = sks.verifying_keys();
    let device_id = device_id_from_vks(&verifying_keys);
    let kem_sk = kem_secret_from_seed(&kem_seed);
    let device = DmDevice {
        device_id,
        verifying_keys,
        kem_pk: kem_sk.public_key().clone(),
        created_at: old.device.created_at,
        revoked_at: old.device.revoked_at,
    };
    let (signing_seed, migrated_kem_seed) = if device.revoked_at.is_some() {
        ([0u8; 32], [0u8; 32])
    } else {
        (old.signing_seed, kem_seed)
    };
    wipe_bytes(&mut kem_seed);
    Some(LocalDevice {
        device,
        label: std::mem::take(&mut old.label),
        signing_seed,
        kem_seed: migrated_kem_seed,
    })
}

fn migrate_legacy_backup_v2(mut legacy: LegacyDmBackupV2) -> Result<DmBackupV1, String> {
    if legacy.identities.len() > MAX_DELEGATE_IDENTITIES {
        return Err("backup contains too many identities".to_string());
    }
    for old_id in &legacy.identities {
        if old_id.devices.len() > MAX_DELEGATE_DEVICES {
            return Err("backup contains too many devices".to_string());
        }
        if old_id.conversations.len() > MAX_DELEGATE_CONVERSATIONS {
            return Err("backup contains too many conversations".to_string());
        }
        if old_id.keys.len() > MAX_DELEGATE_KEYS {
            return Err("backup contains too many keys".to_string());
        }
        if old_id.blocked.len() > MAX_DELEGATE_BLOCKED {
            return Err("backup contains too many blocked identities".to_string());
        }
    }
    let mut identities = Vec::with_capacity(legacy.identities.len());
    for mut old_id in legacy.identities.drain(..) {
        let mut devices = Vec::new();
        for old_dev in old_id.devices.drain(..) {
            if let Some(migrated) = migrate_legacy_device_v2(old_dev) {
                devices.push(DmDeviceBackup {
                    device: migrated.device.clone(),
                    label: migrated.label.clone(),
                    signing_seed: migrated.signing_seed,
                    kem_seed: migrated.kem_seed,
                });
            }
        }
        identities.push(DmIdentityBackup {
            identity_seed: old_id.identity_seed,
            devices,
            conversations: std::mem::take(&mut old_id.conversations),
            keys: std::mem::take(&mut old_id.keys),
            blocked: std::mem::take(&mut old_id.blocked),
        });
    }
    let active_identity = legacy.active_identity.and_then(|old_active| {
        if identities
            .iter()
            .any(|id| identity_id_from_seed(&id.identity_seed) == old_active)
        {
            Some(old_active)
        } else {
            identities
                .last()
                .map(|id| identity_id_from_seed(&id.identity_seed))
        }
    });
    Ok(DmBackupV1 {
        version: DM_DELEGATE_STORAGE_VERSION,
        identities,
        active_identity,
    })
}

impl DmIdentityStateV1 {
    pub fn identity(&self) -> DmIdentityId {
        self.identity_id
            .unwrap_or_else(|| identity_id_from_seed(&self.identity_seed))
    }

    pub fn verifying_keys(&self) -> VerifyingKeySet {
        signing_key_set_from_seed(&self.identity_seed).verifying_keys()
    }

    fn device_infos(&self) -> Vec<DmDeviceInfo> {
        self.devices
            .iter()
            .map(|local| DmDeviceInfo {
                device: local.device.clone(),
                label: local.label.clone(),
            })
            .collect()
    }

    fn create_device(
        &mut self,
        label: String,
        signing_seed: [u8; 32],
        kem_seed: [u8; 32],
        created_at: i64,
    ) -> DmDelegateResponseMsg {
        if self.devices.len() >= MAX_DELEGATE_DEVICES {
            return DmDelegateResponseMsg::error("device cap reached");
        }
        if label.len() > 64 {
            return DmDelegateResponseMsg::error("device label is too long");
        }
        if signing_seed == [0u8; 32] || kem_seed == [0u8; 32] {
            return DmDelegateResponseMsg::error("device seeds must be non-zero");
        }
        let signing = signing_key_set_from_seed(&signing_seed);
        let verifying_keys = signing.verifying_keys();
        let device_id = device_id_from_vks(&verifying_keys);
        if self
            .devices
            .iter()
            .any(|local| local.device.device_id == device_id)
        {
            return DmDelegateResponseMsg::error("device already exists");
        }
        let kem_sk = kem_secret_from_seed(&kem_seed);
        let device = DmDevice {
            device_id,
            verifying_keys,
            kem_pk: kem_sk.public_key().clone(),
            created_at,
            revoked_at: None,
        };
        self.devices.push(LocalDevice {
            device: device.clone(),
            label: label.clone(),
            signing_seed,
            kem_seed,
        });
        DmDelegateResponseMsg::DeviceCreated { device, label }
    }

    fn revoke_device(
        &mut self,
        device_id: DmDeviceId,
        revoked_at: i64,
    ) -> (DmDelegateResponseMsg, bool) {
        let Some(local) = self
            .devices
            .iter_mut()
            .find(|local| local.device.device_id == device_id)
        else {
            return (DmDelegateResponseMsg::error("device not found"), false);
        };
        let mut mutated = false;
        if local.device.revoked_at.is_none() {
            local.device.revoked_at = Some(revoked_at);
            mutated = true;
        }
        if local.signing_seed != [0u8; 32] || local.kem_seed != [0u8; 32] {
            mutated = true;
        }
        wipe_bytes(&mut local.signing_seed);
        wipe_bytes(&mut local.kem_seed);
        (DmDelegateResponseMsg::Ok, mutated)
    }

    fn active_device(&self, device_id: &DmDeviceId) -> Result<&LocalDevice, &'static str> {
        let Some(local) = self
            .devices
            .iter()
            .find(|local| &local.device.device_id == device_id)
        else {
            return Err("device not found");
        };
        if local.device.revoked_at.is_some() {
            return Err("device is revoked");
        }
        Ok(local)
    }

    fn sign_identity(&self, domain: &[u8], bytes: &[u8]) -> DmDelegateResponseMsg {
        if domain.is_empty() || domain.len() > MAX_SIGN_DOMAIN_BYTES {
            return DmDelegateResponseMsg::error("signing domain length out of range");
        }
        if bytes.len() > MAX_SIGN_PAYLOAD_BYTES {
            return DmDelegateResponseMsg::error("signing payload is too large");
        }
        let sks = signing_key_set_from_seed(&self.identity_seed);
        match sks.sign(domain, bytes) {
            Ok(signature) => DmDelegateResponseMsg::Signature { signature },
            Err(error) => DmDelegateResponseMsg::error(format!("identity sign failed: {error}")),
        }
    }

    fn sign_device(
        &self,
        device_id: DmDeviceId,
        domain: &[u8],
        bytes: &[u8],
    ) -> DmDelegateResponseMsg {
        if domain.is_empty() || domain.len() > MAX_SIGN_DOMAIN_BYTES {
            return DmDelegateResponseMsg::error("signing domain length out of range");
        }
        if bytes.len() > MAX_SIGN_PAYLOAD_BYTES {
            return DmDelegateResponseMsg::error("signing payload is too large");
        }
        let local = match self.active_device(&device_id) {
            Ok(local) => local,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        let sks = signing_key_set_from_seed(&local.signing_seed);
        match sks.sign(domain, bytes) {
            Ok(signature) => DmDelegateResponseMsg::Signature { signature },
            Err(error) => DmDelegateResponseMsg::error(format!("device sign failed: {error}")),
        }
    }

    fn create_conversation_state(
        &self,
        device_id: DmDeviceId,
        conversation_id: [u8; 32],
        created_at: i64,
    ) -> DmDelegateResponseMsg {
        let local = match self.active_device(&device_id) {
            Ok(local) => local,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        let identity_sk = signing_key_set_from_seed(&self.identity_seed);
        let authorized_device =
            AuthorizedDmDevice::new(conversation_id, local.device.clone(), &identity_sk);
        let member = DmMember {
            identity: self.identity(),
            verifying_keys: identity_sk.verifying_keys(),
            version: 0,
            role: DmRole::Creator,
            joined_at: created_at,
            devices: vec![authorized_device],
            left_at: None,
            conversation_id,
            join_proof: None,
        };
        let meta = DmMetaV1 {
            conversation_id,
            created_at,
            state_version: 1,
            name: None,
        };
        let meta_signature = Some(sign_meta(&meta, &identity_sk));
        let state = DmStateV1 {
            meta,
            members: DmMembersV1 {
                members: vec![AuthorizedDmMember::new(member, &identity_sk)],
            },
            meta_signature,
            ..Default::default()
        };
        DmDelegateResponseMsg::StateCreated { state }
    }

    fn create_invite(
        &self,
        conversation_id: [u8; 32],
        invite_id: [u8; 32],
        token: [u8; 32],
        created_at: i64,
        expires_at: i64,
        bound_identity: Option<DmIdentityId>,
    ) -> DmDelegateResponseMsg {
        let identity_sk = signing_key_set_from_seed(&self.identity_seed);
        let invite = DmInvite::new(
            invite_id,
            conversation_id,
            &identity_sk,
            &token,
            created_at,
            expires_at,
            bound_identity,
        );
        DmDelegateResponseMsg::InviteCreated { invite }
    }

    fn create_join_member(
        &self,
        device_id: DmDeviceId,
        conversation_id: [u8; 32],
        join_token: Option<[u8; 32]>,
        created_at: i64,
    ) -> DmDelegateResponseMsg {
        let local = match self.active_device(&device_id) {
            Ok(local) => local,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        let identity_sk = signing_key_set_from_seed(&self.identity_seed);
        let authorized_device =
            AuthorizedDmDevice::new(conversation_id, local.device.clone(), &identity_sk);
        let identity = self.identity();
        let join_proof =
            join_token.map(|token| sign_dm_join_proof(&token, &conversation_id, &identity));
        let member = DmMember {
            identity,
            verifying_keys: identity_sk.verifying_keys(),
            version: 0,
            role: DmRole::Member,
            joined_at: created_at,
            devices: vec![authorized_device],
            left_at: None,
            conversation_id,
            join_proof,
        };
        DmDelegateResponseMsg::JoinMemberCreated {
            member: AuthorizedDmMember::new(member, &identity_sk),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn store_conversation_key(
        &mut self,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        key_version: u32,
        key: [u8; 32],
        peer: DmIdentityId,
        title: Option<String>,
        generation: u32,
        created_at: i64,
    ) -> (DmDelegateResponseMsg, bool) {
        if key == [0u8; 32] {
            return (
                DmDelegateResponseMsg::error("conversation key is empty"),
                false,
            );
        }
        if title
            .as_ref()
            .is_some_and(|t| t.len() > MAX_DELEGATE_TITLE_BYTES)
        {
            return (
                DmDelegateResponseMsg::error("conversation title is too long"),
                false,
            );
        }
        if let Err(error) = self.verify_known_conversation_id(contract_key, conversation_id) {
            return (DmDelegateResponseMsg::error(error), false);
        }
        let existing_key = self.keys.iter().find(|existing| {
            existing.contract_key == contract_key && existing.key_version == key_version
        });
        if let Some(existing) = existing_key {
            if existing.key != key {
                return (
                    DmDelegateResponseMsg::error(
                        "a different key already exists for this version",
                    ),
                    false,
                );
            }
        }
        let is_new_key = existing_key.is_none();
        let is_new_conversation = !self
            .conversations
            .iter()
            .any(|conversation| conversation.contract_key == contract_key);
        if is_new_key && self.keys.len() >= MAX_DELEGATE_KEYS {
            return (
                DmDelegateResponseMsg::error("conversation key cap reached"),
                false,
            );
        }
        if is_new_conversation && self.conversations.len() >= MAX_DELEGATE_CONVERSATIONS {
            return (
                DmDelegateResponseMsg::error("conversation cap reached"),
                false,
            );
        }
        if let Some(existing_conv) = self
            .conversations
            .iter()
            .find(|conversation| conversation.contract_key == contract_key)
        {
            if !existing_conv.key_versions.contains(&key_version)
                && existing_conv.key_versions.len() >= MAX_DELEGATE_KEYS
            {
                return (
                    DmDelegateResponseMsg::error("conversation key version cap reached"),
                    false,
                );
            }
        }
        let mut mutated = false;
        if is_new_key {
            self.keys.push(LocalKey {
                contract_key,
                key_version,
                key,
                created_at,
            });
            mutated = true;
        }

        if let Some(conversation) = self
            .conversations
            .iter_mut()
            .find(|conversation| conversation.contract_key == contract_key)
        {
            if !conversation.key_versions.contains(&key_version) {
                conversation.key_versions.push(key_version);
                conversation.key_versions.sort_unstable();
                mutated = true;
            }
            if conversation.conversation_id == [0u8; 32] && conversation_id != [0u8; 32] {
                conversation.conversation_id = conversation_id;
                mutated = true;
            }
            if conversation.peer != peer {
                conversation.peer = peer;
                mutated = true;
            }
            if let Some(new_title) = title {
                if conversation.title.as_deref() != Some(new_title.as_str()) {
                    conversation.title = Some(new_title);
                    mutated = true;
                }
            }
            let next_gen = conversation.generation.max(generation);
            if next_gen != conversation.generation {
                conversation.generation = next_gen;
                mutated = true;
            }
            let next_ts = conversation.last_message_at.max(created_at);
            if next_ts != conversation.last_message_at {
                conversation.last_message_at = next_ts;
                mutated = true;
            }
        } else {
            self.conversations.push(DmConversationInfo {
                contract_key,
                conversation_id,
                peer,
                title,
                generation,
                last_message_at: created_at,
                last_message_id: None,
                unread: 0,
                key_versions: vec![key_version],
                draft: None,
            });
            mutated = true;
        }
        (DmDelegateResponseMsg::Ok, mutated)
    }

    fn get_conversation_key(
        &self,
        contract_key: DmContractId,
        key_version: u32,
    ) -> DmDelegateResponseMsg {
        let key = self
            .keys
            .iter()
            .find(|key| key.contract_key == contract_key && key.key_version == key_version)
            .map(|key| key.key);
        DmDelegateResponseMsg::ConversationKey {
            key,
            key_version: Some(key_version),
        }
    }

    fn get_latest_conversation_key(&self, contract_key: DmContractId) -> DmDelegateResponseMsg {
        let latest = self
            .keys
            .iter()
            .filter(|key| key.contract_key == contract_key)
            .max_by_key(|key| key.key_version);
        DmDelegateResponseMsg::ConversationKey {
            key: latest.map(|key| key.key),
            key_version: latest.map(|key| key.key_version),
        }
    }

    fn sorted_conversations(&self) -> Vec<DmConversationInfo> {
        let mut conversations = self.conversations.clone();
        conversations.sort_by_key(|conversation| std::cmp::Reverse(conversation.last_message_at));
        conversations
    }

    fn update_read(
        &mut self,
        contract_key: DmContractId,
        last_message: DmMessageId,
        unread: u32,
        updated_at: i64,
    ) -> (DmDelegateResponseMsg, bool) {
        let Some(conversation) = self
            .conversations
            .iter_mut()
            .find(|conversation| conversation.contract_key == contract_key)
        else {
            return (DmDelegateResponseMsg::error("conversation not found"), false);
        };
        let next_ts = conversation.last_message_at.max(updated_at);
        let mutated = conversation.last_message_id != Some(last_message)
            || conversation.unread != unread
            || conversation.last_message_at != next_ts;
        conversation.last_message_id = Some(last_message);
        conversation.unread = unread;
        conversation.last_message_at = next_ts;
        (DmDelegateResponseMsg::Ok, mutated)
    }

    fn set_draft(
        &mut self,
        contract_key: DmContractId,
        draft: Option<String>,
    ) -> (DmDelegateResponseMsg, bool) {
        if draft
            .as_ref()
            .is_some_and(|text| text.len() > MAX_DELEGATE_DRAFT_BYTES)
        {
            return (DmDelegateResponseMsg::error("draft is too large"), false);
        }
        let Some(conversation) = self
            .conversations
            .iter_mut()
            .find(|conversation| conversation.contract_key == contract_key)
        else {
            return (DmDelegateResponseMsg::error("conversation not found"), false);
        };
        let normalized = draft.filter(|draft| !draft.is_empty());
        let mutated = conversation.draft != normalized;
        conversation.draft = normalized;
        (DmDelegateResponseMsg::Ok, mutated)
    }

    fn set_blocked(&mut self, target: DmIdentityId, blocked: bool) -> (DmDelegateResponseMsg, bool) {
        let mut mutated = false;
        if blocked {
            if !self.blocked.contains(&target) {
                if self.blocked.len() >= MAX_DELEGATE_BLOCKED {
                    return (
                        DmDelegateResponseMsg::error("blocked identity cap reached"),
                        false,
                    );
                }
                self.blocked.push(target);
                self.blocked.sort_unstable();
                mutated = true;
            }
        } else {
            let before = self.blocked.len();
            self.blocked.retain(|existing| *existing != target);
            mutated = self.blocked.len() != before;
        }
        (DmDelegateResponseMsg::Ok, mutated)
    }

    fn remove_conversation(&mut self, contract_key: DmContractId) -> (DmDelegateResponseMsg, bool) {
        let conv_before = self.conversations.len();
        let keys_before = self.keys.len();
        self.conversations
            .retain(|conversation| conversation.contract_key != contract_key);
        self.keys
            .retain(|key| key.contract_key != contract_key);
        let mutated =
            self.conversations.len() != conv_before || self.keys.len() != keys_before;
        (DmDelegateResponseMsg::Ok, mutated)
    }

    fn key_for(&self, contract_key: DmContractId, key_version: u32) -> Option<ZeroizingKey> {
        self.keys
            .iter()
            .find(|key| key.contract_key == contract_key && key.key_version == key_version)
            .map(|key| ZeroizingKey(key.key))
    }

    fn verify_known_conversation_id(
        &self,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
    ) -> Result<(), &'static str> {
        if let Some(conv) = self
            .conversations
            .iter()
            .find(|c| c.contract_key == contract_key)
        {
            if conv.conversation_id != [0u8; 32] && conv.conversation_id != conversation_id {
                return Err("conversation_id does not match stored conversation");
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_conversation_key(
        &self,
        sealer_device: DmDeviceId,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        key_version: u32,
        target_member: DmIdentityId,
        target_device: DmDeviceId,
        target_kem_pk: &KemPublicKey,
        nonce: [u8; 24],
        sealed_at: i64,
    ) -> DmDelegateResponseMsg {
        if nonce == [0u8; 24] {
            return DmDelegateResponseMsg::error("nonce must be non-zero");
        }
        if target_kem_pk.alg() != AlgId::X25519_ML_KEM_768 {
            return DmDelegateResponseMsg::error("unsupported target KEM algorithm");
        }
        if let Err(error) = self.verify_known_conversation_id(contract_key, conversation_id) {
            return DmDelegateResponseMsg::error(error);
        }
        let Some(key) = self.key_for(contract_key, key_version) else {
            return DmDelegateResponseMsg::error("conversation key not found");
        };
        let sealer = match self.active_device(&sealer_device) {
            Ok(device) => device,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        let mut coins = derive_dm_kem_coins(
            &sealer.signing_seed,
            target_kem_pk,
            &contract_key,
            key_version,
            &target_member,
            &target_device,
            &nonce,
        );
        let encap = freenet_crypto::encapsulate(target_kem_pk, &coins, DM_KEM_CONTEXT);
        wipe_bytes(&mut coins);
        let (kem_ciphertext, shared_key) = match encap {
            Ok(pair) => pair,
            Err(error) => {
                return DmDelegateResponseMsg::error(format!("KEM encapsulate failed: {error}"));
            }
        };
        let sealed = match seal_key_bytes(
            &key.0,
            &shared_key,
            &sealed_key_aad(
                contract_key,
                conversation_id,
                key_version,
                target_member,
                target_device,
            ),
            &nonce,
        ) {
            Ok(sealed) => sealed,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        let record = SealedDmKey {
            conversation_id,
            key_version,
            member: target_member,
            device: target_device,
            suite: KEY_SUITE_X25519_MLKEM768_XCHACHA20,
            kem_ciphertext,
            ciphertext: sealed,
            nonce,
            sealed_at,
        };
        let authorized =
            AuthorizedSealedDmKey::new(record, &signing_key_set_from_seed(&sealer.signing_seed));
        DmDelegateResponseMsg::SealedKey { key: authorized }
    }

    fn open_conversation_key(
        &mut self,
        device_id: DmDeviceId,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        signer_vks: &VerifyingKeySet,
        authorized: &AuthorizedSealedDmKey,
    ) -> (DmDelegateResponseMsg, bool) {
        if let Err(error) = self.verify_known_conversation_id(contract_key, conversation_id) {
            return (DmDelegateResponseMsg::error(error), false);
        }
        if let Err(error) = authorized.verify(signer_vks) {
            return (
                DmDelegateResponseMsg::error(format!("invalid sealed key signature: {error}")),
                false,
            );
        }
        let record = &authorized.record;
        if record.conversation_id != conversation_id {
            return (
                DmDelegateResponseMsg::error("sealed key belongs to another conversation"),
                false,
            );
        }
        if record.member != self.identity() || record.device != device_id {
            return (
                DmDelegateResponseMsg::error("sealed key targets another device"),
                false,
            );
        }
        if record.suite != KEY_SUITE_X25519_MLKEM768_XCHACHA20 {
            return (
                DmDelegateResponseMsg::error("unsupported sealed key suite"),
                false,
            );
        }
        let device = match self.active_device(&device_id) {
            Ok(device) => device,
            Err(error) => return (DmDelegateResponseMsg::error(error), false),
        };
        let kem_sk = kem_secret_from_seed(&device.kem_seed);
        let shared_key = match kem_sk.decapsulate(&record.kem_ciphertext, DM_KEM_CONTEXT) {
            Ok(shared) => shared,
            Err(error) => {
                return (
                    DmDelegateResponseMsg::error(format!("KEM decapsulate failed: {error}")),
                    false,
                );
            }
        };
        let key = match open_key_bytes(
            &record.ciphertext,
            &shared_key,
            &sealed_key_aad(
                contract_key,
                conversation_id,
                record.key_version,
                record.member,
                record.device,
            ),
            &record.nonce,
        ) {
            Ok(key) => key,
            Err(error) => return (DmDelegateResponseMsg::error(error), false),
        };
        if key.0 == [0u8; 32] {
            return (
                DmDelegateResponseMsg::error("opened conversation key is empty"),
                false,
            );
        }
        let key_version_needs_insert = self
            .conversations
            .iter()
            .find(|c| c.contract_key == contract_key)
            .is_some_and(|c| !c.key_versions.contains(&record.key_version));
        if key_version_needs_insert
            && self
                .conversations
                .iter()
                .find(|c| c.contract_key == contract_key)
                .is_some_and(|c| c.key_versions.len() >= MAX_DELEGATE_KEYS)
        {
            return (
                DmDelegateResponseMsg::error("conversation key version cap reached"),
                false,
            );
        }
        let mut mutated = false;
        if let Some(existing) = self.key_for(contract_key, record.key_version) {
            if existing.0 != key.0 {
                return (
                    DmDelegateResponseMsg::error(
                        "a different key is already stored for this version",
                    ),
                    false,
                );
            }
        } else {
            if self.keys.len() >= MAX_DELEGATE_KEYS {
                return (
                    DmDelegateResponseMsg::error("conversation key cap reached"),
                    false,
                );
            }
            self.keys.push(LocalKey {
                contract_key,
                key_version: record.key_version,
                key: key.0,
                created_at: record.sealed_at,
            });
            mutated = true;
        }
        if let Some(conversation) = self
            .conversations
            .iter_mut()
            .find(|c| c.contract_key == contract_key)
        {
            if !conversation.key_versions.contains(&record.key_version) {
                conversation.key_versions.push(record.key_version);
                conversation.key_versions.sort_unstable();
                mutated = true;
            }
        }
        (
            DmDelegateResponseMsg::ConversationKey {
                key: Some(key.0),
                key_version: Some(record.key_version),
            },
            mutated,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn encrypt_message(
        &self,
        device_id: DmDeviceId,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        part: u32,
        key_version: u32,
        plaintext: &[u8],
        content_type: u16,
        reply_to: Option<DmMessageId>,
        created_at: i64,
        nonce: [u8; 24],
    ) -> DmDelegateResponseMsg {
        if nonce == [0u8; 24] {
            return DmDelegateResponseMsg::error("message nonce must be non-zero");
        }
        if plaintext.len() > MAX_MESSAGE_BYTES {
            return DmDelegateResponseMsg::error("message plaintext is too large");
        }
        if let Err(error) = self.verify_known_conversation_id(contract_key, conversation_id) {
            return DmDelegateResponseMsg::error(error);
        }
        let Some(key) = self.key_for(contract_key, key_version) else {
            return DmDelegateResponseMsg::error("conversation key not found");
        };
        if !(CONTENT_TYPE_TEXT..=CONTENT_TYPE_ATTACHMENT).contains(&content_type) {
            return DmDelegateResponseMsg::error("unsupported content type");
        }
        let device = match self.active_device(&device_id) {
            Ok(device) => device,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        let author = self.identity();
        let aad = message_aad(
            contract_key,
            conversation_id,
            part,
            author,
            device_id,
            key_version,
            created_at,
            content_type,
            reply_to,
        );
        let ciphertext = match encrypt_bytes(&key.0, plaintext, &aad, &nonce) {
            Ok(ciphertext) => ciphertext,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        if ciphertext.len() > MAX_MESSAGE_CIPHERTEXT_BYTES {
            return DmDelegateResponseMsg::error("message ciphertext is too large");
        }
        let message = DmMessage {
            id: [0u8; 32],
            conversation_id,
            part,
            author,
            device: device_id,
            key_version,
            created_at,
            content_type,
            ciphertext,
            nonce,
            reply_to,
            declared_len: plaintext.len() as u32,
        };
        let authorized =
            AuthorizedDmMessage::new(message, &signing_key_set_from_seed(&device.signing_seed));
        DmDelegateResponseMsg::MessageCreated {
            message: authorized,
        }
    }

    fn decrypt_message(
        &self,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        part: u32,
        device_vks: &VerifyingKeySet,
        message: &AuthorizedDmMessage,
    ) -> DmDelegateResponseMsg {
        if let Err(error) = self.verify_known_conversation_id(contract_key, conversation_id) {
            return DmDelegateResponseMsg::error(error);
        }
        if let Err(error) = message.verify(device_vks) {
            return DmDelegateResponseMsg::error(format!("invalid message signature: {error}"));
        }
        if message.message.conversation_id != conversation_id {
            return DmDelegateResponseMsg::error("message belongs to another conversation");
        }
        if message.message.part != part {
            return DmDelegateResponseMsg::error("message belongs to another conversation part");
        }
        let Some(key) = self.key_for(contract_key, message.message.key_version) else {
            return DmDelegateResponseMsg::error("conversation key not found");
        };
        if !matches!(
            message.message.content_type,
            CONTENT_TYPE_TEXT | CONTENT_TYPE_SYSTEM | CONTENT_TYPE_ATTACHMENT
        ) {
            return DmDelegateResponseMsg::error("unsupported content type");
        }
        let aad = message_aad(
            contract_key,
            conversation_id,
            part,
            message.message.author,
            message.message.device,
            message.message.key_version,
            message.message.created_at,
            message.message.content_type,
            message.message.reply_to,
        );
        match decrypt_bytes(
            &key.0,
            &message.message.ciphertext,
            &aad,
            &message.message.nonce,
        ) {
            Ok(bytes) => DmDelegateResponseMsg::Plaintext { bytes },
            Err(error) => DmDelegateResponseMsg::error(error),
        }
    }

    fn to_backup(&self) -> DmIdentityBackup {
        DmIdentityBackup {
            identity_seed: self.identity_seed,
            devices: self
                .devices
                .iter()
                .map(|local| DmDeviceBackup {
                    device: local.device.clone(),
                    label: local.label.clone(),
                    signing_seed: local.signing_seed,
                    kem_seed: local.kem_seed,
                })
                .collect(),
            conversations: self.conversations.clone(),
            keys: self
                .keys
                .iter()
                .map(|key| DmKeyBackup {
                    contract_key: key.contract_key,
                    key_version: key.key_version,
                    key: key.key,
                    created_at: key.created_at,
                })
                .collect(),
            blocked: self.blocked.clone(),
        }
    }

    fn merge_backup(&mut self, mut backup: DmIdentityBackup) -> Result<(), String> {
        if backup.devices.len() > MAX_DELEGATE_DEVICES {
            return Err("backup contains too many devices".to_string());
        }
        if backup.conversations.len() > MAX_DELEGATE_CONVERSATIONS {
            return Err("backup contains too many conversations".to_string());
        }
        if backup.keys.len() > MAX_DELEGATE_KEYS {
            return Err("backup contains too many keys".to_string());
        }
        if backup.blocked.len() > MAX_DELEGATE_BLOCKED {
            return Err("backup contains too many blocked identities".to_string());
        }
        for mut device in backup.devices.drain(..) {
            if device.label.len() > 64 {
                return Err("backup device label is too long".to_string());
            }
            if device.device.device_id != device_id_from_vks(&device.device.verifying_keys) {
                return Err("backup device id does not match verifying keys".to_string());
            }
            if device.device.kem_pk.alg() != AlgId::X25519_ML_KEM_768 {
                return Err("backup device has unsupported KEM algorithm".to_string());
            }
            device
                .device
                .kem_pk
                .validate()
                .map_err(|error| format!("backup device has invalid KEM public key: {error}"))?;
            if device.device.revoked_at.is_none() {
                if device.signing_seed == [0u8; 32] || device.kem_seed == [0u8; 32] {
                    return Err("backup device seeds must be non-zero".to_string());
                }
                let derived_vks = signing_key_set_from_seed(&device.signing_seed).verifying_keys();
                if derived_vks != device.device.verifying_keys {
                    return Err(
                        "backup device signing seed does not match verifying keys".to_string()
                    );
                }
                let derived_kem = kem_secret_from_seed(&device.kem_seed);
                if *derived_kem.public_key() != device.device.kem_pk {
                    return Err("backup device KEM seed does not match public key".to_string());
                }
            }
            if let Some(existing) = self
                .devices
                .iter_mut()
                .find(|local| local.device.device_id == device.device.device_id)
            {
                if let Some(backup_revoked_at) = device.device.revoked_at {
                    existing.device.revoked_at = Some(match existing.device.revoked_at {
                        Some(local_ts) => local_ts.min(backup_revoked_at),
                        None => backup_revoked_at,
                    });
                    wipe_bytes(&mut existing.signing_seed);
                    wipe_bytes(&mut existing.kem_seed);
                }
            } else {
                if self.devices.len() >= MAX_DELEGATE_DEVICES {
                    return Err("device cap reached during backup import".to_string());
                }
                let (signing_seed, kem_seed) = if device.device.revoked_at.is_some() {
                    ([0u8; 32], [0u8; 32])
                } else {
                    (device.signing_seed, device.kem_seed)
                };
                self.devices.push(LocalDevice {
                    device: device.device.clone(),
                    label: std::mem::take(&mut device.label),
                    signing_seed,
                    kem_seed,
                });
            }
        }
        for key in backup.keys.drain(..) {
            if key.key == [0u8; 32] {
                return Err("backup contains an empty conversation key".to_string());
            }
            if let Some(existing) = self.keys.iter().find(|existing| {
                existing.contract_key == key.contract_key && existing.key_version == key.key_version
            }) {
                if existing.key != key.key {
                    return Err(
                        "backup contains a conflicting conversation key for an existing version"
                            .to_string(),
                    );
                }
            } else {
                if self.keys.len() >= MAX_DELEGATE_KEYS {
                    return Err("key cap reached during backup import".to_string());
                }
                self.keys.push(LocalKey {
                    contract_key: key.contract_key,
                    key_version: key.key_version,
                    key: key.key,
                    created_at: key.created_at,
                });
            }
        }
        for conversation in backup.conversations.drain(..) {
            if conversation
                .title
                .as_ref()
                .is_some_and(|t| t.len() > MAX_DELEGATE_TITLE_BYTES)
            {
                return Err("backup conversation title is too long".to_string());
            }
            if conversation
                .draft
                .as_ref()
                .is_some_and(|d| d.len() > MAX_DELEGATE_DRAFT_BYTES)
            {
                return Err("backup conversation draft is too large".to_string());
            }
            if conversation.key_versions.len() > MAX_DELEGATE_KEYS {
                return Err("backup conversation has too many key versions".to_string());
            }
            if let Some(existing) = self
                .conversations
                .iter_mut()
                .find(|existing| existing.contract_key == conversation.contract_key)
            {
                if existing.conversation_id != [0u8; 32]
                    && conversation.conversation_id != [0u8; 32]
                    && existing.conversation_id != conversation.conversation_id
                {
                    return Err(
                        "backup conversation_id conflicts with an existing conversation".to_string(),
                    );
                }
                let merged_conversation_id = if existing.conversation_id != [0u8; 32] {
                    existing.conversation_id
                } else {
                    conversation.conversation_id
                };
                let mut merged_versions = existing.key_versions.clone();
                for version in &conversation.key_versions {
                    if !merged_versions.contains(version) {
                        if merged_versions.len() >= MAX_DELEGATE_KEYS {
                            return Err(
                                "conversation key version cap reached during backup import"
                                    .to_string(),
                            );
                        }
                        merged_versions.push(*version);
                    }
                }
                merged_versions.sort_unstable();
                let merged_generation = existing.generation.max(conversation.generation);

                if conversation.last_message_at > existing.last_message_at {
                    let prev_title = existing.title.take();
                    let prev_draft = existing.draft.take();
                    *existing = conversation;
                    if existing.title.is_none() {
                        existing.title = prev_title;
                    }
                    if existing.draft.is_none() {
                        existing.draft = prev_draft;
                    }
                } else {
                    if existing.title.is_none() {
                        existing.title = conversation.title;
                    }
                    if existing.draft.is_none() {
                        existing.draft = conversation.draft;
                    }
                }
                existing.conversation_id = merged_conversation_id;
                existing.generation = merged_generation;
                existing.key_versions = merged_versions;
            } else {
                if self.conversations.len() >= MAX_DELEGATE_CONVERSATIONS {
                    return Err("conversation cap reached during backup import".to_string());
                }
                let mut conv = conversation;
                conv.key_versions.sort_unstable();
                conv.key_versions.dedup();
                self.conversations.push(conv);
            }
        }
        for identity in backup.blocked.drain(..) {
            if !self.blocked.contains(&identity) {
                if self.blocked.len() >= MAX_DELEGATE_BLOCKED {
                    return Err("blocked identity cap reached during backup import".to_string());
                }
                self.blocked.push(identity);
            }
        }
        self.blocked.sort_unstable();
        Ok(())
    }
}

impl DmDelegateStateV1 {
    pub fn identity(&self, identity: &DmIdentityId) -> Option<&DmIdentityStateV1> {
        self.identities
            .iter()
            .find(|state| &state.identity() == identity)
    }

    fn identity_mut(&mut self, identity: &DmIdentityId) -> Option<&mut DmIdentityStateV1> {
        self.identities
            .iter_mut()
            .find(|state| &state.identity() == identity)
    }

    fn require_identity(
        &mut self,
        identity: &DmIdentityId,
    ) -> Result<&mut DmIdentityStateV1, &'static str> {
        self.identity_mut(identity)
            .ok_or("DM identity is not initialized")
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        if let Err(error) = ciborium::ser::into_writer(self, &mut bytes) {
            wipe_bytes(&mut bytes);
            return Err(format!("encode delegate state: {error}"));
        }
        Ok(bytes)
    }

    /// Decode persisted delegate state, migrating v2 (Ed25519 + split X25519/ML-KEM)
    /// records to v3 (`freenet-crypto` hybrid keys re-derived from persisted seeds).
    /// Returns `(state, migrated)`.
    pub fn decode_with_migration(bytes: &[u8]) -> Result<(Self, bool), String> {
        match ciborium::de::from_reader::<Self, _>(bytes) {
            Ok(mut state) => {
                if state.storage_version > DM_DELEGATE_STORAGE_VERSION {
                    return Err(format!(
                        "unsupported delegate state storage_version {} (max supported {})",
                        state.storage_version, DM_DELEGATE_STORAGE_VERSION
                    ));
                }
                if state.storage_version == DM_DELEGATE_STORAGE_VERSION {
                    return Ok((state, false));
                }
                // Decoded as v3 only because no v2 device entries were present;
                // populate cached identity IDs, remap legacy Ed25519 `active_identity`
                // if needed, and bump storage_version.
                for id_state in &mut state.identities {
                    id_state.identity_id = Some(identity_id_from_seed(&id_state.identity_seed));
                }
                if let Some(active) = state.active_identity {
                    if state.identity(&active).is_none() {
                        state.active_identity = state.identities.last().map(|s| s.identity());
                    }
                }
                state.storage_version = DM_DELEGATE_STORAGE_VERSION;
                Ok((state, true))
            }
            Err(v3_error) => match ciborium::de::from_reader::<LegacyDmDelegateStateV2, _>(bytes) {
                Ok(mut legacy) => {
                    let mut identities = Vec::with_capacity(legacy.identities.len());
                    for mut old_id in legacy.identities.drain(..) {
                        let mut devices = Vec::new();
                        for old_dev in old_id.devices.drain(..) {
                            if let Some(migrated) = migrate_legacy_device_v2(old_dev) {
                                devices.push(migrated);
                            }
                        }
                        identities.push(DmIdentityStateV1 {
                            identity_seed: old_id.identity_seed,
                            identity_id: Some(identity_id_from_seed(&old_id.identity_seed)),
                            devices,
                            conversations: std::mem::take(&mut old_id.conversations),
                            keys: std::mem::take(&mut old_id.keys),
                            blocked: std::mem::take(&mut old_id.blocked),
                        });
                    }
                    let active_identity = legacy.active_identity.and_then(|old_active| {
                        if identities.iter().any(|s| s.identity() == old_active) {
                            Some(old_active)
                        } else {
                            identities.last().map(|s| s.identity())
                        }
                    });
                    Ok((
                        Self {
                            storage_version: DM_DELEGATE_STORAGE_VERSION,
                            version: legacy.version,
                            active_identity,
                            identities,
                        },
                        true,
                    ))
                }
                Err(_) => Err(format!("decode delegate state: {v3_error}")),
            },
        }
    }

    #[cfg(test)]
    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        Self::decode_with_migration(bytes).map(|(state, _)| state)
    }

    #[cfg(test)]
    pub fn apply(&mut self, request: DmDelegateRequestMsg) -> DmDelegateResponseMsg {
        self.apply_with_dirty(request).0
    }

    /// Apply a delegate request, unconditionally wiping any secret-carrying
    /// request buffers afterwards. Returns `(response, dirty)` where `dirty`
    /// indicates whether persisted state was mutated.
    pub fn apply_with_dirty(
        &mut self,
        mut request: DmDelegateRequestMsg,
    ) -> (DmDelegateResponseMsg, bool) {
        let result = self.apply_request_mut(&mut request);
        request.wipe_secrets();
        result
    }

    fn apply_request_mut(
        &mut self,
        request: &mut DmDelegateRequestMsg,
    ) -> (DmDelegateResponseMsg, bool) {
        match request {
            DmDelegateRequestMsg::GetActiveIdentity => (
                DmDelegateResponseMsg::ActiveIdentity {
                    identity: self.active_identity,
                },
                false,
            ),
            DmDelegateRequestMsg::GetStatus { identity } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    DmDelegateResponseMsg::Status {
                        identity: *identity,
                        verifying_keys: state.verifying_keys(),
                        devices: state.device_infos(),
                        conversations: state.conversations.len(),
                        blocked: state.blocked.len(),
                    },
                    false,
                )
            }
            DmDelegateRequestMsg::Reset { identity } => {
                let mut mutated = false;
                if let Some(identity) = *identity {
                    let before = self.identities.len();
                    self.identities.retain(|state| state.identity() != identity);
                    if self.identities.len() != before {
                        mutated = true;
                    }
                    if self.active_identity == Some(identity) {
                        self.active_identity = None;
                        mutated = true;
                    }
                } else {
                    if !self.identities.is_empty() || self.active_identity.is_some() {
                        mutated = true;
                    }
                    self.identities.clear();
                    self.active_identity = None;
                }
                if mutated {
                    self.version = self.version.wrapping_add(1);
                }
                (DmDelegateResponseMsg::Ok, mutated)
            }
            DmDelegateRequestMsg::InitIdentity { identity_seed } => {
                if *identity_seed == [0u8; 32] {
                    return (
                        DmDelegateResponseMsg::error("DM identity seed must be non-zero"),
                        false,
                    );
                }
                let identity = identity_id_from_seed(identity_seed);
                let mut mutated = false;
                if let Some(existing) = self.identity(&identity) {
                    if existing.identity_seed != *identity_seed {
                        return (
                            DmDelegateResponseMsg::error(
                                "DM identity seed does not match the stored identity",
                            ),
                            false,
                        );
                    }
                } else {
                    if self.identities.len() >= MAX_DELEGATE_IDENTITIES {
                        return (DmDelegateResponseMsg::error("identity cap reached"), false);
                    }
                    self.identities.push(DmIdentityStateV1 {
                        identity_seed: *identity_seed,
                        identity_id: Some(identity),
                        devices: Vec::new(),
                        conversations: Vec::new(),
                        keys: Vec::new(),
                        blocked: Vec::new(),
                    });
                    mutated = true;
                }
                if self.active_identity != Some(identity) {
                    self.active_identity = Some(identity);
                    mutated = true;
                }
                if mutated {
                    self.version = self.version.wrapping_add(1);
                }
                (DmDelegateResponseMsg::Ok, mutated)
            }
            DmDelegateRequestMsg::CreateDevice {
                identity,
                label,
                signing_seed,
                kem_seed,
                created_at,
            } => {
                let state = match self.require_identity(identity) {
                    Ok(state) => state,
                    Err(error) => return (DmDelegateResponseMsg::error(error), false),
                };
                let response = state.create_device(
                    std::mem::take(label),
                    *signing_seed,
                    *kem_seed,
                    *created_at,
                );
                let dirty = matches!(response, DmDelegateResponseMsg::DeviceCreated { .. });
                if dirty {
                    self.version = self.version.wrapping_add(1);
                }
                (response, dirty)
            }
            DmDelegateRequestMsg::ListDevices { identity } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    DmDelegateResponseMsg::Devices {
                        devices: state.device_infos(),
                    },
                    false,
                )
            }
            DmDelegateRequestMsg::RevokeDevice {
                identity,
                device_id,
                revoked_at,
            } => {
                let state = match self.require_identity(identity) {
                    Ok(state) => state,
                    Err(error) => return (DmDelegateResponseMsg::error(error), false),
                };
                let (response, dirty) = state.revoke_device(*device_id, *revoked_at);
                if dirty {
                    self.version = self.version.wrapping_add(1);
                }
                (response, dirty)
            }
            DmDelegateRequestMsg::SignIdentity {
                identity,
                domain,
                bytes,
            } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (state.sign_identity(domain, bytes), false)
            }
            DmDelegateRequestMsg::SignDevice {
                identity,
                device_id,
                domain,
                bytes,
            } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (state.sign_device(*device_id, domain, bytes), false)
            }
            DmDelegateRequestMsg::CreateConversation {
                identity,
                device_id,
                conversation_id,
                created_at,
            } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    state.create_conversation_state(*device_id, *conversation_id, *created_at),
                    false,
                )
            }
            DmDelegateRequestMsg::CreateInvite {
                identity,
                conversation_id,
                invite_id,
                token,
                created_at,
                expires_at,
                bound_identity,
            } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    state.create_invite(
                        *conversation_id,
                        *invite_id,
                        *token,
                        *created_at,
                        *expires_at,
                        *bound_identity,
                    ),
                    false,
                )
            }
            DmDelegateRequestMsg::CreateJoinMember {
                identity,
                device_id,
                conversation_id,
                join_token,
                created_at,
            } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    state.create_join_member(*device_id, *conversation_id, *join_token, *created_at),
                    false,
                )
            }
            DmDelegateRequestMsg::StoreConversationKey {
                identity,
                contract_key,
                conversation_id,
                key_version,
                key,
                peer,
                title,
                generation,
                created_at,
            } => {
                let state = match self.require_identity(identity) {
                    Ok(state) => state,
                    Err(error) => return (DmDelegateResponseMsg::error(error), false),
                };
                let (response, dirty) = state.store_conversation_key(
                    *contract_key,
                    *conversation_id,
                    *key_version,
                    *key,
                    *peer,
                    title.take(),
                    *generation,
                    *created_at,
                );
                if dirty {
                    self.version = self.version.wrapping_add(1);
                }
                (response, dirty)
            }
            DmDelegateRequestMsg::GetConversationKey {
                identity,
                contract_key,
                key_version,
            } => (
                match self.identity(identity) {
                    Some(state) => state.get_conversation_key(*contract_key, *key_version),
                    None => DmDelegateResponseMsg::error("DM identity is not initialized"),
                },
                false,
            ),
            DmDelegateRequestMsg::GetLatestConversationKey {
                identity,
                contract_key,
            } => (
                match self.identity(identity) {
                    Some(state) => state.get_latest_conversation_key(*contract_key),
                    None => DmDelegateResponseMsg::error("DM identity is not initialized"),
                },
                false,
            ),
            DmDelegateRequestMsg::ListConversations { identity } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    DmDelegateResponseMsg::Conversations {
                        conversations: state.sorted_conversations(),
                    },
                    false,
                )
            }
            DmDelegateRequestMsg::UpdateRead {
                identity,
                contract_key,
                last_message,
                unread,
                updated_at,
            } => {
                let state = match self.require_identity(identity) {
                    Ok(state) => state,
                    Err(error) => return (DmDelegateResponseMsg::error(error), false),
                };
                let (response, dirty) =
                    state.update_read(*contract_key, *last_message, *unread, *updated_at);
                if dirty {
                    self.version = self.version.wrapping_add(1);
                }
                (response, dirty)
            }
            DmDelegateRequestMsg::SetDraft {
                identity,
                contract_key,
                draft,
            } => {
                let state = match self.require_identity(identity) {
                    Ok(state) => state,
                    Err(error) => return (DmDelegateResponseMsg::error(error), false),
                };
                let (response, dirty) = state.set_draft(*contract_key, draft.take());
                if dirty {
                    self.version = self.version.wrapping_add(1);
                }
                (response, dirty)
            }
            DmDelegateRequestMsg::BlockIdentity {
                identity,
                target,
                blocked,
            } => {
                let state = match self.require_identity(identity) {
                    Ok(state) => state,
                    Err(error) => return (DmDelegateResponseMsg::error(error), false),
                };
                let (response, dirty) = state.set_blocked(*target, *blocked);
                if dirty {
                    self.version = self.version.wrapping_add(1);
                }
                (response, dirty)
            }
            DmDelegateRequestMsg::ListBlocked { identity } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    DmDelegateResponseMsg::Blocked {
                        identities: state.blocked.clone(),
                    },
                    false,
                )
            }
            DmDelegateRequestMsg::RemoveConversation {
                identity,
                contract_key,
            } => {
                let state = match self.require_identity(identity) {
                    Ok(state) => state,
                    Err(error) => return (DmDelegateResponseMsg::error(error), false),
                };
                let (response, dirty) = state.remove_conversation(*contract_key);
                if dirty {
                    self.version = self.version.wrapping_add(1);
                }
                (response, dirty)
            }
            DmDelegateRequestMsg::SealConversationKey {
                identity,
                sealer_device,
                contract_key,
                conversation_id,
                key_version,
                target_member,
                target_device,
                target_kem_pk,
                nonce,
                sealed_at,
            } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    state.seal_conversation_key(
                        *sealer_device,
                        *contract_key,
                        *conversation_id,
                        *key_version,
                        *target_member,
                        *target_device,
                        target_kem_pk,
                        *nonce,
                        *sealed_at,
                    ),
                    false,
                )
            }
            DmDelegateRequestMsg::OpenConversationKey {
                identity,
                device_id,
                contract_key,
                conversation_id,
                signer_vks,
                record,
            } => {
                let state = match self.require_identity(identity) {
                    Ok(state) => state,
                    Err(error) => return (DmDelegateResponseMsg::error(error), false),
                };
                let (response, mutated) = state.open_conversation_key(
                    *device_id,
                    *contract_key,
                    *conversation_id,
                    signer_vks,
                    record,
                );
                if mutated {
                    self.version = self.version.wrapping_add(1);
                }
                (response, mutated)
            }
            DmDelegateRequestMsg::EncryptMessage {
                identity,
                device_id,
                contract_key,
                conversation_id,
                part,
                key_version,
                plaintext,
                content_type,
                reply_to,
                created_at,
                nonce,
            } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    state.encrypt_message(
                        *device_id,
                        *contract_key,
                        *conversation_id,
                        *part,
                        *key_version,
                        plaintext,
                        *content_type,
                        *reply_to,
                        *created_at,
                        *nonce,
                    ),
                    false,
                )
            }
            DmDelegateRequestMsg::DecryptMessage {
                identity,
                contract_key,
                conversation_id,
                part,
                device_vks,
                message,
            } => {
                let Some(state) = self.identity(identity) else {
                    return (
                        DmDelegateResponseMsg::error("DM identity is not initialized"),
                        false,
                    );
                };
                (
                    state.decrypt_message(*contract_key, *conversation_id, *part, device_vks, message),
                    false,
                )
            }
            DmDelegateRequestMsg::ExportBackup | DmDelegateRequestMsg::ExportAll => {
                let backup = DmBackupV1 {
                    version: DM_DELEGATE_STORAGE_VERSION,
                    identities: self.identities.iter().map(|state| state.to_backup()).collect(),
                    active_identity: self.active_identity,
                };
                let mut bytes = Vec::new();
                if let Err(error) = ciborium::ser::into_writer(&backup, &mut bytes) {
                    wipe_bytes(&mut bytes);
                    return (
                        DmDelegateResponseMsg::error(format!("encode backup: {error}")),
                        false,
                    );
                }
                if bytes.len() > MAX_BACKUP_BYTES {
                    wipe_bytes(&mut bytes);
                    return (
                        DmDelegateResponseMsg::error("backup payload exceeds size limit"),
                        false,
                    );
                }
                (DmDelegateResponseMsg::Backup { bytes }, false)
            }
            DmDelegateRequestMsg::ImportBackup { bytes } => {
                if bytes.len() > MAX_BACKUP_BYTES {
                    return (
                        DmDelegateResponseMsg::error("backup payload is too large"),
                        false,
                    );
                }
                let backup: DmBackupV1 = match ciborium::de::from_reader::<DmBackupV1, _>(
                    bytes.as_slice(),
                ) {
                    Ok(mut backup) => {
                        if backup.version > DM_DELEGATE_STORAGE_VERSION {
                            return (
                                DmDelegateResponseMsg::error(
                                    "backup comes from a newer version",
                                ),
                                false,
                            );
                        }
                        if backup.version < DM_DELEGATE_STORAGE_VERSION {
                            if let Some(old_active) = backup.active_identity {
                                if !backup.identities.iter().any(|id| {
                                    identity_id_from_seed(&id.identity_seed) == old_active
                                }) {
                                    backup.active_identity = backup
                                        .identities
                                        .last()
                                        .map(|id| identity_id_from_seed(&id.identity_seed));
                                }
                            }
                        }
                        backup
                    }
                    Err(v3_error) => match ciborium::de::from_reader::<LegacyDmBackupV2, _>(
                        bytes.as_slice(),
                    ) {
                        Ok(legacy) => {
                            if legacy.version >= DM_DELEGATE_STORAGE_VERSION {
                                return (
                                    DmDelegateResponseMsg::error(format!(
                                        "decode backup: {v3_error}"
                                    )),
                                    false,
                                );
                            }
                            match migrate_legacy_backup_v2(legacy) {
                                Ok(migrated) => migrated,
                                Err(error) => {
                                    return (DmDelegateResponseMsg::error(error), false);
                                }
                            }
                        }
                        Err(_) => {
                            return (
                                DmDelegateResponseMsg::error(format!(
                                    "decode backup: {v3_error}"
                                )),
                                false,
                            );
                        }
                    },
                };
                if backup.identities.len() > MAX_DELEGATE_IDENTITIES {
                    return (
                        DmDelegateResponseMsg::error("backup contains too many identities"),
                        false,
                    );
                }
                let mut next = self.clone();
                for identity in backup.identities {
                    if identity.identity_seed == [0u8; 32] {
                        return (
                            DmDelegateResponseMsg::error(
                                "backup contains an empty identity seed",
                            ),
                            false,
                        );
                    }
                    let id = identity_id_from_seed(&identity.identity_seed);
                    if let Some(existing) = next.identity_mut(&id) {
                        if let Err(error) = existing.merge_backup(identity) {
                            return (DmDelegateResponseMsg::error(error), false);
                        }
                    } else {
                        if next.identities.len() >= MAX_DELEGATE_IDENTITIES {
                            return (
                                DmDelegateResponseMsg::error(
                                    "identity cap reached during backup import",
                                ),
                                false,
                            );
                        }
                        let mut state = DmIdentityStateV1 {
                            identity_seed: identity.identity_seed,
                            identity_id: Some(id),
                            devices: Vec::new(),
                            conversations: Vec::new(),
                            keys: Vec::new(),
                            blocked: Vec::new(),
                        };
                        if let Err(error) = state.merge_backup(identity) {
                            return (DmDelegateResponseMsg::error(error), false);
                        }
                        next.identities.push(state);
                    }
                }
                // Never-clobber: preserve any active_identity already set on the
                // target delegate; only restore from backup when unset and valid.
                if next.active_identity.is_none() {
                    if let Some(active) = backup.active_identity {
                        if next.identity(&active).is_some() {
                            next.active_identity = Some(active);
                        }
                    }
                }
                next.storage_version = DM_DELEGATE_STORAGE_VERSION;
                next.version = next.version.wrapping_add(1);
                *self = next;
                (DmDelegateResponseMsg::Ok, true)
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn derive_dm_kem_coins(
    sealer_seed: &[u8; 32],
    target_kem_pk: &KemPublicKey,
    contract_key: &DmContractId,
    key_version: u32,
    target_member: &DmIdentityId,
    target_device: &DmDeviceId,
    nonce: &[u8; 24],
) -> [u8; ENCAPS_COINS_LEN] {
    let mut hasher = blake3::Hasher::new_derive_key(DM_KEM_COINS_CONTEXT);
    hasher.update(sealer_seed);
    hasher.update(&target_kem_pk.to_bytes());
    hasher.update(contract_key);
    hasher.update(&key_version.to_le_bytes());
    hasher.update(target_member);
    hasher.update(target_device);
    hasher.update(nonce);
    let mut coins = [0u8; ENCAPS_COINS_LEN];
    hasher.finalize_xof().fill(&mut coins);
    coins
}

fn sealed_key_aad(
    contract_key: DmContractId,
    conversation_id: [u8; 32],
    key_version: u32,
    member: DmIdentityId,
    device: DmDeviceId,
) -> Vec<u8> {
    let mut aad = b"fora-v2-dm-sealed-key-aad".to_vec();
    aad.extend_from_slice(&contract_key);
    aad.extend_from_slice(&conversation_id);
    aad.extend_from_slice(&key_version.to_le_bytes());
    aad.extend_from_slice(&member);
    aad.extend_from_slice(&device);
    aad
}

#[allow(clippy::too_many_arguments)]
fn message_aad(
    contract_key: DmContractId,
    conversation_id: [u8; 32],
    part: u32,
    author: DmIdentityId,
    device: DmDeviceId,
    key_version: u32,
    created_at: i64,
    content_type: u16,
    reply_to: Option<DmMessageId>,
) -> Vec<u8> {
    let mut aad = b"fora-dm-message-v1".to_vec();
    aad.extend_from_slice(&contract_key);
    aad.extend_from_slice(&conversation_id);
    aad.extend_from_slice(&part.to_le_bytes());
    aad.extend_from_slice(&author);
    aad.extend_from_slice(&device);
    aad.extend_from_slice(&key_version.to_le_bytes());
    aad.extend_from_slice(&created_at.to_le_bytes());
    aad.extend_from_slice(&content_type.to_le_bytes());
    match reply_to {
        Some(id) => {
            aad.push(1);
            aad.extend_from_slice(&id);
        }
        None => aad.push(0),
    }
    aad
}

fn seal_key_bytes(
    key: &[u8; 32],
    shared_key: &SharedKey,
    aad: &[u8],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, String> {
    XChaCha20Poly1305::new((&**shared_key).into())
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: key.as_slice(),
                aad,
            },
        )
        .map_err(|_| "could not seal the conversation key".to_string())
}

fn open_key_bytes(
    ciphertext: &[u8],
    shared_key: &SharedKey,
    aad: &[u8],
    nonce: &[u8; 24],
) -> Result<ZeroizingKey, String> {
    let mut plaintext = XChaCha20Poly1305::new((&**shared_key).into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "could not open the conversation key".to_string())?;
    let key: Result<[u8; 32], _> = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| "unexpected conversation key length".to_string());
    wipe_bytes(&mut plaintext);
    key.map(ZeroizingKey)
}

fn encrypt_bytes(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, String> {
    XChaCha20Poly1305::new(key.into())
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "could not encrypt the message".to_string())
}

fn decrypt_bytes(
    key: &[u8; 32],
    ciphertext: &[u8],
    aad: &[u8],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, String> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "could not decrypt the message".to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use fora_dm_core::{DmParamsV1, DmStateDeltaV1, DM_SIGN_DOMAIN, HYBRID_DEFAULT};

    #[test]
    fn two_delegates_join_seal_and_exchange_a_message() {
        let mut alice = DmDelegateStateV1::default();
        let alice_id = init(&mut alice, [11u8; 32]);
        let alice_device = create_device_with(&mut alice, alice_id, [21u8; 32], [31u8; 32]);
        let mut contract = match alice.apply(DmDelegateRequestMsg::CreateConversation {
            identity: alice_id,
            device_id: alice_device.device_id,
            conversation_id: [7u8; 32],
            created_at: 1_000,
        }) {
            DmDelegateResponseMsg::StateCreated { state } => state,
            other => panic!("conversation state missing: {other:?}"),
        };
        let params = DmParamsV1::default();
        let invite_token = [88u8; 32];
        let invite = match alice.apply(DmDelegateRequestMsg::CreateInvite {
            identity: alice_id,
            conversation_id: [7u8; 32],
            invite_id: [77u8; 32],
            token: invite_token,
            created_at: 1_000,
            expires_at: 2_000,
            bound_identity: None,
        }) {
            DmDelegateResponseMsg::InviteCreated { invite } => invite,
            other => panic!("invite missing: {other:?}"),
        };
        contract
            .apply_delta(
                &params,
                &DmStateDeltaV1 {
                    invites: Some(vec![invite]),
                    ..Default::default()
                },
            )
            .expect("invite enters the contract");

        let response = alice.apply(DmDelegateRequestMsg::StoreConversationKey {
            identity: alice_id,
            contract_key: [1u8; 32],
            conversation_id: [7u8; 32],
            key_version: 0,
            key: [9u8; 32],
            peer: [0u8; 32],
            title: None,
            generation: 0,
            created_at: 1_000,
        });
        assert!(matches!(response, DmDelegateResponseMsg::Ok));

        let mut bob = DmDelegateStateV1::default();
        let bob_id = init(&mut bob, [44u8; 32]);
        let bob_device = create_device_with(&mut bob, bob_id, [22u8; 32], [32u8; 32]);
        let member = match bob.apply(DmDelegateRequestMsg::CreateJoinMember {
            identity: bob_id,
            device_id: bob_device.device_id,
            conversation_id: [7u8; 32],
            join_token: Some(invite_token),
            created_at: 1_100,
        }) {
            DmDelegateResponseMsg::JoinMemberCreated { member } => member,
            other => panic!("join member missing: {other:?}"),
        };
        contract
            .apply_delta(
                &params,
                &DmStateDeltaV1 {
                    members: Some(vec![member]),
                    ..Default::default()
                },
            )
            .expect("the second member joins the contract");
        assert_eq!(contract.members.members.len(), 2);

        let sealed = match alice.apply(DmDelegateRequestMsg::SealConversationKey {
            identity: alice_id,
            sealer_device: alice_device.device_id,
            contract_key: [1u8; 32],
            conversation_id: [7u8; 32],
            key_version: 0,
            target_member: bob_id,
            target_device: bob_device.device_id,
            target_kem_pk: bob_device.kem_pk.clone(),
            nonce: [7u8; 24],
            sealed_at: 1_200,
        }) {
            DmDelegateResponseMsg::SealedKey { key } => key,
            other => panic!("sealed key missing: {other:?}"),
        };
        let opened = bob.apply(DmDelegateRequestMsg::OpenConversationKey {
            identity: bob_id,
            device_id: bob_device.device_id,
            contract_key: [1u8; 32],
            conversation_id: [7u8; 32],
            signer_vks: alice_device.verifying_keys.clone(),
            record: sealed,
        });
        let DmDelegateResponseMsg::ConversationKey { key, .. } = opened else {
            panic!("opened key missing: {opened:?}");
        };
        assert_eq!(key, Some([9u8; 32]));

        let encrypted = match alice.apply(DmDelegateRequestMsg::EncryptMessage {
            identity: alice_id,
            device_id: alice_device.device_id,
            contract_key: [1u8; 32],
            conversation_id: [7u8; 32],
            part: 0,
            key_version: 0,
            plaintext: b"two identities, one message".to_vec(),
            content_type: CONTENT_TYPE_TEXT,
            reply_to: None,
            created_at: 1_300,
            nonce: [3u8; 24],
        }) {
            DmDelegateResponseMsg::MessageCreated { message } => message,
            other => panic!("message missing: {other:?}"),
        };
        contract
            .apply_delta(
                &params,
                &DmStateDeltaV1 {
                    messages: Some(vec![encrypted.clone()]),
                    ..Default::default()
                },
            )
            .expect("the encrypted message enters the contract");

        let decrypted = bob.apply(DmDelegateRequestMsg::DecryptMessage {
            identity: bob_id,
            contract_key: [1u8; 32],
            conversation_id: [7u8; 32],
            part: 0,
            device_vks: alice_device.verifying_keys,
            message: encrypted,
        });
        let DmDelegateResponseMsg::Plaintext { bytes } = decrypted else {
            panic!("plaintext missing: {decrypted:?}");
        };
        assert_eq!(bytes, b"two identities, one message");
    }

    fn init(state: &mut DmDelegateStateV1, seed: [u8; 32]) -> DmIdentityId {
        let response = state.apply(DmDelegateRequestMsg::InitIdentity {
            identity_seed: seed,
        });
        assert!(matches!(response, DmDelegateResponseMsg::Ok));
        identity_id_from_seed(&seed)
    }

    #[test]
    fn the_hybrid_seal_opens_on_the_target_device_and_messages_round_trip() {
        let mut state = DmDelegateStateV1::default();
        let first = init(&mut state, [11u8; 32]);
        let second = init(&mut state, [44u8; 32]);
        let first_device = create_device_with(&mut state, first, [21u8; 32], [31u8; 32]);
        let second_device = create_device_with(&mut state, second, [22u8; 32], [32u8; 32]);
        store_key(&mut state, first, [1u8; 32], [9u8; 32]);

        let response = state.apply(DmDelegateRequestMsg::SealConversationKey {
            identity: first,
            sealer_device: first_device.device_id,
            contract_key: [1u8; 32],
            conversation_id: [2u8; 32],
            key_version: 0,
            target_member: second,
            target_device: second_device.device_id,
            target_kem_pk: second_device.kem_pk.clone(),
            nonce: [9u8; 24],
            sealed_at: 1_100,
        });
        let DmDelegateResponseMsg::SealedKey { key } = response else {
            panic!("sealed key missing: {response:?}");
        };
        key.verify(&first_device.verifying_keys)
            .expect("sealed key signature");

        let response = state.apply(DmDelegateRequestMsg::OpenConversationKey {
            identity: second,
            device_id: second_device.device_id,
            contract_key: [1u8; 32],
            conversation_id: [2u8; 32],
            signer_vks: first_device.verifying_keys.clone(),
            record: key,
        });
        let DmDelegateResponseMsg::ConversationKey { key, key_version } = response else {
            panic!("opened key missing: {response:?}");
        };
        assert_eq!(key, Some([9u8; 32]));
        assert_eq!(key_version, Some(0));

        let response = state.apply(DmDelegateRequestMsg::EncryptMessage {
            identity: first,
            device_id: first_device.device_id,
            contract_key: [1u8; 32],
            conversation_id: [2u8; 32],
            part: 0,
            key_version: 0,
            plaintext: b"hello from the hybrid seal".to_vec(),
            content_type: CONTENT_TYPE_TEXT,
            reply_to: None,
            created_at: 1_200,
            nonce: [3u8; 24],
        });
        let DmDelegateResponseMsg::MessageCreated { message } = response else {
            panic!("message missing: {response:?}");
        };
        assert_ne!(message.message.ciphertext, b"hello from the hybrid seal");

        let response = state.apply(DmDelegateRequestMsg::DecryptMessage {
            identity: second,
            contract_key: [1u8; 32],
            conversation_id: [2u8; 32],
            part: 0,
            device_vks: first_device.verifying_keys,
            message,
        });
        let DmDelegateResponseMsg::Plaintext { bytes } = response else {
            panic!("plaintext missing: {response:?}");
        };
        assert_eq!(bytes, b"hello from the hybrid seal");
    }

    #[test]
    fn a_tampered_seal_or_wrong_device_is_rejected() {
        let mut state = DmDelegateStateV1::default();
        let first = init(&mut state, [11u8; 32]);
        let second = init(&mut state, [44u8; 32]);
        let first_device = create_device_with(&mut state, first, [21u8; 32], [31u8; 32]);
        let second_device = create_device_with(&mut state, second, [22u8; 32], [32u8; 32]);
        store_key(&mut state, first, [1u8; 32], [9u8; 32]);
        let DmDelegateResponseMsg::SealedKey { key } =
            state.apply(DmDelegateRequestMsg::SealConversationKey {
                identity: first,
                sealer_device: first_device.device_id,
                contract_key: [1u8; 32],
                conversation_id: [2u8; 32],
                key_version: 0,
                target_member: second,
                target_device: second_device.device_id,
                target_kem_pk: second_device.kem_pk.clone(),
                nonce: [9u8; 24],
                sealed_at: 1_100,
            })
        else {
            panic!("sealed key missing");
        };

        let mut tampered = key.clone();
        tampered.record.ciphertext[0] ^= 0xff;
        let response = state.apply(DmDelegateRequestMsg::OpenConversationKey {
            identity: second,
            device_id: second_device.device_id,
            contract_key: [1u8; 32],
            conversation_id: [2u8; 32],
            signer_vks: first_device.verifying_keys.clone(),
            record: tampered,
        });
        assert!(matches!(response, DmDelegateResponseMsg::Error { .. }));

        let response = state.apply(DmDelegateRequestMsg::OpenConversationKey {
            identity: first,
            device_id: first_device.device_id,
            contract_key: [1u8; 32],
            conversation_id: [2u8; 32],
            signer_vks: first_device.verifying_keys,
            record: key,
        });
        assert!(matches!(response, DmDelegateResponseMsg::Error { .. }));
    }

    fn create_device_with(
        state: &mut DmDelegateStateV1,
        identity: DmIdentityId,
        signing_seed: [u8; 32],
        kem_seed: [u8; 32],
    ) -> DmDevice {
        let response = state.apply(DmDelegateRequestMsg::CreateDevice {
            identity,
            label: "Test".to_string(),
            signing_seed,
            kem_seed,
            created_at: 1_000,
        });
        let DmDelegateResponseMsg::DeviceCreated { device, .. } = response else {
            panic!("device not created: {response:?}");
        };
        device
    }

    fn device(state: &mut DmDelegateStateV1, identity: DmIdentityId) -> DmDevice {
        let response = state.apply(DmDelegateRequestMsg::CreateDevice {
            identity,
            label: "Laptop".to_string(),
            signing_seed: identity,
            kem_seed: [55u8; 32],
            created_at: 1_000,
        });
        let DmDelegateResponseMsg::DeviceCreated { device, .. } = response else {
            panic!("device not created: {response:?}");
        };
        device
    }

    fn store_key(
        state: &mut DmDelegateStateV1,
        identity: DmIdentityId,
        contract_key: DmContractId,
        key: [u8; 32],
    ) -> DmDelegateResponseMsg {
        state.apply(DmDelegateRequestMsg::StoreConversationKey {
            identity,
            contract_key,
            conversation_id: [2u8; 32],
            key_version: 0,
            key,
            peer: [3u8; 32],
            title: Some("Peer".to_string()),
            generation: 0,
            created_at: 1_000,
        })
    }

    #[test]
    fn two_profiles_have_independent_devices_and_keys() {
        let mut state = DmDelegateStateV1::default();
        let first = init(&mut state, [11u8; 32]);
        let second = init(&mut state, [44u8; 32]);
        assert_eq!(state.identities.len(), 2);
        assert_ne!(first, second);

        let first_device = device(&mut state, first);
        let second_device = device(&mut state, second);
        assert_ne!(first_device.device_id, second_device.device_id);

        let response = store_key(&mut state, first, [1u8; 32], [9u8; 32]);
        assert!(matches!(response, DmDelegateResponseMsg::Ok));
        let response = store_key(&mut state, second, [1u8; 32], [8u8; 32]);
        assert!(matches!(response, DmDelegateResponseMsg::Ok));

        let first_key = state.apply(DmDelegateRequestMsg::GetConversationKey {
            identity: first,
            contract_key: [1u8; 32],
            key_version: 0,
        });
        let DmDelegateResponseMsg::ConversationKey { key, .. } = first_key else {
            panic!("first key missing");
        };
        assert_eq!(key, Some([9u8; 32]));
        let second_key = state.apply(DmDelegateRequestMsg::GetConversationKey {
            identity: second,
            contract_key: [1u8; 32],
            key_version: 0,
        });
        let DmDelegateResponseMsg::ConversationKey { key, .. } = second_key else {
            panic!("second key missing");
        };
        assert_eq!(key, Some([8u8; 32]));

        let first_status = state.apply(DmDelegateRequestMsg::GetStatus { identity: first });
        let DmDelegateResponseMsg::Status {
            conversations,
            devices,
            ..
        } = first_status
        else {
            panic!("status missing");
        };
        assert_eq!(conversations, 1);
        assert_eq!(devices.len(), 1);
    }

    #[test]
    fn resetting_one_profile_keeps_the_other() {
        let mut state = DmDelegateStateV1::default();
        let first = init(&mut state, [11u8; 32]);
        let second = init(&mut state, [44u8; 32]);
        device(&mut state, first);
        device(&mut state, second);
        state.apply(DmDelegateRequestMsg::Reset {
            identity: Some(first),
        });
        assert!(state.identity(&first).is_none());
        assert!(state.identity(&second).is_some());

        state.apply(DmDelegateRequestMsg::Reset { identity: None });
        assert!(state.identities.is_empty());
    }

    #[test]
    fn backup_restores_every_profile() {
        let mut state = DmDelegateStateV1::default();
        let first = init(&mut state, [11u8; 32]);
        let second = init(&mut state, [44u8; 32]);
        device(&mut state, first);
        device(&mut state, second);
        store_key(&mut state, first, [1u8; 32], [9u8; 32]);
        store_key(&mut state, second, [2u8; 32], [8u8; 32]);

        let DmDelegateResponseMsg::Backup { bytes } =
            state.apply(DmDelegateRequestMsg::ExportBackup)
        else {
            panic!("backup missing");
        };
        let mut restored = DmDelegateStateV1::default();
        let response = restored.apply(DmDelegateRequestMsg::ImportBackup { bytes });
        assert!(matches!(response, DmDelegateResponseMsg::Ok));
        assert_eq!(restored.identities.len(), 2);
        assert!(restored.identity(&first).is_some());
        assert!(restored.identity(&second).is_some());
        assert_eq!(
            restored
                .identity(&first)
                .unwrap()
                .keys
                .first()
                .map(|key| key.key),
            Some([9u8; 32])
        );
    }

    #[test]
    fn an_unknown_profile_is_rejected() {
        let mut state = DmDelegateStateV1::default();
        let response = state.apply(DmDelegateRequestMsg::ListDevices {
            identity: [99u8; 32],
        });
        assert!(matches!(response, DmDelegateResponseMsg::Error { .. }));
    }

    #[test]
    fn signing_uses_the_selected_identity() {
        let mut state = DmDelegateStateV1::default();
        let first_seed = [11u8; 32];
        let second_seed = [44u8; 32];
        let _first = init(&mut state, first_seed);
        let second = init(&mut state, second_seed);
        let payload = b"hello";
        let response = state.apply(DmDelegateRequestMsg::SignIdentity {
            identity: second,
            domain: DM_SIGN_DOMAIN.to_vec(),
            bytes: payload.to_vec(),
        });
        let DmDelegateResponseMsg::Signature { signature } = response else {
            panic!("signature missing");
        };
        let first_vks = signing_key_set_from_seed(&first_seed).verifying_keys();
        let second_vks = signing_key_set_from_seed(&second_seed).verifying_keys();
        second_vks
            .verify_exact(HYBRID_DEFAULT, DM_SIGN_DOMAIN, payload, &signature)
            .unwrap();
        assert!(first_vks
            .verify_exact(HYBRID_DEFAULT, DM_SIGN_DOMAIN, payload, &signature)
            .is_err());
    }

    #[test]
    fn export_all_and_backup_round_trip_all_state_fields_losslessly() {
        let mut original = DmDelegateStateV1::default();
        let first = init(&mut original, [11u8; 32]);
        let second = init(&mut original, [44u8; 32]);
        // `active_identity` should be `Some(second)` (last initialized).
        assert_eq!(original.active_identity, Some(second));

        // Create two devices for `first` (one active, one revoked) and one for `second`.
        let dev_a1 = create_device_with(&mut original, first, [21u8; 32], [31u8; 32]);
        let dev_a2 = create_device_with(&mut original, first, [23u8; 32], [33u8; 32]);
        assert!(matches!(
            original.apply(DmDelegateRequestMsg::RevokeDevice {
                identity: first,
                device_id: dev_a2.device_id,
                revoked_at: 5_000,
            }),
            DmDelegateResponseMsg::Ok
        ));
        let dev_b1 = create_device_with(&mut original, second, [22u8; 32], [32u8; 32]);

        // Store multiple conversation keys/versions, read watermark, draft, and blocked peers.
        let contract_a = [1u8; 32];
        assert!(matches!(
            original.apply(DmDelegateRequestMsg::StoreConversationKey {
                identity: first,
                contract_key: contract_a,
                conversation_id: [10u8; 32],
                key_version: 0,
                key: [9u8; 32],
                peer: second,
                title: Some("Alice <-> Bob".to_string()),
                generation: 2,
                created_at: 1_000,
            }),
            DmDelegateResponseMsg::Ok
        ));
        assert!(matches!(
            original.apply(DmDelegateRequestMsg::StoreConversationKey {
                identity: first,
                contract_key: contract_a,
                conversation_id: [10u8; 32],
                key_version: 1,
                key: [19u8; 32],
                peer: second,
                title: Some("Alice <-> Bob".to_string()),
                generation: 3,
                created_at: 2_000,
            }),
            DmDelegateResponseMsg::Ok
        ));
        assert!(matches!(
            original.apply(DmDelegateRequestMsg::UpdateRead {
                identity: first,
                contract_key: contract_a,
                last_message: [0x55u8; 32],
                unread: 4,
                updated_at: 3_000,
            }),
            DmDelegateResponseMsg::Ok
        ));
        assert!(matches!(
            original.apply(DmDelegateRequestMsg::SetDraft {
                identity: first,
                contract_key: contract_a,
                draft: Some("draft message".to_string()),
            }),
            DmDelegateResponseMsg::Ok
        ));
        assert!(matches!(
            original.apply(DmDelegateRequestMsg::BlockIdentity {
                identity: first,
                target: [0x77u8; 32],
                blocked: true,
            }),
            DmDelegateResponseMsg::Ok
        ));
        store_key(&mut original, second, [2u8; 32], [8u8; 32]);

        // Export via BOTH ExportAll and ExportBackup and confirm identical payloads.
        let DmDelegateResponseMsg::Backup {
            bytes: export_all_bytes,
        } = original.apply(DmDelegateRequestMsg::ExportAll)
        else {
            panic!("ExportAll backup missing");
        };
        let DmDelegateResponseMsg::Backup {
            bytes: export_backup_bytes,
        } = original.apply(DmDelegateRequestMsg::ExportBackup)
        else {
            panic!("ExportBackup backup missing");
        };
        assert_eq!(export_all_bytes, export_backup_bytes);

        // Restore into a fresh delegate state and verify EVERY single field matches.
        let mut restored = DmDelegateStateV1::default();
        assert!(matches!(
            restored.apply(DmDelegateRequestMsg::ImportBackup {
                bytes: export_all_bytes,
            }),
            DmDelegateResponseMsg::Ok
        ));

        assert_eq!(restored.active_identity, original.active_identity);
        assert_eq!(restored.identities.len(), original.identities.len());

        for orig_id in &original.identities {
            let rest_id = restored
                .identity(&orig_id.identity())
                .expect("identity missing after restore");
            assert_eq!(rest_id.identity_seed, orig_id.identity_seed);
            assert_eq!(rest_id.blocked, orig_id.blocked);
            assert_eq!(rest_id.conversations, orig_id.conversations);
            assert_eq!(rest_id.devices.len(), orig_id.devices.len());
            for (orig_dev, rest_dev) in orig_id.devices.iter().zip(rest_id.devices.iter()) {
                assert_eq!(rest_dev.device, orig_dev.device);
                assert_eq!(rest_dev.label, orig_dev.label);
                assert_eq!(rest_dev.signing_seed, orig_dev.signing_seed);
                assert_eq!(rest_dev.kem_seed, orig_dev.kem_seed);
            }
            assert_eq!(rest_id.keys.len(), orig_id.keys.len());
            for (orig_k, rest_k) in orig_id.keys.iter().zip(rest_id.keys.iter()) {
                assert_eq!(rest_k.contract_key, orig_k.contract_key);
                assert_eq!(rest_k.key_version, orig_k.key_version);
                assert_eq!(rest_k.key, orig_k.key);
                assert_eq!(rest_k.created_at, orig_k.created_at);
            }
        }

        // Verify cryptographic operations still work on the restored state.
        let encrypted = match restored.apply(DmDelegateRequestMsg::EncryptMessage {
            identity: first,
            device_id: dev_a1.device_id,
            contract_key: contract_a,
            conversation_id: [10u8; 32],
            part: 0,
            key_version: 1,
            plaintext: b"post-migration secret".to_vec(),
            content_type: CONTENT_TYPE_TEXT,
            reply_to: None,
            created_at: 6_000,
            nonce: [12u8; 24],
        }) {
            DmDelegateResponseMsg::MessageCreated { message } => message,
            other => panic!("encrypt failed after restore: {other:?}"),
        };
        let decrypted = restored.apply(DmDelegateRequestMsg::DecryptMessage {
            identity: first,
            contract_key: contract_a,
            conversation_id: [10u8; 32],
            part: 0,
            device_vks: dev_a1.verifying_keys,
            message: encrypted,
        });
        assert!(matches!(
            decrypted,
            DmDelegateResponseMsg::Plaintext { bytes } if bytes == b"post-migration secret"
        ));
        let _ = dev_b1;
    }

    #[test]
    fn import_backup_never_clobbers_newer_active_identity_or_conversation_state() {
        let mut legacy = DmDelegateStateV1::default();
        let id1 = init(&mut legacy, [11u8; 32]);
        let contract = [1u8; 32];
        assert!(matches!(
            legacy.apply(DmDelegateRequestMsg::StoreConversationKey {
                identity: id1,
                contract_key: contract,
                conversation_id: [2u8; 32],
                key_version: 0,
                key: [9u8; 32],
                peer: [3u8; 32],
                title: Some("Old title".to_string()),
                generation: 0,
                created_at: 1_000,
            }),
            DmDelegateResponseMsg::Ok
        ));
        let DmDelegateResponseMsg::Backup { bytes } =
            legacy.apply(DmDelegateRequestMsg::ExportAll)
        else {
            panic!("expected legacy backup");
        };

        // Current delegate already has newer identity active + newer conversation version.
        let mut current = DmDelegateStateV1::default();
        let _ = init(&mut current, [11u8; 32]);
        let id2 = init(&mut current, [44u8; 32]);
        assert_eq!(current.active_identity, Some(id2));
        assert!(matches!(
            current.apply(DmDelegateRequestMsg::StoreConversationKey {
                identity: id1,
                contract_key: contract,
                conversation_id: [2u8; 32],
                key_version: 1,
                key: [19u8; 32],
                peer: [3u8; 32],
                title: Some("New title".to_string()),
                generation: 2,
                created_at: 5_000,
            }),
            DmDelegateResponseMsg::Ok
        ));

        assert!(matches!(
            current.apply(DmDelegateRequestMsg::ImportBackup { bytes }),
            DmDelegateResponseMsg::Ok
        ));
        // Current active_identity is NOT clobbered by older legacy active_identity.
        assert_eq!(current.active_identity, Some(id2));
        let conv = current
            .identity(&id1)
            .unwrap()
            .conversations
            .iter()
            .find(|c| c.contract_key == contract)
            .unwrap();
        // Newer title/timestamp preserved, and older key version 0 merged in cleanly.
        assert_eq!(conv.title.as_deref(), Some("New title"));
        assert_eq!(conv.last_message_at, 5_000);
        assert_eq!(conv.key_versions, vec![0, 1]);
    }

    #[test]
    fn legacy_backup_without_active_identity_field_decodes_cleanly() {
        #[derive(Serialize)]
        struct OldDmBackupV1 {
            version: u16,
            identities: Vec<DmIdentityBackup>,
        }
        let mut legacy = DmDelegateStateV1::default();
        let id = init(&mut legacy, [11u8; 32]);
        let old = OldDmBackupV1 {
            version: DM_DELEGATE_STORAGE_VERSION,
            identities: vec![legacy.identity(&id).unwrap().to_backup()],
        };
        let mut bytes = Vec::new();
        ciborium::ser::into_writer(&old, &mut bytes).unwrap();

        let mut restored = DmDelegateStateV1::default();
        assert!(matches!(
            restored.apply(DmDelegateRequestMsg::ImportBackup { bytes }),
            DmDelegateResponseMsg::Ok
        ));
        assert!(restored.identity(&id).is_some());
        assert_eq!(restored.active_identity, None);
    }

    #[test]
    fn migrates_stored_v2_state_and_v2_backup_by_rederiving_hybrid_keys() {
        #[derive(Serialize)]
        struct V2DmDevice {
            device_id: DmDeviceId,
            signing_key: [u8; 32],
            x25519_pk: [u8; 32],
            kem_ek: Vec<u8>,
            created_at: i64,
            revoked_at: Option<i64>,
        }
        #[derive(Serialize)]
        struct V2LocalDevice {
            device: V2DmDevice,
            label: String,
            signing_seed: [u8; 32],
            x25519_seed: [u8; 32],
            kem_seed: Vec<u8>,
        }
        #[derive(Serialize)]
        struct V2Identity {
            identity_seed: [u8; 32],
            devices: Vec<V2LocalDevice>,
            conversations: Vec<DmConversationInfo>,
            keys: Vec<LocalKey>,
            blocked: Vec<DmIdentityId>,
        }
        #[derive(Serialize)]
        struct V2State {
            version: u32,
            active_identity: Option<DmIdentityId>,
            identities: Vec<V2Identity>,
        }
        #[derive(Serialize)]
        struct V2Backup {
            version: u16,
            identities: Vec<V2Identity>,
            active_identity: Option<DmIdentityId>,
        }

        let id_seed = [0x11u8; 32];
        let dev_signing_seed = [0x22u8; 32];
        let dev_x25519_seed = [0x33u8; 32];
        let dev_kem_seed = vec![0x44u8; 64];

        let make_v2_id = || V2Identity {
            identity_seed: id_seed,
            devices: vec![
                V2LocalDevice {
                    device: V2DmDevice {
                        device_id: [0xAA; 32],
                        signing_key: [0xAA; 32],
                        x25519_pk: [0xBB; 32],
                        kem_ek: vec![0xCC; 1184],
                        created_at: 1_000,
                        revoked_at: None,
                    },
                    label: "Legacy Laptop".to_string(),
                    signing_seed: dev_signing_seed,
                    x25519_seed: dev_x25519_seed,
                    kem_seed: dev_kem_seed.clone(),
                },
                // Revoked v2 device with zeroed seeds should be dropped cleanly.
                V2LocalDevice {
                    device: V2DmDevice {
                        device_id: [0xDD; 32],
                        signing_key: [0xDD; 32],
                        x25519_pk: [0xEE; 32],
                        kem_ek: vec![0xFF; 1184],
                        created_at: 900,
                        revoked_at: Some(950),
                    },
                    label: "Old Phone".to_string(),
                    signing_seed: [0u8; 32],
                    x25519_seed: [0u8; 32],
                    kem_seed: vec![0u8; 64],
                },
            ],
            conversations: Vec::new(),
            keys: vec![LocalKey {
                contract_key: [1u8; 32],
                key_version: 0,
                key: [9u8; 32],
                created_at: 1_000,
            }],
            blocked: vec![[7u8; 32]],
        };

        // 1. Stored v2 state migration.
        let v2_state = V2State {
            version: 5,
            active_identity: Some([0x99; 32]),
            identities: vec![make_v2_id()],
        };
        let mut state_bytes = Vec::new();
        ciborium::ser::into_writer(&v2_state, &mut state_bytes).unwrap();

        let (migrated, was_migrated) =
            DmDelegateStateV1::decode_with_migration(&state_bytes).expect("v2 state decodes");
        assert!(was_migrated);
        assert_eq!(migrated.storage_version, DM_DELEGATE_STORAGE_VERSION);
        assert_eq!(migrated.version, 5);
        let expected_id = identity_id_from_seed(&id_seed);
        assert_eq!(migrated.active_identity, Some(expected_id));
        let id_state = migrated.identity(&expected_id).expect("migrated identity");
        assert_eq!(id_state.devices.len(), 1);
        let dev = &id_state.devices[0];
        assert_eq!(dev.label, "Legacy Laptop");
        assert_eq!(
            dev.device.verifying_keys,
            signing_key_set_from_seed(&dev_signing_seed).verifying_keys()
        );
        assert_eq!(
            dev.device.device_id,
            device_id_from_vks(&dev.device.verifying_keys)
        );
        assert!(dev.device.kem_pk.validate().is_ok());

        // Re-encoding and decoding the migrated state reports was_migrated == false.
        let v3_bytes = migrated.encode().unwrap();
        let (_, migrated_again) = DmDelegateStateV1::decode_with_migration(&v3_bytes).unwrap();
        assert!(!migrated_again);

        // 2. v2 backup import migration.
        let v2_backup = V2Backup {
            version: 2,
            identities: vec![make_v2_id()],
            active_identity: Some([0x99; 32]),
        };
        let mut backup_bytes = Vec::new();
        ciborium::ser::into_writer(&v2_backup, &mut backup_bytes).unwrap();
        let mut fresh = DmDelegateStateV1::default();
        assert!(matches!(
            fresh.apply(DmDelegateRequestMsg::ImportBackup {
                bytes: backup_bytes
            }),
            DmDelegateResponseMsg::Ok
        ));
        assert_eq!(fresh.active_identity, Some(expected_id));
        assert_eq!(fresh.identity(&expected_id).unwrap().devices.len(), 1);
    }

    #[test]
    fn create_conversation_signs_meta_consistently_with_dm_state_new() {
        let mut delegate = DmDelegateStateV1::default();
        let alice_seed = [11u8; 32];
        let alice_id = init(&mut delegate, alice_seed);
        let alice_device = create_device_with(&mut delegate, alice_id, [21u8; 32], [31u8; 32]);
        let state = match delegate.apply(DmDelegateRequestMsg::CreateConversation {
            identity: alice_id,
            device_id: alice_device.device_id,
            conversation_id: [7u8; 32],
            created_at: 1_000,
        }) {
            DmDelegateResponseMsg::StateCreated { state } => state,
            other => panic!("expected StateCreated, got {other:?}"),
        };
        let sig = state
            .meta_signature
            .as_ref()
            .expect("create_conversation_state must sign meta");
        let creator_vks = signing_key_set_from_seed(&alice_seed).verifying_keys();
        fora_dm_core::verify_meta_signature(&state.meta, sig, &creator_vks)
            .expect("meta signature must verify with creator identity key");
        state
            .verify(&DmParamsV1::default())
            .expect("created conversation state must verify");
    }

    #[test]
    fn max_8192_byte_plaintext_encrypts_and_passes_contract_verification() {
        let mut delegate = DmDelegateStateV1::default();
        let alice_id = init(&mut delegate, [11u8; 32]);
        let alice_device = create_device_with(&mut delegate, alice_id, [21u8; 32], [31u8; 32]);
        let contract_key = [1u8; 32];
        let mut contract = match delegate.apply(DmDelegateRequestMsg::CreateConversation {
            identity: alice_id,
            device_id: alice_device.device_id,
            conversation_id: [2u8; 32],
            created_at: 1_000,
        }) {
            DmDelegateResponseMsg::StateCreated { state } => state,
            other => panic!("expected StateCreated, got {other:?}"),
        };
        assert!(matches!(
            store_key(&mut delegate, alice_id, contract_key, [9u8; 32]),
            DmDelegateResponseMsg::Ok
        ));

        let plaintext = vec![b'A'; MAX_MESSAGE_BYTES];
        let encrypted = match delegate.apply(DmDelegateRequestMsg::EncryptMessage {
            identity: alice_id,
            device_id: alice_device.device_id,
            contract_key,
            conversation_id: [2u8; 32],
            part: 0,
            key_version: 0,
            plaintext: plaintext.clone(),
            content_type: CONTENT_TYPE_TEXT,
            reply_to: None,
            created_at: 1_500,
            nonce: [5u8; 24],
        }) {
            DmDelegateResponseMsg::MessageCreated { message } => message,
            other => panic!("expected MessageCreated for 8192-byte plaintext, got {other:?}"),
        };
        assert_eq!(encrypted.message.declared_len as usize, MAX_MESSAGE_BYTES);
        assert_eq!(
            encrypted.message.ciphertext.len(),
            MAX_MESSAGE_CIPHERTEXT_BYTES
        );

        let params = DmParamsV1::default();
        contract
            .apply_delta(
                &params,
                &DmStateDeltaV1 {
                    messages: Some(vec![encrypted.clone()]),
                    ..Default::default()
                },
            )
            .expect("8192-byte encrypted DM message must pass dm-core contract verification");
        contract.verify(&params).expect("contract state verifies");

        let decrypted = delegate.apply(DmDelegateRequestMsg::DecryptMessage {
            identity: alice_id,
            contract_key,
            conversation_id: [2u8; 32],
            part: 0,
            device_vks: alice_device.verifying_keys,
            message: encrypted,
        });
        assert!(matches!(
            decrypted,
            DmDelegateResponseMsg::Plaintext { bytes } if bytes == plaintext
        ));

        // 8193-byte plaintext is rejected by dm-delegate.
        let too_large = delegate.apply(DmDelegateRequestMsg::EncryptMessage {
            identity: alice_id,
            device_id: alice_device.device_id,
            contract_key,
            conversation_id: [2u8; 32],
            part: 0,
            key_version: 0,
            plaintext: vec![b'B'; MAX_MESSAGE_BYTES + 1],
            content_type: CONTENT_TYPE_TEXT,
            reply_to: None,
            created_at: 1_600,
            nonce: [6u8; 24],
        });
        assert!(matches!(too_large, DmDelegateResponseMsg::Error { .. }));
    }

    #[test]
    fn store_conversation_key_enforces_key_and_conversation_caps() {
        let mut delegate = DmDelegateStateV1::default();
        let id = init(&mut delegate, [11u8; 32]);

        // Fill up to MAX_DELEGATE_CONVERSATIONS (one key each).
        for i in 0..MAX_DELEGATE_CONVERSATIONS {
            let mut ck = [0u8; 32];
            ck[..4].copy_from_slice(&(i as u32).to_le_bytes());
            let resp = delegate.apply(DmDelegateRequestMsg::StoreConversationKey {
                identity: id,
                contract_key: ck,
                conversation_id: ck,
                key_version: 0,
                key: [0x11u8; 32],
                peer: [0x22u8; 32],
                title: None,
                generation: 0,
                created_at: 1_000 + i as i64,
            });
            assert!(
                matches!(resp, DmDelegateResponseMsg::Ok),
                "failed at {i}: {resp:?}"
            );
        }

        // Next brand-new conversation must be rejected WITHOUT mutating `keys`.
        let overflow_ck = [0xFFu8; 32];
        let version_before = delegate.version;
        let resp = delegate.apply(DmDelegateRequestMsg::StoreConversationKey {
            identity: id,
            contract_key: overflow_ck,
            conversation_id: overflow_ck,
            key_version: 0,
            key: [0x33u8; 32],
            peer: [0x22u8; 32],
            title: None,
            generation: 0,
            created_at: 9_999,
        });
        assert!(
            matches!(resp, DmDelegateResponseMsg::Error { ref message } if message.contains("conversation cap")),
            "expected conversation cap error, got {resp:?}"
        );
        assert_eq!(delegate.version, version_before);
        let id_state = delegate.identity(&id).unwrap();
        assert_eq!(id_state.conversations.len(), MAX_DELEGATE_CONVERSATIONS);
        assert_eq!(id_state.keys.len(), MAX_DELEGATE_CONVERSATIONS);

        // Adding a second key version to existing conversations fills keys up to MAX_DELEGATE_KEYS.
        let remaining_keys = MAX_DELEGATE_KEYS - MAX_DELEGATE_CONVERSATIONS;
        for i in 0..remaining_keys {
            let mut ck = [0u8; 32];
            ck[..4].copy_from_slice(&(i as u32).to_le_bytes());
            let resp = delegate.apply(DmDelegateRequestMsg::StoreConversationKey {
                identity: id,
                contract_key: ck,
                conversation_id: ck,
                key_version: 1,
                key: [0x44u8; 32],
                peer: [0x22u8; 32],
                title: None,
                generation: 0,
                created_at: 5_000 + i as i64,
            });
            assert!(
                matches!(resp, DmDelegateResponseMsg::Ok),
                "failed key {i}: {resp:?}"
            );
        }
        assert_eq!(
            delegate.identity(&id).unwrap().keys.len(),
            MAX_DELEGATE_KEYS
        );

        // Next new key version on an existing conversation must be rejected by MAX_DELEGATE_KEYS.
        let existing_ck = [0u8; 32];
        let version_before_key_cap = delegate.version;
        let resp = delegate.apply(DmDelegateRequestMsg::StoreConversationKey {
            identity: id,
            contract_key: existing_ck,
            conversation_id: existing_ck,
            key_version: 2,
            key: [0x55u8; 32],
            peer: [0x22u8; 32],
            title: None,
            generation: 0,
            created_at: 10_000,
        });
        assert!(
            matches!(resp, DmDelegateResponseMsg::Error { ref message } if message.contains("key cap")),
            "expected key cap error, got {resp:?}"
        );
        assert_eq!(delegate.version, version_before_key_cap);
        assert_eq!(
            delegate.identity(&id).unwrap().keys.len(),
            MAX_DELEGATE_KEYS
        );

        // Re-storing an identical existing key for an existing conversation still succeeds.
        let resp = delegate.apply(DmDelegateRequestMsg::StoreConversationKey {
            identity: id,
            contract_key: existing_ck,
            conversation_id: existing_ck,
            key_version: 0,
            key: [0x11u8; 32],
            peer: [0x22u8; 32],
            title: Some("Updated Title".to_string()),
            generation: 0,
            created_at: 10_001,
        });
        assert!(matches!(resp, DmDelegateResponseMsg::Ok));
    }

    #[test]
    fn idempotent_open_conversation_key_does_not_bump_version() {
        let mut state = DmDelegateStateV1::default();
        let alice = init(&mut state, [11u8; 32]);
        let bob = init(&mut state, [44u8; 32]);
        let alice_dev = create_device_with(&mut state, alice, [21u8; 32], [31u8; 32]);
        let bob_dev = create_device_with(&mut state, bob, [22u8; 32], [32u8; 32]);
        let contract_key = [1u8; 32];
        store_key(&mut state, alice, contract_key, [9u8; 32]);

        let DmDelegateResponseMsg::SealedKey { key: sealed } =
            state.apply(DmDelegateRequestMsg::SealConversationKey {
                identity: alice,
                sealer_device: alice_dev.device_id,
                contract_key,
                conversation_id: [2u8; 32],
                key_version: 0,
                target_member: bob,
                target_device: bob_dev.device_id,
                target_kem_pk: bob_dev.kem_pk.clone(),
                nonce: [9u8; 24],
                sealed_at: 1_100,
            })
        else {
            panic!("sealed key missing");
        };

        // First open inserts the key and bumps version.
        let v_before = state.version;
        let first_open = state.apply(DmDelegateRequestMsg::OpenConversationKey {
            identity: bob,
            device_id: bob_dev.device_id,
            contract_key,
            conversation_id: [2u8; 32],
            signer_vks: alice_dev.verifying_keys.clone(),
            record: sealed.clone(),
        });
        assert!(matches!(
            first_open,
            DmDelegateResponseMsg::ConversationKey {
                key: Some(k),
                key_version: Some(0)
            } if k == [9u8; 32]
        ));
        assert_eq!(state.version, v_before + 1);

        // Second (idempotent) open returns the same key WITHOUT bumping version.
        let v_after_first = state.version;
        let second_open = state.apply(DmDelegateRequestMsg::OpenConversationKey {
            identity: bob,
            device_id: bob_dev.device_id,
            contract_key,
            conversation_id: [2u8; 32],
            signer_vks: alice_dev.verifying_keys.clone(),
            record: sealed.clone(),
        });
        assert!(matches!(
            second_open,
            DmDelegateResponseMsg::ConversationKey {
                key: Some(k),
                key_version: Some(0)
            } if k == [9u8; 32]
        ));
        assert_eq!(state.version, v_after_first);

        // Cross-conversation replay to OpenConversationKey is rejected.
        let wrong_conv = state.apply(DmDelegateRequestMsg::OpenConversationKey {
            identity: bob,
            device_id: bob_dev.device_id,
            contract_key,
            conversation_id: [99u8; 32],
            signer_vks: alice_dev.verifying_keys.clone(),
            record: sealed,
        });
        assert!(matches!(wrong_conv, DmDelegateResponseMsg::Error { .. }));

        // Cross-conversation and cross-part replay to DecryptMessage are rejected.
        let DmDelegateResponseMsg::MessageCreated { message: msg_p1 } =
            state.apply(DmDelegateRequestMsg::EncryptMessage {
                identity: alice,
                device_id: alice_dev.device_id,
                contract_key,
                conversation_id: [2u8; 32],
                part: 1,
                key_version: 0,
                plaintext: b"part 1 msg".to_vec(),
                content_type: CONTENT_TYPE_TEXT,
                reply_to: None,
                created_at: 1_500,
                nonce: [8u8; 24],
            })
        else {
            panic!("message missing");
        };
        let wrong_part = state.apply(DmDelegateRequestMsg::DecryptMessage {
            identity: bob,
            contract_key,
            conversation_id: [2u8; 32],
            part: 0,
            device_vks: alice_dev.verifying_keys.clone(),
            message: msg_p1.clone(),
        });
        assert!(matches!(wrong_part, DmDelegateResponseMsg::Error { .. }));
        let wrong_msg_conv = state.apply(DmDelegateRequestMsg::DecryptMessage {
            identity: bob,
            contract_key,
            conversation_id: [99u8; 32],
            part: 1,
            device_vks: alice_dev.verifying_keys.clone(),
            message: msg_p1.clone(),
        });
        assert!(matches!(wrong_msg_conv, DmDelegateResponseMsg::Error { .. }));
        let ok_p1 = state.apply(DmDelegateRequestMsg::DecryptMessage {
            identity: bob,
            contract_key,
            conversation_id: [2u8; 32],
            part: 1,
            device_vks: alice_dev.verifying_keys,
            message: msg_p1,
        });
        assert!(matches!(
            ok_p1,
            DmDelegateResponseMsg::Plaintext { bytes } if bytes == b"part 1 msg"
        ));
    }

    #[test]
    fn merge_backup_propagates_device_revocation_and_rejects_zero_seeds() {
        let id_seed = [61u8; 32];
        let mut local = DmDelegateStateV1::default();
        let id = init(&mut local, id_seed);
        let dev = create_device_with(&mut local, id, [62u8; 32], [63u8; 32]);

        // Clone to another device and revoke there at ts = 4_000.
        let mut remote = local.clone();
        assert!(matches!(
            remote.apply(DmDelegateRequestMsg::RevokeDevice {
                identity: id,
                device_id: dev.device_id,
                revoked_at: 4_000,
            }),
            DmDelegateResponseMsg::Ok
        ));
        let DmDelegateResponseMsg::Backup { bytes } =
            remote.apply(DmDelegateRequestMsg::ExportAll)
        else {
            panic!("expected backup");
        };

        // Importing the backup into `local` must revoke the active local device and wipe its seeds.
        assert!(matches!(
            local.apply(DmDelegateRequestMsg::ImportBackup { bytes }),
            DmDelegateResponseMsg::Ok
        ));
        let local_dev = local
            .identity(&id)
            .unwrap()
            .devices
            .iter()
            .find(|d| d.device.device_id == dev.device_id)
            .unwrap();
        assert_eq!(local_dev.device.revoked_at, Some(4_000));
        assert_eq!(local_dev.signing_seed, [0u8; 32]);
        assert_eq!(local_dev.kem_seed, [0u8; 32]);

        // A later backup with an earlier revocation timestamp (3_000) keeps earliest revoked_at.
        let mut earlier = DmDelegateStateV1::default();
        init(&mut earlier, id_seed);
        create_device_with(&mut earlier, id, [62u8; 32], [63u8; 32]);
        earlier.apply(DmDelegateRequestMsg::RevokeDevice {
            identity: id,
            device_id: dev.device_id,
            revoked_at: 3_000,
        });
        let DmDelegateResponseMsg::Backup {
            bytes: earlier_bytes,
        } = earlier.apply(DmDelegateRequestMsg::ExportAll)
        else {
            panic!("expected earlier backup");
        };
        assert!(matches!(
            local.apply(DmDelegateRequestMsg::ImportBackup {
                bytes: earlier_bytes
            }),
            DmDelegateResponseMsg::Ok
        ));
        assert_eq!(
            local
                .identity(&id)
                .unwrap()
                .devices
                .iter()
                .find(|d| d.device.device_id == dev.device_id)
                .unwrap()
                .device
                .revoked_at,
            Some(3_000)
        );

        // Non-revoked device with all-zero seeds in a backup must be rejected.
        let zero_sk = signing_key_set_from_seed(&[0u8; 32]);
        let zero_kem = kem_secret_from_seed(&[0u8; 32]);
        let bad_backup = DmBackupV1 {
            version: DM_DELEGATE_STORAGE_VERSION,
            identities: vec![DmIdentityBackup {
                identity_seed: [71u8; 32],
                devices: vec![DmDeviceBackup {
                    device: DmDevice {
                        device_id: device_id_from_vks(&zero_sk.verifying_keys()),
                        verifying_keys: zero_sk.verifying_keys(),
                        kem_pk: zero_kem.public_key().clone(),
                        created_at: 1_000,
                        revoked_at: None,
                    },
                    label: "Zero".to_string(),
                    signing_seed: [0u8; 32],
                    kem_seed: [0u8; 32],
                }],
                conversations: Vec::new(),
                keys: Vec::new(),
                blocked: Vec::new(),
            }],
            active_identity: None,
        };
        let mut bad_bytes = Vec::new();
        ciborium::ser::into_writer(&bad_backup, &mut bad_bytes).unwrap();
        let mut fresh = DmDelegateStateV1::default();
        let resp = fresh.apply(DmDelegateRequestMsg::ImportBackup { bytes: bad_bytes });
        assert!(
            matches!(resp, DmDelegateResponseMsg::Error { ref message } if message.contains("non-zero")),
            "expected non-zero seed rejection, got {resp:?}"
        );
    }

    #[test]
    fn delegate_enforces_blocked_title_and_draft_caps() {
        let mut state = DmDelegateStateV1::default();
        let id = init(&mut state, [81u8; 32]);
        let ck = [82u8; 32];

        // Oversized title rejected.
        let bad_title = state.apply(DmDelegateRequestMsg::StoreConversationKey {
            identity: id,
            contract_key: ck,
            conversation_id: ck,
            key_version: 0,
            key: [9u8; 32],
            peer: [3u8; 32],
            title: Some("x".repeat(MAX_DELEGATE_TITLE_BYTES + 1)),
            generation: 0,
            created_at: 1_000,
        });
        assert!(matches!(bad_title, DmDelegateResponseMsg::Error { .. }));

        // Store valid conversation, then test oversized draft rejected.
        assert!(matches!(
            store_key(&mut state, id, ck, [9u8; 32]),
            DmDelegateResponseMsg::Ok
        ));
        let bad_draft = state.apply(DmDelegateRequestMsg::SetDraft {
            identity: id,
            contract_key: ck,
            draft: Some("d".repeat(MAX_DELEGATE_DRAFT_BYTES + 1)),
        });
        assert!(matches!(bad_draft, DmDelegateResponseMsg::Error { .. }));

        // Fill blocked list to MAX_DELEGATE_BLOCKED; next new target rejected.
        for i in 0..MAX_DELEGATE_BLOCKED {
            let mut target = [0u8; 32];
            target[..4].copy_from_slice(&(i as u32).to_le_bytes());
            assert!(matches!(
                state.apply(DmDelegateRequestMsg::BlockIdentity {
                    identity: id,
                    target,
                    blocked: true,
                }),
                DmDelegateResponseMsg::Ok
            ));
        }
        let overflow = state.apply(DmDelegateRequestMsg::BlockIdentity {
            identity: id,
            target: [0xFFu8; 32],
            blocked: true,
        });
        assert!(matches!(overflow, DmDelegateResponseMsg::Error { .. }));
    }

    #[test]
    fn audit_5a_dirty_flags_conversation_id_binding_and_version_guard() {
        let mut state = DmDelegateStateV1::default();
        // Reset on empty state is a no-op (dirty == false).
        let (resp, dirty) = state.apply_with_dirty(DmDelegateRequestMsg::Reset { identity: None });
        assert!(matches!(resp, DmDelegateResponseMsg::Ok));
        assert!(!dirty);

        let id = init(&mut state, [91u8; 32]);
        let dev = create_device_with(&mut state, id, [92u8; 32], [93u8; 32]);

        // Oversized signing domain / payload rejected.
        let bad_domain = state.apply(DmDelegateRequestMsg::SignIdentity {
            identity: id,
            domain: vec![b'x'; MAX_SIGN_DOMAIN_BYTES + 1],
            bytes: b"hi".to_vec(),
        });
        assert!(matches!(bad_domain, DmDelegateResponseMsg::Error { .. }));
        let bad_payload = state.apply(DmDelegateRequestMsg::SignDevice {
            identity: id,
            device_id: dev.device_id,
            domain: DM_SIGN_DOMAIN.to_vec(),
            bytes: vec![0u8; MAX_SIGN_PAYLOAD_BYTES + 1],
        });
        assert!(matches!(bad_payload, DmDelegateResponseMsg::Error { .. }));

        // Store conversation key with non-zero conversation_id.
        let ck = [94u8; 32];
        let conv_id = [95u8; 32];
        let (resp, dirty) = state.apply_with_dirty(DmDelegateRequestMsg::StoreConversationKey {
            identity: id,
            contract_key: ck,
            conversation_id: conv_id,
            key_version: 0,
            key: [9u8; 32],
            peer: [3u8; 32],
            title: Some("Chat".to_string()),
            generation: 0,
            created_at: 1_000,
        });
        assert!(matches!(resp, DmDelegateResponseMsg::Ok));
        assert!(dirty);

        // Identical re-store is a no-op (dirty == false).
        let (resp, dirty) = state.apply_with_dirty(DmDelegateRequestMsg::StoreConversationKey {
            identity: id,
            contract_key: ck,
            conversation_id: conv_id,
            key_version: 0,
            key: [9u8; 32],
            peer: [3u8; 32],
            title: Some("Chat".to_string()),
            generation: 0,
            created_at: 1_000,
        });
        assert!(matches!(resp, DmDelegateResponseMsg::Ok));
        assert!(!dirty);

        // Conflicting conversation_id for the same contract_key must be rejected.
        let conflict = state.apply(DmDelegateRequestMsg::StoreConversationKey {
            identity: id,
            contract_key: ck,
            conversation_id: [96u8; 32],
            key_version: 1,
            key: [10u8; 32],
            peer: [3u8; 32],
            title: None,
            generation: 0,
            created_at: 1_100,
        });
        assert!(matches!(conflict, DmDelegateResponseMsg::Error { .. }));

        // Backup import with newer last_message_at and zero conversation_id must preserve non-zero conversation_id.
        let mut zero_conv_backup = DmBackupV1 {
            version: DM_DELEGATE_STORAGE_VERSION,
            identities: vec![DmIdentityBackup {
                identity_seed: [91u8; 32],
                devices: Vec::new(),
                conversations: vec![DmConversationInfo {
                    contract_key: ck,
                    conversation_id: [0u8; 32],
                    peer: [3u8; 32],
                    title: None,
                    generation: 0,
                    last_message_at: 2_000,
                    last_message_id: None,
                    unread: 0,
                    key_versions: vec![0],
                    draft: None,
                }],
                keys: Vec::new(),
                blocked: Vec::new(),
            }],
            active_identity: None,
        };
        let mut backup_bytes = Vec::new();
        ciborium::ser::into_writer(&zero_conv_backup, &mut backup_bytes).unwrap();
        assert!(matches!(
            state.apply(DmDelegateRequestMsg::ImportBackup {
                bytes: backup_bytes,
            }),
            DmDelegateResponseMsg::Ok
        ));
        assert_eq!(
            state.identity(&id).unwrap().conversations[0].conversation_id,
            conv_id
        );

        // Backup with conflicting non-zero conversation_id must fail.
        zero_conv_backup.identities[0].conversations[0].conversation_id = [99u8; 32];
        let mut bad_backup = Vec::new();
        ciborium::ser::into_writer(&zero_conv_backup, &mut bad_backup).unwrap();
        assert!(matches!(
            state.apply(DmDelegateRequestMsg::ImportBackup { bytes: bad_backup }),
            DmDelegateResponseMsg::Error { .. }
        ));

        // Repeat revoke / block / draft / remove no-op checks.
        let (_, dirty1) = state.apply_with_dirty(DmDelegateRequestMsg::RevokeDevice {
            identity: id,
            device_id: dev.device_id,
            revoked_at: 5_000,
        });
        assert!(dirty1);
        let (_, dirty2) = state.apply_with_dirty(DmDelegateRequestMsg::RevokeDevice {
            identity: id,
            device_id: dev.device_id,
            revoked_at: 5_000,
        });
        assert!(!dirty2);

        let (_, dirty_rm_missing) =
            state.apply_with_dirty(DmDelegateRequestMsg::RemoveConversation {
                identity: id,
                contract_key: [0xAA; 32],
            });
        assert!(!dirty_rm_missing);

        // Future storage_version > DM_DELEGATE_STORAGE_VERSION must be rejected on decode.
        let mut future_state = state.clone();
        future_state.storage_version = DM_DELEGATE_STORAGE_VERSION + 1;
        let encoded = future_state.encode().unwrap();
        assert!(DmDelegateStateV1::decode_with_migration(&encoded).is_err());
    }
}
