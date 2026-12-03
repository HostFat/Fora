//! Persistent DM state owned by the delegate.
//!
//! One entry per derived DM identity lets a device hold the DMs of several
//! Plaza profiles. Devices, conversation keys, index and block list are scoped
//! to the identity; operations remain pure and testable without a runtime.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use ed25519_dalek::{Signer, SigningKey};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{B32, DecapsulationKey, EncapsulationKey, MlKem768, Seed};
use fora_dm_core::delegate::*;
use fora_dm_core::{
    sign_meta, vk_from_bytes, AuthorizedDmDevice, AuthorizedDmMember, AuthorizedDmMessage,
    AuthorizedSealedDmKey, DmContractId, DmDevice, DmDeviceId, DmIdentityId, DmInvite, DmMember,
    DmMembersV1, DmMessage, DmMessageId, DmMetaV1, DmRole, DmStateV1, SealedDmKey,
    CONTENT_TYPE_ATTACHMENT, CONTENT_TYPE_SYSTEM, CONTENT_TYPE_TEXT,
    KEY_SUITE_X25519_MLKEM768_XCHACHA20, MAX_MESSAGE_BYTES, MAX_MESSAGE_CIPHERTEXT_BYTES,
};
use serde::{Deserialize, Serialize};
use std::sync::atomic::{compiler_fence, Ordering};

const MAX_DELEGATE_IDENTITIES: usize = 64;
const MAX_DELEGATE_DEVICES: usize = 64;
const MAX_DELEGATE_CONVERSATIONS: usize = 2_048;
const MAX_DELEGATE_KEYS: usize = 4_096;
const MAX_BACKUP_BYTES: usize = 4 * 1024 * 1024;

pub(crate) fn wipe_bytes(buf: &mut [u8]) {
    for byte in buf.iter_mut() {
        unsafe {
            core::ptr::write_volatile(byte, 0);
        }
    }
    compiler_fence(Ordering::SeqCst);
}

#[derive(Clone, Serialize, Deserialize)]
pub struct LocalDevice {
    pub device: DmDevice,
    pub label: String,
    pub signing_seed: [u8; 32],
    pub x25519_seed: [u8; 32],
    pub kem_seed: Vec<u8>,
}

impl std::fmt::Debug for LocalDevice {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("LocalDevice")
            .field("device", &self.device)
            .field("label", &self.label)
            .field("signing_seed", &"<redacted>")
            .field("x25519_seed", &"<redacted>")
            .field("kem_seed", &"<redacted>")
            .finish()
    }
}

impl Drop for LocalDevice {
    fn drop(&mut self) {
        wipe_bytes(&mut self.signing_seed);
        wipe_bytes(&mut self.x25519_seed);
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

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DmDelegateStateV1 {
    pub version: u32,
    /// Last identity initialized on this device. Used by join links that open
    /// without a selected board.
    #[serde(default)]
    pub active_identity: Option<DmIdentityId>,
    pub identities: Vec<DmIdentityStateV1>,
}

impl DmIdentityStateV1 {
    pub fn identity(&self) -> DmIdentityId {
        identity_public(&self.identity_seed)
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
        x25519_seed: [u8; 32],
        kem_seed: Vec<u8>,
        created_at: i64,
    ) -> DmDelegateResponseMsg {
        if self.devices.len() >= MAX_DELEGATE_DEVICES {
            return DmDelegateResponseMsg::error("device cap reached");
        }
        if label.len() > 64 {
            return DmDelegateResponseMsg::error("device label is too long");
        }
        if signing_seed == [0u8; 32] || x25519_seed == [0u8; 32] {
            return DmDelegateResponseMsg::error("device seeds must be non-zero");
        }
        let Ok(kem_seed_array) = <[u8; 64]>::try_from(kem_seed.as_slice()) else {
            return DmDelegateResponseMsg::error("ML-KEM seed must be 64 bytes");
        };
        if kem_seed_array == [0u8; 64] {
            return DmDelegateResponseMsg::error("ML-KEM seed must be non-zero");
        }
        let signing = SigningKey::from_bytes(&signing_seed);
        let device_id = signing.verifying_key().to_bytes();
        if self
            .devices
            .iter()
            .any(|local| local.device.device_id == device_id)
        {
            return DmDelegateResponseMsg::error("device already exists");
        }
        let x25519_secret = x25519_dalek::StaticSecret::from(x25519_seed);
        let x25519_pk = x25519_dalek::PublicKey::from(&x25519_secret).to_bytes();
        let kem_ek = ml_kem_encapsulation_key(&kem_seed_array);
        let device = DmDevice {
            device_id,
            signing_key: device_id,
            x25519_pk,
            kem_ek,
            created_at,
            revoked_at: None,
        };
        self.devices.push(LocalDevice {
            device: device.clone(),
            label: label.clone(),
            signing_seed,
            x25519_seed,
            kem_seed,
        });
        DmDelegateResponseMsg::DeviceCreated { device, label }
    }

    fn revoke_device(
        &mut self,
        device_id: DmDeviceId,
        revoked_at: i64,
    ) -> DmDelegateResponseMsg {
        let Some(local) = self
            .devices
            .iter_mut()
            .find(|local| local.device.device_id == device_id)
        else {
            return DmDelegateResponseMsg::error("device not found");
        };
        if local.device.revoked_at.is_none() {
            local.device.revoked_at = Some(revoked_at);
        }
        wipe_bytes(&mut local.signing_seed);
        wipe_bytes(&mut local.x25519_seed);
        wipe_bytes(&mut local.kem_seed);
        DmDelegateResponseMsg::Ok
    }

    fn active_device(&self, device_id: &DmDeviceId) -> Result<&LocalDevice, DmDelegateResponseMsg> {
        let Some(local) = self
            .devices
            .iter()
            .find(|local| &local.device.device_id == device_id)
        else {
            return Err(DmDelegateResponseMsg::error("device not found"));
        };
        if local.device.revoked_at.is_some() {
            return Err(DmDelegateResponseMsg::error("device is revoked"));
        }
        Ok(local)
    }

    fn sign_identity(&self, bytes: &[u8]) -> DmDelegateResponseMsg {
        let signature = SigningKey::from_bytes(&self.identity_seed).sign(bytes);
        DmDelegateResponseMsg::Signature { signature }
    }

    fn sign_device(&self, device_id: DmDeviceId, bytes: &[u8]) -> DmDelegateResponseMsg {
        let local = match self.active_device(&device_id) {
            Ok(local) => local,
            Err(error) => return error,
        };
        let signature = SigningKey::from_bytes(&local.signing_seed).sign(bytes);
        DmDelegateResponseMsg::Signature { signature }
    }

    fn create_conversation_state(
        &self,
        device_id: DmDeviceId,
        conversation_id: [u8; 32],
        created_at: i64,
    ) -> DmDelegateResponseMsg {
        let local = match self.active_device(&device_id) {
            Ok(local) => local,
            Err(error) => return error,
        };
        let identity_sk = SigningKey::from_bytes(&self.identity_seed);
        let authorized_device =
            AuthorizedDmDevice::new(local.device.clone(), &identity_sk);
        let member = DmMember {
            identity: self.identity(),
            version: 0,
            role: DmRole::Creator,
            joined_at: created_at,
            devices: vec![authorized_device],
            left_at: None,
            conversation_id,
            join_token: None,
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
        invite_id: [u8; 32],
        token: [u8; 32],
        created_at: i64,
        expires_at: i64,
        bound_identity: Option<DmIdentityId>,
    ) -> DmDelegateResponseMsg {
        let identity_sk = SigningKey::from_bytes(&self.identity_seed);
        let invite = DmInvite::new(
            invite_id,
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
            Err(error) => return error,
        };
        let identity_sk = SigningKey::from_bytes(&self.identity_seed);
        let authorized_device =
            AuthorizedDmDevice::new(local.device.clone(), &identity_sk);
        let member = DmMember {
            identity: self.identity(),
            version: 0,
            role: DmRole::Member,
            joined_at: created_at,
            devices: vec![authorized_device],
            left_at: None,
            conversation_id,
            join_token,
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
    ) -> DmDelegateResponseMsg {
        if key == [0u8; 32] {
            return DmDelegateResponseMsg::error("conversation key is empty");
        }
        let existing_key = self.keys.iter().find(|existing| {
            existing.contract_key == contract_key && existing.key_version == key_version
        });
        if let Some(existing) = existing_key {
            if existing.key != key {
                return DmDelegateResponseMsg::error(
                    "a different key already exists for this version",
                );
            }
        }
        let is_new_key = existing_key.is_none();
        let is_new_conversation = !self
            .conversations
            .iter()
            .any(|conversation| conversation.contract_key == contract_key);
        if is_new_key && self.keys.len() >= MAX_DELEGATE_KEYS {
            return DmDelegateResponseMsg::error("conversation key cap reached");
        }
        if is_new_conversation && self.conversations.len() >= MAX_DELEGATE_CONVERSATIONS {
            return DmDelegateResponseMsg::error("conversation cap reached");
        }
        if is_new_key {
            self.keys.push(LocalKey {
                contract_key,
                key_version,
                key,
                created_at,
            });
        }

        if let Some(conversation) = self
            .conversations
            .iter_mut()
            .find(|conversation| conversation.contract_key == contract_key)
        {
            if !conversation.key_versions.contains(&key_version) {
                conversation.key_versions.push(key_version);
                conversation.key_versions.sort_unstable();
            }
            conversation.conversation_id = conversation_id;
            conversation.peer = peer;
            if title.is_some() {
                conversation.title = title;
            }
            conversation.generation = conversation.generation.max(generation);
            conversation.last_message_at = conversation.last_message_at.max(created_at);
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
        }
        DmDelegateResponseMsg::Ok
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
    ) -> DmDelegateResponseMsg {
        let Some(conversation) = self
            .conversations
            .iter_mut()
            .find(|conversation| conversation.contract_key == contract_key)
        else {
            return DmDelegateResponseMsg::error("conversation not found");
        };
        conversation.last_message_id = Some(last_message);
        conversation.unread = unread;
        conversation.last_message_at = conversation.last_message_at.max(updated_at);
        DmDelegateResponseMsg::Ok
    }

    fn set_draft(
        &mut self,
        contract_key: DmContractId,
        draft: Option<String>,
    ) -> DmDelegateResponseMsg {
        let Some(conversation) = self
            .conversations
            .iter_mut()
            .find(|conversation| conversation.contract_key == contract_key)
        else {
            return DmDelegateResponseMsg::error("conversation not found");
        };
        conversation.draft = draft.filter(|draft| !draft.is_empty());
        DmDelegateResponseMsg::Ok
    }

    fn set_blocked(&mut self, target: DmIdentityId, blocked: bool) -> DmDelegateResponseMsg {
        self.blocked.retain(|existing| *existing != target);
        if blocked {
            self.blocked.push(target);
            self.blocked.sort_unstable();
        }
        DmDelegateResponseMsg::Ok
    }

    fn remove_conversation(&mut self, contract_key: DmContractId) -> DmDelegateResponseMsg {
        self.conversations
            .retain(|conversation| conversation.contract_key != contract_key);
        self.keys
            .retain(|key| key.contract_key != contract_key);
        DmDelegateResponseMsg::Ok
    }

    fn key_for(&self, contract_key: DmContractId, key_version: u32) -> Option<[u8; 32]> {
        self.keys
            .iter()
            .find(|key| key.contract_key == contract_key && key.key_version == key_version)
            .map(|key| key.key)
    }

    #[allow(clippy::too_many_arguments)]
    fn seal_conversation_key(
        &self,
        sealer_device: DmDeviceId,
        contract_key: DmContractId,
        key_version: u32,
        target_member: DmIdentityId,
        target_device: DmDeviceId,
        target_x25519_pk: [u8; 32],
        target_kem_ek: Vec<u8>,
        ephemeral_seed: [u8; 32],
        kem_seed: [u8; 32],
        nonce: [u8; 24],
        sealed_at: i64,
    ) -> DmDelegateResponseMsg {
        if ephemeral_seed == [0u8; 32] || kem_seed == [0u8; 32] || nonce == [0u8; 24] {
            return DmDelegateResponseMsg::error(
                "ephemeral seed, KEM seed, and nonce must be non-zero",
            );
        }
        let Some(key) = self.key_for(contract_key, key_version) else {
            return DmDelegateResponseMsg::error("conversation key not found");
        };
        let sealer = match self.active_device(&sealer_device) {
            Ok(device) => device,
            Err(error) => return error,
        };
        let ek = match ml_kem_encapsulation_key_from_bytes(&target_kem_ek) {
            Ok(ek) => ek,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        let ephemeral = x25519_dalek::StaticSecret::from(ephemeral_seed);
        let ephemeral_public = x25519_dalek::PublicKey::from(&ephemeral);
        let recipient = x25519_dalek::PublicKey::from(target_x25519_pk);
        let x25519_shared = ephemeral.diffie_hellman(&recipient);
        if !x25519_shared.was_contributory() {
            return DmDelegateResponseMsg::error("non-contributory X25519 recipient key");
        }
        let (kem_ciphertext, kem_shared) =
            ek.encapsulate_deterministic(&B32::from(kem_seed));
        let ephemeral_pk_bytes = ephemeral_public.to_bytes();
        let kem_ct_bytes = kem_ciphertext.as_slice();
        let sealed = match seal_key_bytes(
            &key,
            x25519_shared.as_bytes(),
            kem_shared.as_slice(),
            &ephemeral_pk_bytes,
            &target_x25519_pk,
            kem_ct_bytes,
            &contract_key,
            &sealed_key_aad(contract_key, key_version, target_member, target_device),
            &nonce,
        ) {
            Ok(sealed) => sealed,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        let record = SealedDmKey {
            key_version,
            member: target_member,
            device: target_device,
            suite: KEY_SUITE_X25519_MLKEM768_XCHACHA20,
            ephemeral_x25519_pk: ephemeral_pk_bytes,
            kem_ciphertext: kem_ct_bytes.to_vec(),
            ciphertext: sealed,
            nonce,
            sealed_at,
        };
        let authorized = AuthorizedSealedDmKey::new(
            record,
            &SigningKey::from_bytes(&sealer.signing_seed),
        );
        DmDelegateResponseMsg::SealedKey { key: authorized }
    }

    fn open_conversation_key(
        &mut self,
        device_id: DmDeviceId,
        contract_key: DmContractId,
        authorized: &AuthorizedSealedDmKey,
    ) -> (DmDelegateResponseMsg, bool) {
        let sealer_vk = match vk_from_bytes(&authorized.signer) {
            Ok(vk) => vk,
            Err(error) => return (DmDelegateResponseMsg::error(error), false),
        };
        if let Err(error) = authorized.verify(&sealer_vk) {
            return (
                DmDelegateResponseMsg::error(format!("invalid sealed key signature: {error}")),
                false,
            );
        }
        let record = &authorized.record;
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
            Err(error) => return (error, false),
        };
        let Ok(kem_seed) = <[u8; 64]>::try_from(device.kem_seed.as_slice()) else {
            return (
                DmDelegateResponseMsg::error("stored ML-KEM seed is invalid"),
                false,
            );
        };
        let decapsulation = DecapsulationKey::<MlKem768>::from_seed(Seed::from(kem_seed));
        let kem_shared = match decapsulation.decapsulate_slice(&record.kem_ciphertext) {
            Ok(shared) => shared,
            Err(_) => return (DmDelegateResponseMsg::error("invalid ML-KEM ciphertext"), false),
        };
        let own = x25519_dalek::StaticSecret::from(device.x25519_seed);
        let ephemeral = x25519_dalek::PublicKey::from(record.ephemeral_x25519_pk);
        let x25519_shared = own.diffie_hellman(&ephemeral);
        if !x25519_shared.was_contributory() {
            return (
                DmDelegateResponseMsg::error("non-contributory X25519 ephemeral key"),
                false,
            );
        }
        let own_x25519_pk = device.device.x25519_pk;
        let key = match open_key_bytes(
            &record.ciphertext,
            x25519_shared.as_bytes(),
            kem_shared.as_slice(),
            &record.ephemeral_x25519_pk,
            &own_x25519_pk,
            &record.kem_ciphertext,
            &contract_key,
            &sealed_key_aad(
                contract_key,
                record.key_version,
                record.member,
                record.device,
            ),
            &record.nonce,
        ) {
            Ok(key) => key,
            Err(error) => return (DmDelegateResponseMsg::error(error), false),
        };
        if key == [0u8; 32] {
            return (
                DmDelegateResponseMsg::error("opened conversation key is empty"),
                false,
            );
        }
        let mut mutated = false;
        if let Some(existing) = self.key_for(contract_key, record.key_version) {
            if existing != key {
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
                key,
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
                key: Some(key),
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
        let Some(key) = self.key_for(contract_key, key_version) else {
            return DmDelegateResponseMsg::error("conversation key not found");
        };
        if !(CONTENT_TYPE_TEXT..=CONTENT_TYPE_ATTACHMENT).contains(&content_type) {
            return DmDelegateResponseMsg::error("unsupported content type");
        }
        let device = match self.active_device(&device_id) {
            Ok(device) => device,
            Err(error) => return error,
        };
        let author = self.identity();
        let aad = message_aad(
            contract_key,
            author,
            device_id,
            key_version,
            created_at,
            content_type,
            reply_to,
        );
        let ciphertext = match encrypt_bytes(&key, plaintext, &aad, &nonce) {
            Ok(ciphertext) => ciphertext,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        if ciphertext.len() > MAX_MESSAGE_CIPHERTEXT_BYTES {
            return DmDelegateResponseMsg::error("message ciphertext is too large");
        }
        let message = DmMessage {
            id: [0u8; 32],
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
        let authorized = AuthorizedDmMessage::new(
            message,
            &SigningKey::from_bytes(&device.signing_seed),
        );
        DmDelegateResponseMsg::MessageCreated {
            message: authorized,
        }
    }

    fn decrypt_message(
        &self,
        contract_key: DmContractId,
        message: &AuthorizedDmMessage,
    ) -> DmDelegateResponseMsg {
        let device_vk = match vk_from_bytes(&message.message.device) {
            Ok(vk) => vk,
            Err(error) => return DmDelegateResponseMsg::error(error),
        };
        if let Err(error) = message.verify(&device_vk) {
            return DmDelegateResponseMsg::error(format!("invalid message signature: {error}"));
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
            message.message.author,
            message.message.device,
            message.message.key_version,
            message.message.created_at,
            message.message.content_type,
            message.message.reply_to,
        );
        match decrypt_bytes(
            &key,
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
                    x25519_seed: local.x25519_seed,
                    kem_seed: local.kem_seed.clone(),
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
        for mut device in backup.devices.drain(..) {
            if device.label.len() > 64 {
                return Err("backup device label is too long".to_string());
            }
            if device.device.device_id != device.device.signing_key {
                return Err("backup device id does not match signing key".to_string());
            }
            if device.device.revoked_at.is_none() {
                let derived_signing = SigningKey::from_bytes(&device.signing_seed)
                    .verifying_key()
                    .to_bytes();
                if derived_signing != device.device.device_id {
                    return Err("backup device signing seed does not match device_id".to_string());
                }
                let x25519_secret = x25519_dalek::StaticSecret::from(device.x25519_seed);
                let derived_x25519 = x25519_dalek::PublicKey::from(&x25519_secret).to_bytes();
                if derived_x25519 != device.device.x25519_pk {
                    return Err("backup device X25519 seed does not match public key".to_string());
                }
                let kem_seed_arr = <[u8; 64]>::try_from(device.kem_seed.as_slice())
                    .map_err(|_| "backup device ML-KEM seed must be 64 bytes".to_string())?;
                if ml_kem_encapsulation_key(&kem_seed_arr) != device.device.kem_ek {
                    return Err(
                        "backup device ML-KEM seed does not match encapsulation key".to_string()
                    );
                }
            }
            if !self
                .devices
                .iter()
                .any(|local| local.device.device_id == device.device.device_id)
            {
                if self.devices.len() >= MAX_DELEGATE_DEVICES {
                    return Err("device cap reached during backup import".to_string());
                }
                self.devices.push(LocalDevice {
                    device: device.device.clone(),
                    label: std::mem::take(&mut device.label),
                    signing_seed: device.signing_seed,
                    x25519_seed: device.x25519_seed,
                    kem_seed: std::mem::take(&mut device.kem_seed),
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
            if let Some(existing) = self
                .conversations
                .iter_mut()
                .find(|existing| existing.contract_key == conversation.contract_key)
            {
                let mut merged_versions = existing.key_versions.clone();
                for version in &conversation.key_versions {
                    if !merged_versions.contains(version) {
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
                existing.generation = merged_generation;
                existing.key_versions = merged_versions;
            } else {
                if self.conversations.len() >= MAX_DELEGATE_CONVERSATIONS {
                    return Err("conversation cap reached during backup import".to_string());
                }
                self.conversations.push(conversation);
            }
        }
        for identity in backup.blocked.drain(..) {
            if !self.blocked.contains(&identity) {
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
    ) -> Result<&mut DmIdentityStateV1, DmDelegateResponseMsg> {
        self.identity_mut(identity)
            .ok_or_else(|| DmDelegateResponseMsg::error("DM identity is not initialized"))
    }

    pub fn encode(&self) -> Result<Vec<u8>, String> {
        let mut bytes = Vec::new();
        if let Err(error) = ciborium::ser::into_writer(self, &mut bytes) {
            wipe_bytes(&mut bytes);
            return Err(format!("encode delegate state: {error}"));
        }
        Ok(bytes)
    }

    pub fn decode(bytes: &[u8]) -> Result<Self, String> {
        ciborium::de::from_reader(bytes).map_err(|error| format!("decode delegate state: {error}"))
    }

    pub fn apply(&mut self, request: DmDelegateRequestMsg) -> DmDelegateResponseMsg {
        match request {
            DmDelegateRequestMsg::GetActiveIdentity => DmDelegateResponseMsg::ActiveIdentity {
                identity: self.active_identity,
            },
            DmDelegateRequestMsg::GetStatus { identity } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                DmDelegateResponseMsg::Status {
                    identity,
                    devices: state.device_infos(),
                    conversations: state.conversations.len(),
                    blocked: state.blocked.len(),
                }
            }
            DmDelegateRequestMsg::Reset { identity } => {
                if let Some(identity) = identity {
                    self.identities.retain(|state| state.identity() != identity);
                    if self.active_identity == Some(identity) {
                        self.active_identity = None;
                    }
                } else {
                    self.identities.clear();
                    self.active_identity = None;
                }
                self.version = self.version.saturating_add(1);
                DmDelegateResponseMsg::Ok
            }
            DmDelegateRequestMsg::InitIdentity { identity_seed } => {
                if identity_seed == [0u8; 32] {
                    return DmDelegateResponseMsg::error("DM identity seed must be non-zero");
                }
                let identity = identity_public(&identity_seed);
                if let Some(existing) = self.identity(&identity) {
                    if existing.identity_seed != identity_seed {
                        return DmDelegateResponseMsg::error(
                            "DM identity seed does not match the stored identity",
                        );
                    }
                } else {
                    if self.identities.len() >= MAX_DELEGATE_IDENTITIES {
                        return DmDelegateResponseMsg::error("identity cap reached");
                    }
                    self.identities.push(DmIdentityStateV1 {
                        identity_seed,
                        devices: Vec::new(),
                        conversations: Vec::new(),
                        keys: Vec::new(),
                        blocked: Vec::new(),
                    });
                }
                self.active_identity = Some(identity);
                self.version = self.version.saturating_add(1);
                DmDelegateResponseMsg::Ok
            }
            DmDelegateRequestMsg::CreateDevice {
                identity,
                label,
                signing_seed,
                x25519_seed,
                kem_seed,
                created_at,
            } => {
                let state = match self.require_identity(&identity) {
                    Ok(state) => state,
                    Err(error) => return error,
                };
                let response =
                    state.create_device(label, signing_seed, x25519_seed, kem_seed, created_at);
                if matches!(response, DmDelegateResponseMsg::DeviceCreated { .. }) {
                    self.version = self.version.saturating_add(1);
                }
                response
            }
            DmDelegateRequestMsg::ListDevices { identity } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                DmDelegateResponseMsg::Devices {
                    devices: state.device_infos(),
                }
            }
            DmDelegateRequestMsg::RevokeDevice {
                identity,
                device_id,
                revoked_at,
            } => {
                let state = match self.require_identity(&identity) {
                    Ok(state) => state,
                    Err(error) => return error,
                };
                let response = state.revoke_device(device_id, revoked_at);
                if matches!(response, DmDelegateResponseMsg::Ok) {
                    self.version = self.version.saturating_add(1);
                }
                response
            }
            DmDelegateRequestMsg::SignIdentity { identity, bytes } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                state.sign_identity(&bytes)
            }
            DmDelegateRequestMsg::SignDevice {
                identity,
                device_id,
                bytes,
            } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                state.sign_device(device_id, &bytes)
            }
            DmDelegateRequestMsg::CreateConversation {
                identity,
                device_id,
                conversation_id,
                created_at,
            } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                state.create_conversation_state(device_id, conversation_id, created_at)
            }
            DmDelegateRequestMsg::CreateInvite {
                identity,
                invite_id,
                token,
                created_at,
                expires_at,
                bound_identity,
            } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                state.create_invite(invite_id, token, created_at, expires_at, bound_identity)
            }
            DmDelegateRequestMsg::CreateJoinMember {
                identity,
                device_id,
                conversation_id,
                join_token,
                created_at,
            } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                state.create_join_member(device_id, conversation_id, join_token, created_at)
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
                let state = match self.require_identity(&identity) {
                    Ok(state) => state,
                    Err(error) => return error,
                };
                let response = state.store_conversation_key(
                    contract_key,
                    conversation_id,
                    key_version,
                    key,
                    peer,
                    title,
                    generation,
                    created_at,
                );
                if matches!(response, DmDelegateResponseMsg::Ok) {
                    self.version = self.version.saturating_add(1);
                }
                response
            }
            DmDelegateRequestMsg::GetConversationKey {
                identity,
                contract_key,
                key_version,
            } => match self.identity(&identity) {
                Some(state) => state.get_conversation_key(contract_key, key_version),
                None => DmDelegateResponseMsg::error("DM identity is not initialized"),
            },
            DmDelegateRequestMsg::GetLatestConversationKey {
                identity,
                contract_key,
            } => match self.identity(&identity) {
                Some(state) => state.get_latest_conversation_key(contract_key),
                None => DmDelegateResponseMsg::error("DM identity is not initialized"),
            },
            DmDelegateRequestMsg::ListConversations { identity } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                DmDelegateResponseMsg::Conversations {
                    conversations: state.sorted_conversations(),
                }
            }
            DmDelegateRequestMsg::UpdateRead {
                identity,
                contract_key,
                last_message,
                unread,
                updated_at,
            } => {
                let state = match self.require_identity(&identity) {
                    Ok(state) => state,
                    Err(error) => return error,
                };
                let response = state.update_read(contract_key, last_message, unread, updated_at);
                if matches!(response, DmDelegateResponseMsg::Ok) {
                    self.version = self.version.saturating_add(1);
                }
                response
            }
            DmDelegateRequestMsg::SetDraft {
                identity,
                contract_key,
                draft,
            } => {
                let state = match self.require_identity(&identity) {
                    Ok(state) => state,
                    Err(error) => return error,
                };
                let response = state.set_draft(contract_key, draft);
                if matches!(response, DmDelegateResponseMsg::Ok) {
                    self.version = self.version.saturating_add(1);
                }
                response
            }
            DmDelegateRequestMsg::BlockIdentity {
                identity,
                target,
                blocked,
            } => {
                let state = match self.require_identity(&identity) {
                    Ok(state) => state,
                    Err(error) => return error,
                };
                let response = state.set_blocked(target, blocked);
                self.version = self.version.saturating_add(1);
                response
            }
            DmDelegateRequestMsg::ListBlocked { identity } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                DmDelegateResponseMsg::Blocked {
                    identities: state.blocked.clone(),
                }
            }
            DmDelegateRequestMsg::RemoveConversation {
                identity,
                contract_key,
            } => {
                let state = match self.require_identity(&identity) {
                    Ok(state) => state,
                    Err(error) => return error,
                };
                let response = state.remove_conversation(contract_key);
                self.version = self.version.saturating_add(1);
                response
            }
            DmDelegateRequestMsg::SealConversationKey {
                identity,
                sealer_device,
                contract_key,
                key_version,
                target_member,
                target_device,
                target_x25519_pk,
                target_kem_ek,
                ephemeral_seed,
                kem_seed,
                nonce,
                sealed_at,
            } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                state.seal_conversation_key(
                    sealer_device,
                    contract_key,
                    key_version,
                    target_member,
                    target_device,
                    target_x25519_pk,
                    target_kem_ek,
                    ephemeral_seed,
                    kem_seed,
                    nonce,
                    sealed_at,
                )
            }
            DmDelegateRequestMsg::OpenConversationKey {
                identity,
                device_id,
                contract_key,
                record,
            } => {
                let state = match self.require_identity(&identity) {
                    Ok(state) => state,
                    Err(error) => return error,
                };
                let (response, mutated) =
                    state.open_conversation_key(device_id, contract_key, &record);
                if mutated {
                    self.version = self.version.saturating_add(1);
                }
                response
            }
            DmDelegateRequestMsg::EncryptMessage {
                identity,
                device_id,
                contract_key,
                key_version,
                plaintext,
                content_type,
                reply_to,
                created_at,
                nonce,
            } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                state.encrypt_message(
                    device_id,
                    contract_key,
                    key_version,
                    &plaintext,
                    content_type,
                    reply_to,
                    created_at,
                    nonce,
                )
            }
            DmDelegateRequestMsg::DecryptMessage {
                identity,
                contract_key,
                message,
            } => {
                let Some(state) = self.identity(&identity) else {
                    return DmDelegateResponseMsg::error("DM identity is not initialized");
                };
                state.decrypt_message(contract_key, &message)
            }
            DmDelegateRequestMsg::ExportBackup | DmDelegateRequestMsg::ExportAll => {
                let backup = DmBackupV1 {
                    version: DM_DELEGATE_STORAGE_VERSION,
                    identities: self.identities.iter().map(|state| state.to_backup()).collect(),
                    active_identity: self.active_identity,
                };
                let mut bytes = Vec::new();
                if let Err(error) = ciborium::ser::into_writer(&backup, &mut bytes) {
                    return DmDelegateResponseMsg::error(format!("encode backup: {error}"));
                }
                DmDelegateResponseMsg::Backup { bytes }
            }
            DmDelegateRequestMsg::ImportBackup { bytes } => {
                if bytes.len() > MAX_BACKUP_BYTES {
                    return DmDelegateResponseMsg::error("backup payload is too large");
                }
                let backup: DmBackupV1 = match ciborium::de::from_reader(bytes.as_slice()) {
                    Ok(backup) => backup,
                    Err(error) => {
                        return DmDelegateResponseMsg::error(format!("decode backup: {error}"));
                    }
                };
                if backup.version > DM_DELEGATE_STORAGE_VERSION {
                    return DmDelegateResponseMsg::error("backup comes from a newer version");
                }
                if backup.identities.len() > MAX_DELEGATE_IDENTITIES {
                    return DmDelegateResponseMsg::error("backup contains too many identities");
                }
                let mut next = self.clone();
                for identity in backup.identities {
                    if identity.identity_seed == [0u8; 32] {
                        return DmDelegateResponseMsg::error(
                            "backup contains an empty identity seed",
                        );
                    }
                    let id = identity_public(&identity.identity_seed);
                    if let Some(existing) = next.identity_mut(&id) {
                        if let Err(error) = existing.merge_backup(identity) {
                            return DmDelegateResponseMsg::error(error);
                        }
                    } else {
                        if next.identities.len() >= MAX_DELEGATE_IDENTITIES {
                            return DmDelegateResponseMsg::error(
                                "identity cap reached during backup import",
                            );
                        }
                        let mut state = DmIdentityStateV1 {
                            identity_seed: identity.identity_seed,
                            devices: Vec::new(),
                            conversations: Vec::new(),
                            keys: Vec::new(),
                            blocked: Vec::new(),
                        };
                        if let Err(error) = state.merge_backup(identity) {
                            return DmDelegateResponseMsg::error(error);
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
                next.version = next.version.saturating_add(1);
                *self = next;
                DmDelegateResponseMsg::Ok
            }
        }
    }
}

fn identity_public(seed: &[u8; 32]) -> DmIdentityId {
    // The client derives the DM identity seed from the profile root before
    // sending it. The delegate uses the seed directly.
    SigningKey::from_bytes(seed).verifying_key().to_bytes()
}

fn ml_kem_encapsulation_key(seed: &[u8; 64]) -> Vec<u8> {
    let decapsulation = DecapsulationKey::<MlKem768>::from_seed(Seed::from(*seed));
    decapsulation.encapsulation_key().to_bytes().to_vec()
}

fn ml_kem_encapsulation_key_from_bytes(
    bytes: &[u8],
) -> Result<EncapsulationKey<MlKem768>, String> {
    let array = ml_kem::array::Array::try_from(bytes)
        .map_err(|_| "invalid ML-KEM encapsulation key".to_string())?;
    EncapsulationKey::<MlKem768>::new(&array)
        .map_err(|_| "invalid ML-KEM encapsulation key".to_string())
}

fn derive_hybrid_key(
    x25519_shared: &[u8],
    kem_shared: &[u8],
    ephemeral_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    kem_ciphertext: &[u8],
    contract_key: &DmContractId,
) -> [u8; 32] {
    let mut combined = Vec::with_capacity(
        x25519_shared.len() + kem_shared.len() + 32 + 32 + kem_ciphertext.len() + 32,
    );
    combined.extend_from_slice(x25519_shared);
    combined.extend_from_slice(kem_shared);
    combined.extend_from_slice(ephemeral_x25519_pk);
    combined.extend_from_slice(recipient_x25519_pk);
    combined.extend_from_slice(kem_ciphertext);
    combined.extend_from_slice(contract_key);
    let derived = blake3::derive_key("fora-dm-sealed-key-v2", &combined);
    wipe_bytes(&mut combined);
    derived
}

fn sealed_key_aad(
    contract_key: DmContractId,
    key_version: u32,
    member: DmIdentityId,
    device: DmDeviceId,
) -> Vec<u8> {
    let mut aad = b"fora-dm-sealed-key-v1".to_vec();
    aad.extend_from_slice(&contract_key);
    aad.extend_from_slice(&key_version.to_le_bytes());
    aad.extend_from_slice(&member);
    aad.extend_from_slice(&device);
    aad
}

fn message_aad(
    contract_key: DmContractId,
    author: DmIdentityId,
    device: DmDeviceId,
    key_version: u32,
    created_at: i64,
    content_type: u16,
    reply_to: Option<DmMessageId>,
) -> Vec<u8> {
    let mut aad = b"fora-dm-message-v1".to_vec();
    aad.extend_from_slice(&contract_key);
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

#[allow(clippy::too_many_arguments)]
fn seal_key_bytes(
    key: &[u8; 32],
    x25519_shared: &[u8],
    kem_shared: &[u8],
    ephemeral_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    kem_ciphertext: &[u8],
    contract_key: &DmContractId,
    aad: &[u8],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, String> {
    let mut derived = derive_hybrid_key(
        x25519_shared,
        kem_shared,
        ephemeral_x25519_pk,
        recipient_x25519_pk,
        kem_ciphertext,
        contract_key,
    );
    let result = XChaCha20Poly1305::new((&derived).into())
        .encrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: key.as_slice(),
                aad,
            },
        )
        .map_err(|_| "could not seal the conversation key".to_string());
    wipe_bytes(&mut derived);
    result
}

#[allow(clippy::too_many_arguments)]
fn open_key_bytes(
    ciphertext: &[u8],
    x25519_shared: &[u8],
    kem_shared: &[u8],
    ephemeral_x25519_pk: &[u8; 32],
    recipient_x25519_pk: &[u8; 32],
    kem_ciphertext: &[u8],
    contract_key: &DmContractId,
    aad: &[u8],
    nonce: &[u8; 24],
) -> Result<[u8; 32], String> {
    let mut derived = derive_hybrid_key(
        x25519_shared,
        kem_shared,
        ephemeral_x25519_pk,
        recipient_x25519_pk,
        kem_ciphertext,
        contract_key,
    );
    let decrypted = XChaCha20Poly1305::new((&derived).into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ciphertext,
                aad,
            },
        )
        .map_err(|_| "could not open the conversation key".to_string());
    wipe_bytes(&mut derived);
    let mut plaintext = decrypted?;
    let key: [u8; 32] = plaintext
        .as_slice()
        .try_into()
        .map_err(|_| "unexpected conversation key length".to_string())?;
    wipe_bytes(&mut plaintext);
    Ok(key)
}

fn encrypt_bytes(
    key: &[u8; 32],
    plaintext: &[u8],
    aad: &[u8],
    nonce: &[u8; 24],
) -> Result<Vec<u8>, String> {
    XChaCha20Poly1305::new((&(*key)).into())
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
    XChaCha20Poly1305::new((&(*key)).into())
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
    use ed25519_dalek::{Verifier, VerifyingKey};
    use fora_dm_core::{DmParamsV1, DmStateDeltaV1};

    #[test]
    fn two_delegates_join_seal_and_exchange_a_message() {
        let mut alice = DmDelegateStateV1::default();
        let alice_id = init(&mut alice, [11u8; 32]);
        let alice_device = create_device_with(
            &mut alice,
            alice_id,
            [21u8; 32],
            [31u8; 32],
            vec![41u8; 64],
        );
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
        let bob_device = create_device_with(
            &mut bob,
            bob_id,
            [22u8; 32],
            [32u8; 32],
            vec![42u8; 64],
        );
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
            key_version: 0,
            target_member: bob_id,
            target_device: bob_device.device_id,
            target_x25519_pk: bob_device.x25519_pk,
            target_kem_ek: bob_device.kem_ek,
            ephemeral_seed: [5u8; 32],
            kem_seed: [6u8; 32],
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
        identity_public(&seed)
    }

    #[test]
    fn the_hybrid_seal_opens_on_the_target_device_and_messages_round_trip() {
        let mut state = DmDelegateStateV1::default();
        let first = init(&mut state, [11u8; 32]);
        let second = init(&mut state, [44u8; 32]);
        let first_device = create_device_with(
            &mut state,
            first,
            [21u8; 32],
            [31u8; 32],
            vec![41u8; 64],
        );
        let second_device = create_device_with(
            &mut state,
            second,
            [22u8; 32],
            [32u8; 32],
            vec![42u8; 64],
        );
        store_key(&mut state, first, [1u8; 32], [9u8; 32]);

        let response = state.apply(DmDelegateRequestMsg::SealConversationKey {
            identity: first,
            sealer_device: first_device.device_id,
            contract_key: [1u8; 32],
            key_version: 0,
            target_member: second,
            target_device: second_device.device_id,
            target_x25519_pk: second_device.x25519_pk,
            target_kem_ek: second_device.kem_ek,
            ephemeral_seed: [7u8; 32],
            kem_seed: [8u8; 32],
            nonce: [9u8; 24],
            sealed_at: 1_100,
        });
        let DmDelegateResponseMsg::SealedKey { key } = response else {
            panic!("sealed key missing: {response:?}");
        };
        let sealer_vk = VerifyingKey::from_bytes(&first_device.signing_key).unwrap();
        key.verify(&sealer_vk).expect("sealed key signature");

        let response = state.apply(DmDelegateRequestMsg::OpenConversationKey {
            identity: second,
            device_id: second_device.device_id,
            contract_key: [1u8; 32],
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
        let first_device = create_device_with(
            &mut state,
            first,
            [21u8; 32],
            [31u8; 32],
            vec![41u8; 64],
        );
        let second_device = create_device_with(
            &mut state,
            second,
            [22u8; 32],
            [32u8; 32],
            vec![42u8; 64],
        );
        store_key(&mut state, first, [1u8; 32], [9u8; 32]);
        let DmDelegateResponseMsg::SealedKey { key } =
            state.apply(DmDelegateRequestMsg::SealConversationKey {
                identity: first,
                sealer_device: first_device.device_id,
                contract_key: [1u8; 32],
                key_version: 0,
                target_member: second,
                target_device: second_device.device_id,
                target_x25519_pk: second_device.x25519_pk,
                target_kem_ek: second_device.kem_ek,
                ephemeral_seed: [7u8; 32],
                kem_seed: [8u8; 32],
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
            record: tampered,
        });
        assert!(matches!(response, DmDelegateResponseMsg::Error { .. }));

        let response = state.apply(DmDelegateRequestMsg::OpenConversationKey {
            identity: first,
            device_id: first_device.device_id,
            contract_key: [1u8; 32],
            record: key,
        });
        assert!(matches!(response, DmDelegateResponseMsg::Error { .. }));
    }

    fn create_device_with(
        state: &mut DmDelegateStateV1,
        identity: DmIdentityId,
        signing_seed: [u8; 32],
        x25519_seed: [u8; 32],
        kem_seed: Vec<u8>,
    ) -> DmDevice {
        let response = state.apply(DmDelegateRequestMsg::CreateDevice {
            identity,
            label: "Test".to_string(),
            signing_seed,
            x25519_seed,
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
            x25519_seed: [55u8; 32],
            kem_seed: vec![33u8; 64],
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
        let first = init(&mut state, [11u8; 32]);
        let second = init(&mut state, [44u8; 32]);
        let payload = b"hello";
        let response = state.apply(DmDelegateRequestMsg::SignIdentity {
            identity: second,
            bytes: payload.to_vec(),
        });
        let DmDelegateResponseMsg::Signature { signature } = response else {
            panic!("signature missing");
        };
        VerifyingKey::from_bytes(&second)
            .unwrap()
            .verify(payload, &signature)
            .unwrap();
        assert!(VerifyingKey::from_bytes(&first)
            .unwrap()
            .verify(payload, &signature)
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
        let dev_a1 = create_device_with(
            &mut original,
            first,
            [21u8; 32],
            [31u8; 32],
            vec![41u8; 64],
        );
        let dev_a2 = create_device_with(
            &mut original,
            first,
            [23u8; 32],
            [33u8; 32],
            vec![43u8; 64],
        );
        assert!(matches!(
            original.apply(DmDelegateRequestMsg::RevokeDevice {
                identity: first,
                device_id: dev_a2.device_id,
                revoked_at: 5_000,
            }),
            DmDelegateResponseMsg::Ok
        ));
        let dev_b1 = create_device_with(
            &mut original,
            second,
            [22u8; 32],
            [32u8; 32],
            vec![42u8; 64],
        );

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
                assert_eq!(rest_dev.x25519_seed, orig_dev.x25519_seed);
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
    fn create_conversation_signs_meta_consistently_with_dm_state_new() {
        let mut delegate = DmDelegateStateV1::default();
        let alice_id = init(&mut delegate, [11u8; 32]);
        let alice_device = create_device_with(
            &mut delegate,
            alice_id,
            [21u8; 32],
            [31u8; 32],
            vec![41u8; 64],
        );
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
            .expect("create_conversation_state must sign meta");
        let creator_vk = VerifyingKey::from_bytes(&alice_id).unwrap();
        fora_dm_core::verify_meta_signature(&state.meta, &sig, &creator_vk)
            .expect("meta signature must verify with creator identity key");
        state
            .verify(&DmParamsV1::default())
            .expect("created conversation state must verify");
    }

    #[test]
    fn max_8192_byte_plaintext_encrypts_and_passes_contract_verification() {
        let mut delegate = DmDelegateStateV1::default();
        let alice_id = init(&mut delegate, [11u8; 32]);
        let alice_device = create_device_with(
            &mut delegate,
            alice_id,
            [21u8; 32],
            [31u8; 32],
            vec![41u8; 64],
        );
        let contract_key = [1u8; 32];
        let mut contract = match delegate.apply(DmDelegateRequestMsg::CreateConversation {
            identity: alice_id,
            device_id: alice_device.device_id,
            conversation_id: [7u8; 32],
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
        assert_eq!(encrypted.message.ciphertext.len(), MAX_MESSAGE_CIPHERTEXT_BYTES);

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
            assert!(matches!(resp, DmDelegateResponseMsg::Ok), "failed at {i}: {resp:?}");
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
            assert!(matches!(resp, DmDelegateResponseMsg::Ok), "failed key {i}: {resp:?}");
        }
        assert_eq!(delegate.identity(&id).unwrap().keys.len(), MAX_DELEGATE_KEYS);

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
        assert_eq!(delegate.identity(&id).unwrap().keys.len(), MAX_DELEGATE_KEYS);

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
        let alice_dev = create_device_with(&mut state, alice, [21u8; 32], [31u8; 32], vec![41u8; 64]);
        let bob_dev = create_device_with(&mut state, bob, [22u8; 32], [32u8; 32], vec![42u8; 64]);
        let contract_key = [1u8; 32];
        store_key(&mut state, alice, contract_key, [9u8; 32]);

        let DmDelegateResponseMsg::SealedKey { key: sealed } =
            state.apply(DmDelegateRequestMsg::SealConversationKey {
                identity: alice,
                sealer_device: alice_dev.device_id,
                contract_key,
                key_version: 0,
                target_member: bob,
                target_device: bob_dev.device_id,
                target_x25519_pk: bob_dev.x25519_pk,
                target_kem_ek: bob_dev.kem_ek,
                ephemeral_seed: [7u8; 32],
                kem_seed: [8u8; 32],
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
            record: sealed,
        });
        assert!(matches!(
            second_open,
            DmDelegateResponseMsg::ConversationKey {
                key: Some(k),
                key_version: Some(0)
            } if k == [9u8; 32]
        ));
        assert_eq!(state.version, v_after_first);
    }
}
