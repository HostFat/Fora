//! Request/response types shared by the DM delegate and the client.
//!
//! The delegate owns the private seeds: per-profile identities, per-device
//! signing/KEM seeds and per-conversation keys. The client sends public device
//! records and asks the delegate to sign domain-separated payloads; private
//! seeds never leave the delegate.

use crate::{
    wipe_bytes, AuthorizedDmMessage, AuthorizedSealedDmKey, DmContractId, DmDevice, DmDeviceId,
    DmIdentityId, DmMessageId, KemPublicKey, SignatureSet, VerifyingKeySet,
};
use serde::{Deserialize, Serialize};

pub const DM_DELEGATE_STORAGE_VERSION: u16 = 3;

/// Wire envelope for correlation. The delegate echoes the id in the response.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DmDelegateEnvelope {
    pub request_id: u64,
    pub request: DmDelegateRequestMsg,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DmDelegateResponseEnvelope {
    pub request_id: u64,
    pub response: DmDelegateResponseMsg,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DmDelegateRequestMsg {
    GetStatus {
        identity: DmIdentityId,
    },
    GetActiveIdentity,
    /// Clear one identity, or every identity when `identity` is `None`.
    Reset {
        identity: Option<DmIdentityId>,
    },
    /// Store the 32-byte seed of the identity key derived from the profile.
    /// The same seed is idempotent; a different profile adds a new map entry.
    InitIdentity {
        identity_seed: [u8; 32],
    },
    /// The client generates the 32-byte signing and hybrid-KEM seeds; the
    /// delegate derives the public [`DmDevice`] (`VerifyingKeySet` +
    /// `KemPublicKey`) and keeps the private seeds.
    CreateDevice {
        identity: DmIdentityId,
        label: String,
        signing_seed: [u8; 32],
        /// 32-byte seed for `freenet-crypto` `X25519 + ML-KEM-768` hybrid KEM.
        kem_seed: [u8; 32],
        created_at: i64,
    },
    ListDevices {
        identity: DmIdentityId,
    },
    RevokeDevice {
        identity: DmIdentityId,
        device_id: DmDeviceId,
        revoked_at: i64,
    },
    /// Sign `bytes` with the identity's hybrid [`SigningKeySet`] under `domain`
    /// (for example [`crate::DM_META_SIGN_DOMAIN`] or [`crate::DM_SIGN_DOMAIN`]).
    SignIdentity {
        identity: DmIdentityId,
        domain: Vec<u8>,
        bytes: Vec<u8>,
    },
    /// Sign `bytes` with a local device's hybrid [`SigningKeySet`] under `domain`
    /// (for example [`crate::DM_SIGN_DOMAIN`]).
    SignDevice {
        identity: DmIdentityId,
        device_id: DmDeviceId,
        domain: Vec<u8>,
        bytes: Vec<u8>,
    },
    /// Build the creator state for a new conversation. The delegate signs the
    /// creator member, its device, and `meta_signature` with the identity key.
    CreateConversation {
        identity: DmIdentityId,
        device_id: DmDeviceId,
        conversation_id: [u8; 32],
        created_at: i64,
    },
    CreateInvite {
        identity: DmIdentityId,
        conversation_id: [u8; 32],
        invite_id: [u8; 32],
        token: [u8; 32],
        created_at: i64,
        expires_at: i64,
        bound_identity: Option<DmIdentityId>,
    },
    CreateJoinMember {
        identity: DmIdentityId,
        device_id: DmDeviceId,
        conversation_id: [u8; 32],
        #[serde(default, skip_serializing_if = "Option::is_none")]
        join_token: Option<[u8; 32]>,
        created_at: i64,
    },
    StoreConversationKey {
        identity: DmIdentityId,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        key_version: u32,
        key: [u8; 32],
        peer: DmIdentityId,
        title: Option<String>,
        generation: u32,
        created_at: i64,
    },
    GetConversationKey {
        identity: DmIdentityId,
        contract_key: DmContractId,
        key_version: u32,
    },
    GetLatestConversationKey {
        identity: DmIdentityId,
        contract_key: DmContractId,
    },
    ListConversations {
        identity: DmIdentityId,
    },
    UpdateRead {
        identity: DmIdentityId,
        contract_key: DmContractId,
        last_message: DmMessageId,
        unread: u32,
        updated_at: i64,
    },
    SetDraft {
        identity: DmIdentityId,
        contract_key: DmContractId,
        draft: Option<String>,
    },
    BlockIdentity {
        identity: DmIdentityId,
        target: DmIdentityId,
        blocked: bool,
    },
    ListBlocked {
        identity: DmIdentityId,
    },
    RemoveConversation {
        identity: DmIdentityId,
        contract_key: DmContractId,
    },
    /// Seal the stored conversation key to a target device's hybrid
    /// [`KemPublicKey`]. The delegate derives deterministic 64-byte KEM coins
    /// internally and signs the record with `sealer_device`.
    SealConversationKey {
        identity: DmIdentityId,
        sealer_device: DmDeviceId,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        key_version: u32,
        target_member: DmIdentityId,
        target_device: DmDeviceId,
        target_kem_pk: KemPublicKey,
        nonce: [u8; 24],
        sealed_at: i64,
    },
    /// Verify `record` against `signer_vks`, decapsulate and decrypt the
    /// conversation key with a local device, and store it in the index.
    OpenConversationKey {
        identity: DmIdentityId,
        device_id: DmDeviceId,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        signer_vks: VerifyingKeySet,
        record: AuthorizedSealedDmKey,
    },
    /// Encrypt a message with the stored conversation key and sign it with
    /// the device key. The caller supplies the AEAD nonce.
    EncryptMessage {
        identity: DmIdentityId,
        device_id: DmDeviceId,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        part: u32,
        key_version: u32,
        plaintext: Vec<u8>,
        content_type: u16,
        reply_to: Option<DmMessageId>,
        created_at: i64,
        nonce: [u8; 24],
    },
    /// Verify `message` against `device_vks` and decrypt it with the stored
    /// conversation key.
    DecryptMessage {
        identity: DmIdentityId,
        contract_key: DmContractId,
        conversation_id: [u8; 32],
        part: u32,
        device_vks: VerifyingKeySet,
        message: AuthorizedDmMessage,
    },
    ExportBackup,
    /// Standardized origin-scoped full state export for forward-compatible
    /// delegate-to-delegate migration. Returns `DmDelegateResponseMsg::Backup`
    /// carrying a complete `DmBackupV1` snapshot for the caller's attested origin.
    ExportAll,
    ImportBackup {
        bytes: Vec<u8>,
    },
}

impl DmDelegateRequestMsg {
    /// Overwrite any secret-carrying fields (seeds, invite tokens, keys,
    /// plaintext, drafts, backup bytes) in-place with zeros.
    pub fn wipe_secrets(&mut self) {
        match self {
            Self::InitIdentity { identity_seed } => wipe_bytes(identity_seed),
            Self::CreateDevice {
                signing_seed,
                kem_seed,
                ..
            } => {
                wipe_bytes(signing_seed);
                wipe_bytes(kem_seed);
            }
            Self::CreateInvite { token, .. } => wipe_bytes(token),
            Self::CreateJoinMember { join_token, .. } => {
                if let Some(token) = join_token.as_mut() {
                    wipe_bytes(token);
                }
            }
            Self::StoreConversationKey { key, .. } => wipe_bytes(key),
            Self::SetDraft { draft, .. } => {
                if let Some(text) = draft.as_mut() {
                    // SAFETY: overwriting UTF-8 string bytes with 0x00 produces valid UTF-8.
                    wipe_bytes(unsafe { text.as_bytes_mut() });
                }
            }
            Self::EncryptMessage { plaintext, .. } => wipe_bytes(plaintext),
            Self::ImportBackup { bytes } => wipe_bytes(bytes),
            _ => {}
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DmDeviceInfo {
    pub device: DmDevice,
    pub label: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DmConversationInfo {
    pub contract_key: DmContractId,
    pub conversation_id: [u8; 32],
    pub peer: DmIdentityId,
    pub title: Option<String>,
    pub generation: u32,
    pub last_message_at: i64,
    pub last_message_id: Option<DmMessageId>,
    pub unread: u32,
    pub key_versions: Vec<u32>,
    pub draft: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DmDeviceBackup {
    pub device: DmDevice,
    pub label: String,
    pub signing_seed: [u8; 32],
    pub kem_seed: [u8; 32],
}

impl std::fmt::Debug for DmDeviceBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmDeviceBackup")
            .field("device", &self.device)
            .field("label", &self.label)
            .field("signing_seed", &"<redacted>")
            .field("kem_seed", &"<redacted>")
            .finish()
    }
}

impl Drop for DmDeviceBackup {
    fn drop(&mut self) {
        wipe_bytes(&mut self.signing_seed);
        wipe_bytes(&mut self.kem_seed);
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DmKeyBackup {
    pub contract_key: DmContractId,
    pub key_version: u32,
    pub key: [u8; 32],
    pub created_at: i64,
}

impl std::fmt::Debug for DmKeyBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmKeyBackup")
            .field("contract_key", &self.contract_key)
            .field("key_version", &self.key_version)
            .field("key", &"<redacted>")
            .field("created_at", &self.created_at)
            .finish()
    }
}

impl Drop for DmKeyBackup {
    fn drop(&mut self) {
        wipe_bytes(&mut self.key);
    }
}

#[derive(Clone, Serialize, Deserialize)]
pub struct DmIdentityBackup {
    pub identity_seed: [u8; 32],
    pub devices: Vec<DmDeviceBackup>,
    pub conversations: Vec<DmConversationInfo>,
    pub keys: Vec<DmKeyBackup>,
    pub blocked: Vec<DmIdentityId>,
}

impl std::fmt::Debug for DmIdentityBackup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DmIdentityBackup")
            .field("identity_seed", &"<redacted>")
            .field("devices", &self.devices.len())
            .field("conversations", &self.conversations.len())
            .field("keys", &self.keys.len())
            .field("blocked", &self.blocked.len())
            .finish()
    }
}

impl Drop for DmIdentityBackup {
    fn drop(&mut self) {
        wipe_bytes(&mut self.identity_seed);
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DmBackupV1 {
    pub version: u16,
    pub identities: Vec<DmIdentityBackup>,
    /// Last initialized/active DM identity on this device. Optional on the wire
    /// so backups created by earlier delegate generations still decode cleanly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub active_identity: Option<DmIdentityId>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum DmDelegateResponseMsg {
    Status {
        identity: DmIdentityId,
        verifying_keys: VerifyingKeySet,
        devices: Vec<DmDeviceInfo>,
        conversations: usize,
        blocked: usize,
    },
    ActiveIdentity {
        identity: Option<DmIdentityId>,
    },
    DeviceCreated {
        device: DmDevice,
        label: String,
    },
    Devices {
        devices: Vec<DmDeviceInfo>,
    },
    Signature {
        signature: SignatureSet,
    },
    SealedKey {
        key: AuthorizedSealedDmKey,
    },
    MessageCreated {
        message: AuthorizedDmMessage,
    },
    StateCreated {
        state: crate::DmStateV1,
    },
    InviteCreated {
        invite: crate::DmInvite,
    },
    JoinMemberCreated {
        member: crate::AuthorizedDmMember,
    },
    Plaintext {
        bytes: Vec<u8>,
    },
    ConversationKey {
        key: Option<[u8; 32]>,
        key_version: Option<u32>,
    },
    Conversations {
        conversations: Vec<DmConversationInfo>,
    },
    Blocked {
        identities: Vec<DmIdentityId>,
    },
    Backup {
        bytes: Vec<u8>,
    },
    Ok,
    Error {
        message: String,
    },
}

impl DmDelegateResponseMsg {
    pub fn error(message: impl Into<String>) -> Self {
        Self::Error {
            message: message.into(),
        }
    }

    /// Overwrite any secret-carrying fields (plaintext, conversation key,
    /// backup payload) in-place with zeros.
    pub fn wipe_secrets(&mut self) {
        match self {
            Self::Plaintext { bytes } => wipe_bytes(bytes),
            Self::ConversationKey { key, .. } => {
                if let Some(k) = key.as_mut() {
                    wipe_bytes(k);
                }
            }
            Self::Backup { bytes } => wipe_bytes(bytes),
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{device_id, kem_secret_from_seed, signing_key_set_from_seed};

    #[test]
    fn wipe_bytes_zeroizes_buffer() {
        let mut buf = [0xAAu8; 32];
        wipe_bytes(&mut buf);
        assert_eq!(buf, [0u8; 32]);
    }

    #[test]
    fn backup_structs_implement_drop_and_redact_debug() {
        let signing_seed = [0x11u8; 32];
        let kem_seed = [0x22u8; 32];
        let sks = signing_key_set_from_seed(&signing_seed);
        let kem = kem_secret_from_seed(&kem_seed);
        let dev = DmDeviceBackup {
            device: DmDevice {
                device_id: device_id(&sks),
                verifying_keys: sks.verifying_keys(),
                kem_pk: kem.public_key().clone(),
                created_at: 100,
                revoked_at: None,
            },
            label: "laptop".to_string(),
            signing_seed,
            kem_seed,
        };
        let key = DmKeyBackup {
            contract_key: [4u8; 32],
            key_version: 0,
            key: [0x44u8; 32],
            created_at: 200,
        };
        let identity = DmIdentityBackup {
            identity_seed: [0x55u8; 32],
            devices: vec![dev],
            conversations: Vec::new(),
            keys: vec![key],
            blocked: Vec::new(),
        };
        let dbg = format!("{identity:?}");
        assert!(dbg.contains("<redacted>"), "debug output: {dbg}");
        assert!(std::mem::needs_drop::<DmDeviceBackup>());
        assert!(std::mem::needs_drop::<DmKeyBackup>());
        assert!(std::mem::needs_drop::<DmIdentityBackup>());
        drop(identity);
    }

    #[test]
    fn request_and_response_wipe_secrets_zeroizes_sensitive_buffers() {
        let mut req = DmDelegateRequestMsg::CreateDevice {
            identity: [1u8; 32],
            label: "laptop".to_string(),
            signing_seed: [0x11u8; 32],
            kem_seed: [0x22u8; 32],
            created_at: 100,
        };
        req.wipe_secrets();
        match req {
            DmDelegateRequestMsg::CreateDevice {
                signing_seed,
                kem_seed,
                ..
            } => {
                assert_eq!(signing_seed, [0u8; 32]);
                assert_eq!(kem_seed, [0u8; 32]);
            }
            _ => unreachable!(),
        }

        let mut resp = DmDelegateResponseMsg::Plaintext {
            bytes: vec![0xAAu8; 16],
        };
        resp.wipe_secrets();
        match resp {
            DmDelegateResponseMsg::Plaintext { bytes } => assert_eq!(bytes, vec![0u8; 16]),
            _ => unreachable!(),
        }
    }
}
