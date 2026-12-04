use serde::{Deserialize, Serialize};

/// Board key identifier (32-byte `KeySetId` of the board's founding owner)
pub type BoardKey = [u8; 32];

/// Unique identifier for a signing request (for request/response correlation)
pub type RequestId = u64;

/// Prefix used in `ExportAllResponse` entries for board/profile signing keys
/// stored via `StoreSigningKey` (`b"signing_key:"` followed by the 32-byte `BoardKey`).
pub const SIGNING_KEY_EXPORT_PREFIX: &[u8] = b"signing_key:";

fn default_signing_domain() -> Vec<u8> {
    crate::crypto::SIGNING_DOMAIN_BOARD.to_vec()
}

/// Messages sent from the App to the Chat Delegate
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChatDelegateRequestMsg {
    // Key-value storage operations
    StoreRequest {
        key: ChatDelegateKey,
        value: Vec<u8>,
    },
    GetRequest {
        key: ChatDelegateKey,
    },
    DeleteRequest {
        key: ChatDelegateKey,
    },
    ListRequest,
    /// Export every secret belonging to the caller's attested origin.
    /// Used for forward-compatible delegate-to-delegate migration without
    /// relying on hardcoded key lists.
    ExportAllRequest,

    // Signing key management
    /// Store a 32-byte master signing seed for a board (`board_key` = owner's 32-byte `KeySetId`)
    StoreSigningKey {
        board_key: BoardKey,
        signing_key_bytes: [u8; 32],
    },
    /// Get the public `KeySetId` and serialized `VerifyingKeySet` for a stored signing key
    GetPublicKey {
        board_key: BoardKey,
    },

    // Signing operations - pass serialized data, get serialized `SignatureSet` back
    // All signing ops include request_id for response correlation
    /// Sign a message (MessageV1 serialized)
    SignMessage {
        board_key: BoardKey,
        request_id: RequestId,
        message_bytes: Vec<u8>,
    },
    /// Sign a member invitation (Member serialized)
    SignMember {
        board_key: BoardKey,
        request_id: RequestId,
        member_bytes: Vec<u8>,
    },
    /// Sign a ban (BanV1 serialized)
    SignBan {
        board_key: BoardKey,
        request_id: RequestId,
        ban_bytes: Vec<u8>,
    },
    /// Sign a board configuration (Configuration serialized)
    SignConfig {
        board_key: BoardKey,
        request_id: RequestId,
        config_bytes: Vec<u8>,
    },
    /// Sign member info (MemberInfo serialized)
    SignMemberInfo {
        board_key: BoardKey,
        request_id: RequestId,
        member_info_bytes: Vec<u8>,
    },
    /// Sign a secret version record (SecretVersionRecordV1 serialized)
    SignSecretVersion {
        board_key: BoardKey,
        request_id: RequestId,
        record_bytes: Vec<u8>,
    },
    /// Sign an encrypted secret for member (EncryptedSecretForMemberV1 serialized)
    SignEncryptedSecret {
        board_key: BoardKey,
        request_id: RequestId,
        secret_bytes: Vec<u8>,
    },
    /// Sign a board upgrade (BoardUpgrade serialized)
    SignUpgrade {
        board_key: BoardKey,
        request_id: RequestId,
        upgrade_bytes: Vec<u8>,
    },
    /// Sign an admin authorization (Admin serialized)
    SignAdmin {
        board_key: BoardKey,
        request_id: RequestId,
        admin_bytes: Vec<u8>,
    },
    /// Generic domain-separated hybrid signing request.
    /// Defaults `domain` to `SIGNING_DOMAIN_BOARD`; set `governance: true` for
    /// `REQUIRED_GOVERNANCE` (`Ed25519 + ML-DSA-65 + SLH-DSA-SHA2-128s`).
    SignRequest {
        board_key: BoardKey,
        request_id: RequestId,
        #[serde(default = "default_signing_domain")]
        domain: Vec<u8>,
        #[serde(default)]
        governance: bool,
        payload: Vec<u8>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq, Hash)]
pub struct ChatDelegateKey(pub Vec<u8>);

impl ChatDelegateKey {
    pub fn new(key: Vec<u8>) -> Self {
        Self(key)
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

/// Responses sent from the Chat Delegate to the App
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ChatDelegateResponseMsg {
    // Key-value storage responses
    GetResponse {
        key: ChatDelegateKey,
        value: Option<Vec<u8>>,
    },
    ListResponse {
        keys: Vec<ChatDelegateKey>,
    },
    StoreResponse {
        key: ChatDelegateKey,
        value_size: usize,
        result: Result<(), String>,
    },
    DeleteResponse {
        key: ChatDelegateKey,
        result: Result<(), String>,
    },
    /// Response to ExportAllRequest containing all origin-scoped `(key, value)` pairs.
    /// When `truncated` is true, key enumeration hit the host/index cap and `entries`
    /// is empty (fail-closed) so callers never mistake a partial snapshot for a full export.
    ExportAllResponse {
        entries: Vec<(ChatDelegateKey, Vec<u8>)>,
        truncated: bool,
    },

    // Signing key management responses
    /// Response to StoreSigningKey
    StoreSigningKeyResponse {
        board_key: BoardKey,
        result: Result<(), String>,
    },
    /// Response to GetPublicKey
    GetPublicKeyResponse {
        board_key: BoardKey,
        /// The 32-byte `KeySetId` if the signing key exists
        public_key: Option<[u8; 32]>,
        /// Serialized `VerifyingKeySet` bytes (`VerifyingKeySet::to_bytes`) if the signing key exists
        #[serde(default, skip_serializing_if = "Option::is_none")]
        verifying_keys: Option<Vec<u8>>,
    },

    // Signing response (used for all signing operations)
    /// Response to any signing operation
    SignResponse {
        board_key: BoardKey,
        /// The request ID for correlation
        request_id: RequestId,
        /// Serialized `SignatureSet` bytes (`SignatureSet::to_bytes`)
        signature: Result<Vec<u8>, String>,
    },
}
