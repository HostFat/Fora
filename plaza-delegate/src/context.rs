use super::*;

/// Structure to store the index of KV keys for an origin
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(super) struct KeyIndex {
    pub(super) keys: Vec<ChatDelegateKey>,
}

/// Structure to store the index of board/profile signing keys for an origin
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub(super) struct SigningKeyIndex {
    pub(super) keys: Vec<BoardKey>,
}
