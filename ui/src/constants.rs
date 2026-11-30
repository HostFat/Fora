#![allow(dead_code)]

pub const KEY_VERSION_PREFIX: &str = "river:v1";

// Use ui/public/contracts/ as single source of truth for WASM files
// These are the authoritative versions that match deployed contracts
pub const BOARD_CONTRACT_WASM: &[u8] = include_bytes!("../public/contracts/plaza_contract.wasm");

pub const BLOB_CONTRACT_WASM: &[u8] = include_bytes!("../public/contracts/blob_contract.wasm");

pub const DM_CONTRACT_WASM: &[u8] = include_bytes!("../public/contracts/plaza_dm_contract.wasm");

pub const DM_INBOX_CONTRACT_WASM: &[u8] =
    include_bytes!("../public/contracts/plaza_dm_inbox_contract.wasm");

pub const TOPIC_CONTRACT_WASM: &[u8] =
    include_bytes!("../public/contracts/plaza_topic_contract.wasm");

pub const SECTION_CONTRACT_WASM: &[u8] =
    include_bytes!("../public/contracts/plaza_section_contract.wasm");

pub const ACTIVITY_CONTRACT_WASM: &[u8] =
    include_bytes!("../public/contracts/plaza_activity_contract.wasm");

pub const MODERATION_CONTRACT_WASM: &[u8] =
    include_bytes!("../public/contracts/plaza_moderation_contract.wasm");

pub const PROFILE_CONTRACT_WASM: &[u8] =
    include_bytes!("../public/contracts/plaza_profile_contract.wasm");

pub const MEMBER_CONTRACT_WASM: &[u8] =
    include_bytes!("../public/contracts/plaza_member_contract.wasm");

pub const CHAT_DELEGATE_WASM: &[u8] = include_bytes!("../public/contracts/plaza_delegate.wasm");

// pub const board_CONTRACT_CODE_HASH: CodeHash = CodeHash::from_code(BOARD_CONTRACT_WASM);
