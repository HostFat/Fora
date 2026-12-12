//! Client for the personal per-member `plaza-dm-inbox` contract.
//!
//! Each member's public verifying key defines an independent inbox contract
//! outside the board state (`0 bytes` added to the board). When starting a DM
//! with a member for the first time, the sender creates a 1:1 `plaza-dm`
//! conversation, seals the single-use invite with ECIES to the recipient's
//! public key, and deposits it in the recipient's personal inbox contract.
//! The recipient's client automatically fetches, decrypts, joins the 1:1 DM
//! contract, subscribes to it, and dismisses the inbox entry.

use fora_core::sort::CompactSort;
use crate::components::app::{dm_contract, dm_delegate, send_client_request, BOARDS, CURRENT_BOARD};
use crate::components::messages_view::{DmDraftTarget, DM_DRAFT_TARGET, DM_SELECTED};
use crate::constants::{contract_key_for, load_contract_code, WasmAsset};
use crate::util::to_cbor_vec;
use dioxus::logger::tracing::{info, warn};
use dioxus::prelude::*;
use fora_core::crypto::{identity_key_set_id, ForaSigningKey, KeySetId, VerifyingKeySet};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::serde_json;
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion, Parameters,
    UpdateData, WrappedContract, WrappedState,
};
use fora_core::board_state::member::MemberId;
use fora_core::dm_inbox::{
    derive_board_commitment_tag, DmInboxDeltaV1, DmInboxDismissalV1, DmInboxEntryV1,
    DmInboxParametersV1, DmInboxPayloadV1, DmInboxPolicyV1, DmInboxStateV1,
    MAX_DM_INBOX_COMMITMENTS,
};
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, HashSet};
use std::sync::{LazyLock, Mutex};
use x25519_dalek::PublicKey as X25519PublicKey;

const PEER_STORAGE_KEY: &str = "fora_dm_peers_v1";
const SEEN_INBOX_STORAGE_KEY: &str = "fora_dm_inbox_seen_v1";
const LAST_READ_STORAGE_KEY: &str = "fora_dm_last_read_v1";
const UNOPENED_DM_STORAGE_KEY: &str = "fora_dm_unopened_v1";
const MUTED_DM_STORAGE_KEY: &str = "fora_dm_muted_v1";
const ARCHIVED_DM_STORAGE_KEY: &str = "fora_dm_archived_v1";
const BLOCKED_DM_STORAGE_KEY: &str = "fora_dm_blocked_v1";
const PRIVATE_BOARDS_ONLY_STORAGE_KEY: &str = "fora_dm_inbox_private_only_v1";
#[cfg(not(feature = "no-sync"))]
/// Minimum interval before retrying an unsynced personal DM inbox PUT
/// (strictly greater than `put_guard::SAME_STATE_PUT_COOLDOWN_MS` = 30s so
/// housekeeping ticks never emit duplicate in-flight PUT warnings).
const UNSYNCED_RETRY_COOLDOWN_MS: i64 = 45_000;

fn now_ms() -> i64 {
    chrono::Utc::now().timestamp_millis()
}

fn load_last_read() -> HashMap<String, i64> {
    let Some(raw) = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(LAST_READ_STORAGE_KEY).ok().flatten())
    else {
        return HashMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_last_read(map: &HashMap<String, i64>) {
    if let Ok(json) = serde_json::to_string(map) {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(LAST_READ_STORAGE_KEY, &json);
        }
    }
}

fn load_unopened() -> HashSet<String> {
    let Some(raw) = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(UNOPENED_DM_STORAGE_KEY).ok().flatten())
    else {
        return HashSet::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_unopened(set: &HashSet<String>) {
    if let Ok(json) = serde_json::to_string(set) {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(UNOPENED_DM_STORAGE_KEY, &json);
        }
    }
}

fn load_muted() -> HashSet<String> {
    let Some(raw) = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(MUTED_DM_STORAGE_KEY).ok().flatten())
    else {
        return HashSet::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_muted(set: &HashSet<String>) {
    if let Ok(json) = serde_json::to_string(set) {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(MUTED_DM_STORAGE_KEY, &json);
        }
    }
}

fn load_archived() -> HashSet<String> {
    let Some(raw) = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(ARCHIVED_DM_STORAGE_KEY).ok().flatten())
    else {
        return HashSet::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_archived(set: &HashSet<String>) {
    if let Ok(json) = serde_json::to_string(set) {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(ARCHIVED_DM_STORAGE_KEY, &json);
        }
    }
}

fn load_blocked() -> HashMap<String, BlockedMemberRecord> {
    let Some(raw) = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(BLOCKED_DM_STORAGE_KEY).ok().flatten())
    else {
        return HashMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_blocked(map: &HashMap<String, BlockedMemberRecord>) {
    if let Ok(json) = serde_json::to_string(map) {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(BLOCKED_DM_STORAGE_KEY, &json);
        }
    }
}

fn load_private_boards_only() -> HashMap<String, bool> {
    let Some(raw) = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(PRIVATE_BOARDS_ONLY_STORAGE_KEY).ok().flatten())
    else {
        return HashMap::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_private_boards_only(map: &HashMap<String, bool>) {
    if let Ok(json) = serde_json::to_string(map) {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(PRIVATE_BOARDS_ONLY_STORAGE_KEY, &json);
        }
    }
}

pub static DM_LAST_READ: GlobalSignal<HashMap<String, i64>> = Global::new(load_last_read);
pub static DM_UNOPENED: GlobalSignal<HashSet<String>> = Global::new(load_unopened);
pub static DM_MUTED: GlobalSignal<HashSet<String>> = Global::new(load_muted);
pub static DM_ARCHIVED: GlobalSignal<HashSet<String>> = Global::new(load_archived);
pub static DM_CLEARED_BEFORE: GlobalSignal<HashMap<String, i64>> = Global::new(HashMap::new);
pub static DM_DELETED_MESSAGES: GlobalSignal<HashSet<String>> = Global::new(HashSet::new);
pub static DM_BLOCKED_MEMBERS: GlobalSignal<HashMap<String, BlockedMemberRecord>> =
    Global::new(load_blocked);
pub static DM_PRIVATE_BOARDS_ONLY: GlobalSignal<HashMap<String, bool>> =
    Global::new(load_private_boards_only);
static DM_UI_STATE_LOADED: GlobalSignal<bool> = Global::new(|| cfg!(feature = "no-sync"));
static DM_UI_STATE_DIRTY: GlobalSignal<bool> = Global::new(|| false);

/// Session-local removal tombstones so unmute / unarchive / unblock actions taken
/// before the chat delegate finishes hydrating `DM_UI_STATE_STORAGE_KEY` are never
/// resurrected when `apply_persisted_ui_state` merges persisted state.
static DM_UNMUTED_THIS_SESSION: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static DM_UNARCHIVED_THIS_SESSION: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));
static DM_UNBLOCKED_THIS_SESSION: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// In-flight guard preventing concurrent `maybe_refresh_policy_tags_for_inbox`
/// tasks from signing duplicate policy generations for the same inbox contract.
static POLICY_REFRESH_IN_FLIGHT: LazyLock<Mutex<HashSet<ContractInstanceId>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// In-flight guard keyed by `DmPeerStore::peer_key` preventing concurrent DM
/// creation clicks from spawning duplicate 1:1 contracts for the same peer.
static ENSURE_DM_IN_FLIGHT: LazyLock<Mutex<HashSet<String>>> =
    LazyLock::new(|| Mutex::new(HashSet::new()));

/// Newly auto-joined conversations awaiting their first real visible peer
/// message before displaying the `"New DM from …"` toast.
static PENDING_DM_INVITE_TOAST: LazyLock<Mutex<HashMap<ContractInstanceId, String>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));

struct EnsureDmGuard(String);

impl Drop for EnsureDmGuard {
    fn drop(&mut self) {
        ENSURE_DM_IN_FLIGHT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

struct PolicyRefreshGuard(ContractInstanceId);

impl Drop for PolicyRefreshGuard {
    fn drop(&mut self) {
        POLICY_REFRESH_IN_FLIGHT
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&self.0);
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlockedMemberRecord {
    pub member_id: String,
    pub nickname: String,
    pub blocked_at: i64,
}

pub fn is_ui_state_loaded() -> bool {
    *DM_UI_STATE_LOADED.peek()
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct PersistedDmUiState {
    #[serde(default)]
    last_read: HashMap<String, i64>,
    #[serde(default)]
    seen_inbox_ids: HashSet<String>,
    #[serde(default)]
    peers: DmPeerStore,
    #[serde(default)]
    muted_conversations: HashSet<String>,
    #[serde(default)]
    archived_conversations: HashSet<String>,
    #[serde(default)]
    cleared_before: HashMap<String, i64>,
    #[serde(default)]
    deleted_messages: HashSet<String>,
    #[serde(default)]
    blocked_members: HashMap<String, BlockedMemberRecord>,
    #[serde(default)]
    private_boards_only: HashMap<String, bool>,
}

fn schedule_persist_ui_state() {
    if !*DM_UI_STATE_LOADED.peek() {
        *DM_UI_STATE_DIRTY.write() = true;
        return;
    }
    let snapshot = PersistedDmUiState {
        last_read: DM_LAST_READ.peek().clone(),
        seen_inbox_ids: SEEN_INBOX_IDS.peek().clone(),
        peers: DM_PEERS.peek().clone(),
        muted_conversations: DM_MUTED.peek().clone(),
        archived_conversations: DM_ARCHIVED.peek().clone(),
        cleared_before: DM_CLEARED_BEFORE.peek().clone(),
        deleted_messages: DM_DELETED_MESSAGES.peek().clone(),
        blocked_members: DM_BLOCKED_MEMBERS.peek().clone(),
        private_boards_only: DM_PRIVATE_BOARDS_ONLY.peek().clone(),
    };
    if let Ok(bytes) = serde_json::to_vec(&snapshot) {
        crate::util::safe_spawn_local(async move {
            crate::components::app::chat_delegate::store_auxiliary_key(
                crate::components::app::chat_delegate::DM_UI_STATE_STORAGE_KEY,
                bytes,
            )
            .await;
        });
    }
}

/// Apply DM read timestamps, seen inbox ids, mute/archive/clear/delete/block
/// preferences, and peer names restored from the chat delegate.
/// Guarded to run at most once per session so WebSocket reconnects never
/// resurrect chats the user unmuted, unarchived, or unblocked this session.
pub fn apply_persisted_ui_state(raw: Option<Vec<u8>>) {
    if *DM_UI_STATE_LOADED.peek() {
        return;
    }
    let loaded = raw
        .and_then(|bytes| serde_json::from_slice::<PersistedDmUiState>(&bytes).ok())
        .unwrap_or_default();
    let mut needs_save = *DM_UI_STATE_DIRTY.peek();
    let unmuted_this_session = DM_UNMUTED_THIS_SESSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let unarchived_this_session = DM_UNARCHIVED_THIS_SESSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();
    let unblocked_this_session = DM_UNBLOCKED_THIS_SESSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone();

    // Merge last_read taking the maximum timestamp per conversation so neither
    // stored history nor just-performed reads are ever lost.
    DM_LAST_READ.with_mut(|map| {
        for (cid, ts) in loaded.last_read.iter() {
            let entry = map.entry(cid.clone()).or_insert(0);
            if *ts > *entry {
                *entry = *ts;
            }
        }
        if map
            .iter()
            .any(|(cid, ts)| loaded.last_read.get(cid).copied().unwrap_or(0) < *ts)
        {
            needs_save = true;
        }
        save_last_read(map);
    });

    DM_CLEARED_BEFORE.with_mut(|map| {
        for (cid, ts) in loaded.cleared_before.iter() {
            let entry = map.entry(cid.clone()).or_insert(0);
            if *ts > *entry {
                *entry = *ts;
            }
        }
    });

    DM_MUTED.with_mut(|set| {
        for cid in loaded.muted_conversations.iter() {
            if unmuted_this_session.contains(cid) {
                needs_save = true;
                continue;
            }
            set.insert(cid.clone());
        }
        if set.iter().any(|cid| !loaded.muted_conversations.contains(cid)) {
            needs_save = true;
        }
        save_muted(set);
    });

    DM_ARCHIVED.with_mut(|set| {
        for cid in loaded.archived_conversations.iter() {
            if unarchived_this_session.contains(cid) {
                needs_save = true;
                continue;
            }
            set.insert(cid.clone());
        }
        if set
            .iter()
            .any(|cid| !loaded.archived_conversations.contains(cid))
        {
            needs_save = true;
        }
        save_archived(set);
    });

    DM_DELETED_MESSAGES.with_mut(|set| {
        for mid in loaded.deleted_messages {
            set.insert(mid);
        }
    });

    DM_BLOCKED_MEMBERS.with_mut(|map| {
        for (k, v) in loaded.blocked_members.iter() {
            if unblocked_this_session.contains(k) {
                needs_save = true;
                continue;
            }
            map.entry(k.clone()).or_insert_with(|| v.clone());
        }
        if map
            .keys()
            .any(|k| !loaded.blocked_members.contains_key(k))
        {
            needs_save = true;
        }
        save_blocked(map);
    });

    DM_PRIVATE_BOARDS_ONLY.with_mut(|map| {
        for (k, &v) in loaded.private_boards_only.iter() {
            map.entry(k.clone()).or_insert(v);
        }
        if map
            .iter()
            .any(|(k, v)| loaded.private_boards_only.get(k) != Some(v))
        {
            needs_save = true;
        }
        save_private_boards_only(map);
    });

    // Any conversation with a persisted read watermark is no longer "unopened".
    DM_UNOPENED.with_mut(|unopened| {
        let last_read = DM_LAST_READ.peek();
        let before = unopened.len();
        unopened.retain(|cid| last_read.get(cid).copied().unwrap_or(0) == 0);
        if unopened.len() != before {
            save_unopened(unopened);
        }
    });

    SEEN_INBOX_IDS.with_mut(|seen| {
        for id in loaded.seen_inbox_ids.iter() {
            seen.insert(id.clone());
        }
        if seen.len() > loaded.seen_inbox_ids.len() {
            needs_save = true;
        }
        save_seen_ids(seen);
    });

    DM_PEERS.with_mut(|store| {
        for (k, v) in loaded.peers.by_peer {
            store.by_peer.entry(k).or_insert(v);
        }
        for (k, v) in loaded.peers.by_contract {
            store.by_contract.entry(k).or_insert(v);
        }
        for (k, v) in loaded.peers.by_contract_member {
            store.by_contract_member.entry(k).or_insert(v);
        }
        for (k, v) in loaded.peers.by_contract_board {
            store.by_contract_board.entry(k).or_insert(v);
        }
        store.save();
    });

    *DM_UI_STATE_LOADED.write() = true;
    *DM_UI_STATE_DIRTY.write() = false;
    if needs_save {
        schedule_persist_ui_state();
    }
}

pub fn is_conversation_muted(contract_id: ContractInstanceId) -> bool {
    DM_MUTED.read().contains(&contract_id.to_string())
}

pub fn is_conversation_muted_peek(contract_id: ContractInstanceId) -> bool {
    DM_MUTED.peek().contains(&contract_id.to_string())
}

pub fn toggle_conversation_muted(contract_id: ContractInstanceId) -> bool {
    let cid = contract_id.to_string();
    let mut now_muted = false;
    DM_MUTED.with_mut(|set| {
        if set.contains(&cid) {
            set.remove(&cid);
            now_muted = false;
        } else {
            set.insert(cid.clone());
            now_muted = true;
        }
        save_muted(set);
    });
    {
        let mut tombstones = DM_UNMUTED_THIS_SESSION
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if now_muted {
            tombstones.remove(&cid);
        } else {
            tombstones.insert(cid);
        }
    }
    schedule_persist_ui_state();
    now_muted
}

pub fn is_conversation_archived(contract_id: ContractInstanceId) -> bool {
    DM_ARCHIVED.read().contains(&contract_id.to_string())
}

pub fn is_conversation_archived_peek(contract_id: ContractInstanceId) -> bool {
    DM_ARCHIVED.peek().contains(&contract_id.to_string())
}

pub fn set_conversation_archived(contract_id: ContractInstanceId, archived: bool) {
    let cid = contract_id.to_string();
    let mut changed = false;
    DM_ARCHIVED.with_mut(|set| {
        if archived {
            changed = set.insert(cid.clone());
        } else {
            changed = set.remove(&cid);
        }
        if changed {
            save_archived(set);
        }
    });
    {
        let mut tombstones = DM_UNARCHIVED_THIS_SESSION
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        if archived {
            tombstones.remove(&cid);
        } else {
            tombstones.insert(cid);
        }
    }
    if archived {
        mark_conversation_read(contract_id);
        if *DM_SELECTED.peek() == Some(contract_id) {
            *DM_SELECTED.write() = None;
        }
    }
    if changed {
        schedule_persist_ui_state();
    }
}

pub fn conversation_cleared_before(contract_id: ContractInstanceId) -> i64 {
    DM_CLEARED_BEFORE
        .read()
        .get(&contract_id.to_string())
        .copied()
        .unwrap_or(0)
}

/// Model A soft-delete: hides the conversation and clears local history up to
/// now while keeping the conversation key. If the (non-blocked) peer sends a
/// new message later, the conversation reappears with only the new messages.
pub fn clear_conversation(contract_id: ContractInstanceId) {
    let cid = contract_id.to_string();
    let is_unscoped_orphan = {
        let has_peer_or_board = {
            let store = DM_PEERS.peek();
            store.by_contract_board.contains_key(&cid)
                || store.by_contract_member.contains_key(&cid)
                || store.by_peer.values().any(|rec| rec.contract_id == cid)
        };
        let is_empty_or_unsynced = dm_contract::DM_CONVERSATIONS
            .peek()
            .get(&contract_id)
            .is_some_and(|conv| !conv.synced || conv.total_message_count() == 0);
        !has_peer_or_board && is_empty_or_unsynced
    };
    let latest_msg = dm_contract::DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .map(latest_activity_for_conversation)
        .unwrap_or(0);
    let stamp = now_ms().max(latest_msg);
    DM_CLEARED_BEFORE.with_mut(|map| {
        let entry = map.entry(cid.clone()).or_insert(0);
        if stamp > *entry {
            *entry = stamp;
        }
    });
    DM_ARCHIVED.with_mut(|set| {
        if set.remove(&cid) {
            save_archived(set);
        }
    });
    DM_UNARCHIVED_THIS_SESSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(cid.clone());
    DM_UNOPENED.with_mut(|set| {
        if set.remove(&cid) {
            save_unopened(set);
        }
    });
    DM_LAST_READ.with_mut(|map| {
        let entry = map.entry(cid).or_insert(0);
        if stamp > *entry {
            *entry = stamp;
            save_last_read(map);
        }
    });
    if *DM_SELECTED.peek() == Some(contract_id) {
        *DM_SELECTED.write() = None;
    }
    if is_unscoped_orphan {
        crate::util::safe_spawn_local(async move {
            let _ = dm_contract::remove_conversation(contract_id).await;
        });
    }
    schedule_persist_ui_state();
}

pub fn delete_message_for_me(msg_id: fora_dm_core::DmMessageId) {
    let key = bs58::encode(msg_id).into_string();
    let mut changed = false;
    DM_DELETED_MESSAGES.with_mut(|set| {
        changed = set.insert(key);
    });
    if changed {
        schedule_persist_ui_state();
    }
}

pub fn is_message_deleted(msg_id: &fora_dm_core::DmMessageId) -> bool {
    let key = bs58::encode(msg_id).into_string();
    DM_DELETED_MESSAGES.read().contains(&key)
}

pub fn peer_member_id_for_conversation(contract_id: ContractInstanceId) -> Option<String> {
    let cid = contract_id.to_string();
    let store = DM_PEERS.read();
    store
        .by_contract_member
        .get(&cid)
        .cloned()
        .or_else(|| {
            store
                .by_peer
                .values()
                .find(|rec| rec.contract_id == cid)
                .map(|rec| rec.peer_member_id.clone())
        })
}

pub fn is_member_blocked(member_id_str: &str) -> bool {
    DM_BLOCKED_MEMBERS.read().contains_key(member_id_str)
}

pub fn is_member_blocked_peek(member_id_str: &str) -> bool {
    DM_BLOCKED_MEMBERS.peek().contains_key(member_id_str)
}

pub fn blocked_at_for_conversation(contract_id: ContractInstanceId) -> Option<i64> {
    let peer_mid = peer_member_id_for_conversation(contract_id)?;
    DM_BLOCKED_MEMBERS
        .read()
        .get(&peer_mid)
        .map(|rec| rec.blocked_at)
}

/// Non-reactive peek variant for async background tasks.
pub fn blocked_at_for_conversation_peek(contract_id: ContractInstanceId) -> Option<i64> {
    let cid = contract_id.to_string();
    let peer_mid = {
        let store = DM_PEERS.peek();
        store
            .by_contract_member
            .get(&cid)
            .cloned()
            .or_else(|| {
                store
                    .by_peer
                    .values()
                    .find(|rec| rec.contract_id == cid)
                    .map(|rec| rec.peer_member_id.clone())
            })
    }?;
    DM_BLOCKED_MEMBERS
        .peek()
        .get(&peer_mid)
        .map(|rec| rec.blocked_at)
}

pub fn is_conversation_peer_blocked(contract_id: ContractInstanceId) -> bool {
    blocked_at_for_conversation(contract_id).is_some()
}

pub fn is_conversation_peer_blocked_peek(contract_id: ContractInstanceId) -> bool {
    blocked_at_for_conversation_peek(contract_id).is_some()
}

pub fn block_member(member_id_str: String, nickname: String) {
    let rec = BlockedMemberRecord {
        member_id: member_id_str.clone(),
        nickname,
        blocked_at: now_ms(),
    };
    DM_UNBLOCKED_THIS_SESSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&member_id_str);
    DM_BLOCKED_MEMBERS.with_mut(|map| {
        map.insert(member_id_str, rec);
        save_blocked(map);
    });
    schedule_persist_ui_state();
}

pub fn unblock_member(member_id_str: &str) {
    DM_UNBLOCKED_THIS_SESSION
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(member_id_str.to_string());
    let mut removed = false;
    DM_BLOCKED_MEMBERS.with_mut(|map| {
        removed = map.remove(member_id_str).is_some();
        if removed {
            save_blocked(map);
        }
    });
    if removed {
        schedule_persist_ui_state();
    }
}

pub fn list_blocked_members() -> Vec<BlockedMemberRecord> {
    let mut list: Vec<BlockedMemberRecord> =
        DM_BLOCKED_MEMBERS.read().values().cloned().collect();
    list.compact_sort_by(|a, b| a.nickname.to_lowercase().cmp(&b.nickname.to_lowercase()));
    list
}

/// Whether `msg` should be visible to the local user (not a reaction control
/// event, not locally deleted, after `cleared_before`, and not received from
/// a peer after blocking them).
pub fn is_message_visible(
    contract_id: ContractInstanceId,
    msg: &fora_dm_core::AuthorizedDmMessage,
    my_dm_id: Option<fora_dm_core::DmIdentityId>,
) -> bool {
    if dm_contract::is_reaction_control_message(msg) {
        return false;
    }
    if is_message_deleted(&msg.message.id) {
        return false;
    }
    let cleared = conversation_cleared_before(contract_id);
    if cleared > 0 && msg.message.created_at <= cleared {
        return false;
    }
    if let Some(blocked_at) = blocked_at_for_conversation(contract_id) {
        if my_dm_id != Some(msg.message.author) && msg.message.created_at >= blocked_at {
            return false;
        }
    }
    true
}

/// Non-reactive peek variant of `is_message_visible` for async background tasks.
pub fn is_message_visible_peek(
    contract_id: ContractInstanceId,
    msg: &fora_dm_core::AuthorizedDmMessage,
    my_dm_id: Option<fora_dm_core::DmIdentityId>,
) -> bool {
    if dm_contract::is_reaction_control_message_peek(msg) {
        return false;
    }
    let msg_key = bs58::encode(msg.message.id).into_string();
    if DM_DELETED_MESSAGES.peek().contains(&msg_key) {
        return false;
    }
    let cleared = DM_CLEARED_BEFORE
        .peek()
        .get(&contract_id.to_string())
        .copied()
        .unwrap_or(0);
    if cleared > 0 && msg.message.created_at <= cleared {
        return false;
    }
    if let Some(blocked_at) = blocked_at_for_conversation_peek(contract_id) {
        if my_dm_id != Some(msg.message.author) && msg.message.created_at >= blocked_at {
            return false;
        }
    }
    true
}

/// True when the user cleared/deleted this conversation and no new visible
/// message has arrived since `cleared_before`.
pub fn is_conversation_hidden_by_clear(
    contract_id: ContractInstanceId,
    conv: &dm_contract::DmConversation,
) -> bool {
    let cleared = conversation_cleared_before(contract_id);
    if cleared == 0 {
        return false;
    }
    let my_id = dm_delegate::active_identity_for_ops();
    !conv
        .all_messages()
        .iter()
        .any(|m| is_message_visible(contract_id, m, my_id))
}

/// Whether an unscoped DM conversation (no recorded board or peer metadata,
/// e.g. a legacy/pre-v780 migrated chat or a manual `/dm/join/...` link)
/// should be shown inside a board's Messages list.
///
/// Unsynced or empty unscoped conversations are hidden unless explicitly
/// selected (such as immediately after opening a `/dm/join/...` link), so
/// stale/dead records in a reused profile's DM delegate never leak into
/// unrelated boards.
fn should_show_unscoped_conversation(
    is_selected: bool,
    synced: bool,
    has_messages: bool,
) -> bool {
    is_selected || (synced && has_messages)
}

/// True when `contract_id` belongs to the currently active board (either
/// explicitly recorded for this board, its peer is a member/owner of it, or
/// it is an active/selected unscoped conversation such as one joined via `/dm/join/`).
pub fn conversation_belongs_to_current_board(contract_id: ContractInstanceId) -> bool {
    let Some(board_owner) = CURRENT_BOARD.read().owner_key else {
        return false;
    };
    let board_owner_b58 = bs58::encode(board_owner.as_bytes()).into_string();
    let cid = contract_id.to_string();
    let (recorded_board, peer_mid) = {
        let store = DM_PEERS.read();
        let rec_board = store.by_contract_board.get(&cid).cloned().or_else(|| {
            store.by_peer.iter().find_map(|(k, rec)| {
                if rec.contract_id == cid {
                    k.split(':').next().map(|s| s.to_string())
                } else {
                    None
                }
            })
        });
        let mid = store.by_contract_member.get(&cid).cloned().or_else(|| {
            store
                .by_peer
                .values()
                .find(|rec| rec.contract_id == cid)
                .map(|rec| rec.peer_member_id.clone())
        });
        (rec_board, mid)
    };
    if let Some(ref stored_board) = recorded_board {
        return stored_board == &board_owner_b58;
    }
    let Some(mid_str) = peer_mid else {
        let is_selected = *DM_SELECTED.read() == Some(contract_id);
        let (synced, has_messages) = dm_contract::DM_CONVERSATIONS
            .read()
            .get(&contract_id)
            .map(|conv| (conv.synced, conv.total_message_count() > 0))
            .unwrap_or((false, false));
        return should_show_unscoped_conversation(is_selected, synced, has_messages);
    };
    let Ok(target_mid) = mid_str.parse::<MemberId>() else {
        return false;
    };
    let boards = BOARDS.read();
    let Some(board) = boards.map.get(&board_owner) else {
        return false;
    };
    let params = fora_core::board_state::ChatBoardParametersV1 { owner: board_owner };
    if board.board_state.ownership.current_owner(&params) == target_mid
        || MemberId::from(&board_owner) == target_mid
    {
        return true;
    }
    if board
        .board_state
        .members
        .members
        .iter()
        .any(|m| m.member.id() == target_mid)
    {
        return true;
    }
    crate::components::app::member_contract::find_member_entry(board_owner, target_mid).is_some()
}

/// Latest activity timestamp among visible messages (or conversation creation time).
pub fn latest_activity_for_conversation(conv: &dm_contract::DmConversation) -> i64 {
    conv.all_messages()
        .iter()
        .map(|m| m.message.created_at)
        .max()
        .unwrap_or(conv.state.meta.created_at)
}

/// Latest visible message timestamp for ordering the conversation list.
pub fn latest_visible_activity_for_conversation(
    contract_id: ContractInstanceId,
    conv: &dm_contract::DmConversation,
) -> i64 {
    let my_id = dm_delegate::active_identity_for_ops();
    conv.all_messages()
        .iter()
        .filter(|m| is_message_visible(contract_id, m, my_id))
        .map(|m| m.message.created_at)
        .max()
        .unwrap_or(conv.state.meta.created_at)
}

/// Mark a DM conversation as read up to its latest message (or now).
pub fn mark_conversation_read(contract_id: ContractInstanceId) {
    let cid = contract_id.to_string();
    let latest_msg = dm_contract::DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .map(latest_activity_for_conversation)
        .unwrap_or(0);
    let stamp = now_ms().max(latest_msg);
    let prev = DM_LAST_READ.peek().get(&cid).copied().unwrap_or(0);
    let mut changed = false;
    if stamp > prev {
        DM_LAST_READ.with_mut(|map| {
            map.insert(cid.clone(), stamp);
            save_last_read(map);
        });
        changed = true;
    }
    if DM_UNOPENED.peek().contains(&cid) {
        DM_UNOPENED.with_mut(|set| {
            set.remove(&cid);
            save_unopened(set);
        });
        changed = true;
    }
    if changed {
        schedule_persist_ui_state();
    }
}

/// Unread message count for a single DM conversation (0 if muted, archived,
/// blocked, cleared, or belonging to another board).
pub fn unread_count_for_conversation(
    contract_id: ContractInstanceId,
    conv: &dm_contract::DmConversation,
) -> usize {
    if !*DM_UI_STATE_LOADED.read() {
        return 0;
    }
    if !conversation_belongs_to_current_board(contract_id)
        || is_conversation_muted(contract_id)
        || is_conversation_archived(contract_id)
        || is_conversation_peer_blocked(contract_id)
        || is_conversation_hidden_by_clear(contract_id, conv)
    {
        return 0;
    }
    let Some(my_id) = dm_delegate::active_identity_for_ops() else {
        return 0;
    };
    let cid = contract_id.to_string();
    let last_read = DM_LAST_READ.read().get(&cid).copied().unwrap_or(0);
    conv.all_messages()
        .iter()
        .filter(|m| {
            is_message_visible(contract_id, m, Some(my_id))
                && m.message.created_at > last_read
                && m.message.author != my_id
        })
        .count()
}

/// Total unread DM count for the currently active board (excluding muted,
/// archived, blocked, and cleared conversations).
/// Only counts conversations with real visible unread messages from the peer
/// so empty/unwritten conversations never trigger phantom badges or alerts.
pub fn total_unread_dms() -> usize {
    if !*DM_UI_STATE_LOADED.read() {
        return 0;
    }
    let conversations = dm_contract::DM_CONVERSATIONS.read();
    let mut total = 0usize;
    for (id, conv) in conversations.iter() {
        total += unread_count_for_conversation(*id, conv);
    }
    total
}

/// Non-reactive unread count for a single conversation, used by background
/// response handlers to decide whether to display a new-DM toast.
fn unread_peer_messages_peek(contract_id: ContractInstanceId) -> usize {
    if is_conversation_muted_peek(contract_id)
        || is_conversation_archived_peek(contract_id)
        || is_conversation_peer_blocked_peek(contract_id)
    {
        return 0;
    }
    let Some(my_id) = dm_delegate::active_identity_for_ops() else {
        return 0;
    };
    let cid = contract_id.to_string();
    let last_read = DM_LAST_READ.peek().get(&cid).copied().unwrap_or(0);
    dm_contract::DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .map(|conv| {
            conv.all_messages()
                .iter()
                .filter(|m| {
                    is_message_visible_peek(contract_id, m, Some(my_id))
                        && m.message.created_at > last_read
                        && m.message.author != my_id
                })
                .count()
        })
        .unwrap_or(0)
}

/// Called after a DM conversation's state updates (`GetResponse` / `UpdateNotification`).
/// Fires the `"New DM from …"` toast ONLY once real visible peer messages exist,
/// never on empty invited conversations.
pub fn on_conversation_state_updated(contract_id: ContractInstanceId) {
    if *DM_SELECTED.peek() == Some(contract_id) {
        PENDING_DM_INVITE_TOAST
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&contract_id);
        return;
    }
    if unread_peer_messages_peek(contract_id) == 0 {
        return;
    }
    let pending_name = PENDING_DM_INVITE_TOAST
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .remove(&contract_id);
    if let Some(name) = pending_name {
        crate::components::app::toasts::show(crate::i18n::tf(
            "New DM from {user}",
            &[("user", &name)],
        ));
    }
}

/// Navigate to the integrated `/board/:board_id/messages` page.
pub fn navigate_to_messages_page() {
    crate::components::device_drawer::close();
    if let Some(owner) = CURRENT_BOARD.read().owner_key {
        let board_id = bs58::encode(owner.as_bytes()).into_string();
        if let Some(win) = web_sys::window() {
            let _ = win.location().set_hash(&format!("/forum/{board_id}/messages"));
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
struct StoredPeerRecord {
    contract_id: String,
    peer_member_id: String,
    peer_nickname: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, Default)]
pub struct DmPeerStore {
    /// Key: "{board_owner_b58}:{self_vk_b58}:{peer_member_id}" -> record
    by_peer: HashMap<String, StoredPeerRecord>,
    /// Key: contract_id string -> peer nickname
    by_contract: HashMap<String, String>,
    /// Key: contract_id string -> peer MemberId string (for live nickname resolution)
    #[serde(default)]
    by_contract_member: HashMap<String, String>,
    /// Key: contract_id string -> board_owner base58 (for board-scoped DM filtering)
    #[serde(default)]
    by_contract_board: HashMap<String, String>,
}

impl DmPeerStore {
    fn load() -> Self {
        let Some(raw) = web_sys::window()
            .and_then(|w| w.local_storage().ok().flatten())
            .and_then(|s| s.get_item(PEER_STORAGE_KEY).ok().flatten())
        else {
            return Self::default();
        };
        serde_json::from_str(&raw).unwrap_or_default()
    }

    fn save(&self) {
        if let Ok(json) = serde_json::to_string(self) {
            if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten())
            {
                let _ = storage.set_item(PEER_STORAGE_KEY, &json);
            }
        }
    }

    fn peer_key(board_owner: KeySetId, self_id: KeySetId, peer: MemberId) -> String {
        format!(
            "{}:{}:{}",
            bs58::encode(board_owner.as_bytes()).into_string(),
            bs58::encode(self_id.as_bytes()).into_string(),
            peer
        )
    }
}

pub static DM_PEERS: GlobalSignal<DmPeerStore> = Global::new(DmPeerStore::load);

fn load_seen_ids() -> HashSet<String> {
    let Some(raw) = web_sys::window()
        .and_then(|w| w.local_storage().ok().flatten())
        .and_then(|s| s.get_item(SEEN_INBOX_STORAGE_KEY).ok().flatten())
    else {
        return HashSet::new();
    };
    serde_json::from_str(&raw).unwrap_or_default()
}

fn save_seen_ids(ids: &HashSet<String>) {
    if let Ok(json) = serde_json::to_string(ids) {
        if let Some(storage) = web_sys::window().and_then(|w| w.local_storage().ok().flatten()) {
            let _ = storage.set_item(SEEN_INBOX_STORAGE_KEY, &json);
        }
    }
}

static SEEN_INBOX_IDS: GlobalSignal<HashSet<String>> = Global::new(load_seen_ids);
static IN_FLIGHT_INBOX_IDS: GlobalSignal<HashSet<String>> = Global::new(HashSet::new);

fn resolve_nickname_in_board_inner(
    board: &crate::board_data::BoardData,
    target: MemberId,
    reactive: bool,
) -> Option<String> {
    // Check both the deterministic profile shard and inline board_state.member_info,
    // picking whichever has the higher version without cloning the board or merging topics.
    let bucket = fora_core::board_state::profiles::profile_shard_bucket(&target);
    let shard_key = crate::components::app::profile_contract::profile_shard_key(board.owner_vk, bucket);
    let shard_best: Option<(u32, fora_core::board_state::privacy::SealedBytes)> = if reactive {
        crate::components::app::profile_contract::PROFILE_SHARDS
            .read()
            .get(shard_key.id())
            .and_then(|shard| {
                shard
                    .state
                    .entries
                    .iter()
                    .filter(|e| e.member_id() == target)
                    .max_by_key(|e| e.info.version)
                    .map(|e| (e.info.version, e.info.preferred_nickname.clone()))
            })
    } else {
        crate::components::app::profile_contract::PROFILE_SHARDS
            .peek()
            .get(shard_key.id())
            .and_then(|shard| {
                shard
                    .state
                    .entries
                    .iter()
                    .filter(|e| e.member_id() == target)
                    .max_by_key(|e| e.info.version)
                    .map(|e| (e.info.version, e.info.preferred_nickname.clone()))
            })
    };
    let state_best: Option<(u32, &fora_core::board_state::privacy::SealedBytes)> = board
        .board_state
        .member_info
        .member_info
        .iter()
        .filter(|info| info.member_info.member_id == target)
        .max_by_key(|info| info.member_info.version)
        .map(|info| (info.member_info.version, &info.member_info.preferred_nickname));

    let chosen_sealed = match (shard_best.as_ref(), state_best) {
        (Some((sv, s_bytes)), Some((bv, b_bytes))) => {
            if *sv >= bv {
                Some(s_bytes)
            } else {
                Some(b_bytes)
            }
        }
        (Some((_, s_bytes)), None) => Some(s_bytes),
        (None, Some((_, b_bytes))) => Some(b_bytes),
        (None, None) => None,
    };

    if let Some(sealed) = chosen_sealed {
        let text = match crate::util::ecies::unseal_bytes_with_secrets(sealed, &board.secrets) {
            Ok(bytes) => String::from_utf8_lossy(&bytes).to_string(),
            Err(_) => sealed.to_string_lossy(),
        };
        if !text.trim().is_empty() {
            return Some(text);
        }
    }
    board.display_nickname(target)
}

fn live_nickname_for_member_id(member_id_str: &str) -> Option<String> {
    let target = member_id_str.parse::<MemberId>().ok()?;
    let boards = BOARDS.read();
    // Prefer active board first, then scan any loaded board.
    if let Some(owner) = CURRENT_BOARD.read().owner_key {
        if let Some(board) = boards.map.get(&owner) {
            if let Some(nick) = resolve_nickname_in_board_inner(board, target, true) {
                return Some(nick);
            }
        }
    }
    for board in boards.map.values() {
        if let Some(nick) = resolve_nickname_in_board_inner(board, target, true) {
            return Some(nick);
        }
    }
    None
}

fn live_nickname_for_member_id_peek(member_id_str: &str) -> Option<String> {
    let target = member_id_str.parse::<MemberId>().ok()?;
    let boards = BOARDS.peek();
    if let Some(owner) = CURRENT_BOARD.peek().owner_key {
        if let Some(board) = boards.map.get(&owner) {
            if let Some(nick) = resolve_nickname_in_board_inner(board, target, false) {
                return Some(nick);
            }
        }
    }
    for board in boards.map.values() {
        if let Some(nick) = resolve_nickname_in_board_inner(board, target, false) {
            return Some(nick);
        }
    }
    None
}

pub fn display_name_for_conversation(contract_id: ContractInstanceId) -> Option<String> {
    let cid = contract_id.to_string();
    let (member_id_opt, cached_name) = {
        let store = DM_PEERS.read();
        let mid = store
            .by_contract_member
            .get(&cid)
            .cloned()
            .or_else(|| {
                store
                    .by_peer
                    .values()
                    .find(|rec| rec.contract_id == cid)
                    .map(|rec| rec.peer_member_id.clone())
            });
        let name = store.by_contract.get(&cid).cloned();
        (mid, name)
    };
    if let Some(ref mid_str) = member_id_opt {
        if let Some(live) = live_nickname_for_member_id(mid_str) {
            return Some(live);
        }
    }
    cached_name.filter(|s| !s.trim().is_empty())
}

/// Restore peer metadata persisted inside the DM delegate (`peer` = 32-byte
/// `KeySetId` / `MemberId` bytes, `title` = nickname) so names survive reloads/devices.
pub fn register_delegate_conversation_meta(
    contract_id: ContractInstanceId,
    peer: [u8; 32],
    title: Option<String>,
) {
    let cid = contract_id.to_string();
    let peer_member_id = if peer != [0u8; 32] {
        Some(MemberId::from_bytes(peer).to_string())
    } else {
        None
    };
    let clean_title = title.filter(|t| !t.trim().is_empty());
    if peer_member_id.is_none() && clean_title.is_none() {
        return;
    }
    let mut changed = false;
    DM_PEERS.with_mut(|store| {
        if let Some(ref mid) = peer_member_id {
            if store.by_contract_member.get(&cid) != Some(mid) {
                store.by_contract_member.insert(cid.clone(), mid.clone());
                changed = true;
            }
        }
        if let Some(ref t) = clean_title {
            if !store.by_contract.contains_key(&cid) {
                store.by_contract.insert(cid.clone(), t.clone());
                changed = true;
            }
        }
        if changed {
            store.save();
        }
    });
    if changed {
        schedule_persist_ui_state();
    }
}

pub fn register_peer(
    board_owner: KeySetId,
    self_id: KeySetId,
    peer_member_id: MemberId,
    contract_id: ContractInstanceId,
    peer_nickname: String,
) {
    let contract_str = contract_id.to_string();
    let peer_id_str = peer_member_id.to_string();
    let board_b58 = bs58::encode(board_owner.as_bytes()).into_string();
    let key = DmPeerStore::peer_key(board_owner, self_id, peer_member_id);
    DM_PEERS.with_mut(|store| {
        store.by_peer.insert(
            key,
            StoredPeerRecord {
                contract_id: contract_str.clone(),
                peer_member_id: peer_id_str.clone(),
                peer_nickname: peer_nickname.clone(),
            },
        );
        store.by_contract.insert(contract_str.clone(), peer_nickname);
        store
            .by_contract_member
            .insert(contract_str.clone(), peer_id_str);
        store.by_contract_board.insert(contract_str, board_b58);
        store.save();
    });
    schedule_persist_ui_state();
}

fn find_peer_contract(
    board_owner: KeySetId,
    self_id: KeySetId,
    peer_member_id: MemberId,
) -> Option<ContractInstanceId> {
    let key = DmPeerStore::peer_key(board_owner, self_id, peer_member_id);
    let contract_str = DM_PEERS
        .peek()
        .by_peer
        .get(&key)
        .map(|rec| rec.contract_id.clone())?;
    contract_str.parse::<ContractInstanceId>().ok()
}

fn is_conversation_reusable_peek(contract_id: ContractInstanceId) -> bool {
    dm_contract::DM_CONVERSATIONS
        .peek()
        .get(&contract_id)
        .is_some_and(|conv| {
            !conv.synced
                || conv.state.members.members.is_empty()
                || dm_contract::is_local_member_in_conversation_peek(contract_id)
        })
}

/// Find the best existing reusable 1:1 DM conversation with `peer_member_id`
/// on `board_owner`, checking both `by_peer` and all known contracts in
/// `DM_CONVERSATIONS` / `by_contract_member` (preferring conversations with
/// messages, then latest activity).
fn find_existing_conversation_for_peer(
    board_owner: KeySetId,
    self_id: KeySetId,
    peer_member_id: MemberId,
) -> Option<ContractInstanceId> {
    let board_b58 = bs58::encode(board_owner.as_bytes()).into_string();
    let peer_str = peer_member_id.to_string();
    let mut candidates: Vec<ContractInstanceId> = Vec::new();
    let mut seen: HashSet<ContractInstanceId> = HashSet::new();

    if let Some(primary) = find_peer_contract(board_owner, self_id, peer_member_id) {
        if is_conversation_reusable_peek(primary) && seen.insert(primary) {
            candidates.push(primary);
        }
    }

    let store = DM_PEERS.peek();
    for (cid_str, mid_str) in store.by_contract_member.iter() {
        if mid_str != &peer_str {
            continue;
        }
        if let Some(rec_board) = store.by_contract_board.get(cid_str) {
            if rec_board != &board_b58 {
                continue;
            }
        }
        if let Ok(cid) = cid_str.parse::<ContractInstanceId>() {
            if is_conversation_reusable_peek(cid) && seen.insert(cid) {
                candidates.push(cid);
            }
        }
    }
    drop(store);

    if candidates.is_empty() {
        return None;
    }
    let convs = dm_contract::DM_CONVERSATIONS.peek();
    candidates.sort_by(|a, b| {
        let ca = convs.get(a);
        let cb = convs.get(b);
        let a_has_msgs = ca.is_some_and(|c| c.total_message_count() > 0);
        let b_has_msgs = cb.is_some_and(|c| c.total_message_count() > 0);
        let a_ts = ca.map(latest_activity_for_conversation).unwrap_or(0);
        let b_ts = cb.map(latest_activity_for_conversation).unwrap_or(0);
        b_has_msgs
            .cmp(&a_has_msgs)
            .then_with(|| b_ts.cmp(&a_ts))
            .then_with(|| a.cmp(b))
    });
    candidates.into_iter().next()
}

/// Remove redundant empty (0-message) duplicate DM conversations for the same
/// peer on the same board, always preserving every conversation with real
/// messages and keeping at most one empty chat per peer.
pub async fn dedup_empty_peer_conversations() {
    let mut groups: HashMap<(String, String), Vec<ContractInstanceId>> = HashMap::new();
    {
        let convs = dm_contract::DM_CONVERSATIONS.peek();
        let store = DM_PEERS.peek();
        for &cid in convs.keys() {
            let cid_str = cid.to_string();
            let peer_mid = store
                .by_contract_member
                .get(&cid_str)
                .cloned()
                .or_else(|| {
                    store
                        .by_peer
                        .values()
                        .find(|rec| rec.contract_id == cid_str)
                        .map(|rec| rec.peer_member_id.clone())
                });
            let Some(peer_mid) = peer_mid else {
                continue;
            };
            let board_scope = store
                .by_contract_board
                .get(&cid_str)
                .cloned()
                .or_else(|| {
                    store.by_peer.iter().find_map(|(k, rec)| {
                        if rec.contract_id == cid_str {
                            k.split(':').next().map(|s| s.to_string())
                        } else {
                            None
                        }
                    })
                })
                .unwrap_or_default();
            groups
                .entry((board_scope, peer_mid))
                .or_default()
                .push(cid);
        }
    }

    let mut to_remove: Vec<(ContractInstanceId, ContractInstanceId)> = Vec::new();
    {
        let convs = dm_contract::DM_CONVERSATIONS.peek();
        for (_key, mut ids) in groups {
            if ids.len() <= 1 {
                continue;
            }
            ids.sort_by(|a, b| {
                let ca = convs.get(a);
                let cb = convs.get(b);
                let a_has_msgs = ca.is_some_and(|c| c.total_message_count() > 0);
                let b_has_msgs = cb.is_some_and(|c| c.total_message_count() > 0);
                let a_synced = ca.is_some_and(|c| c.synced);
                let b_synced = cb.is_some_and(|c| c.synced);
                let a_ts = ca.map(latest_activity_for_conversation).unwrap_or(0);
                let b_ts = cb.map(latest_activity_for_conversation).unwrap_or(0);
                b_has_msgs
                    .cmp(&a_has_msgs)
                    .then_with(|| b_synced.cmp(&a_synced))
                    .then_with(|| b_ts.cmp(&a_ts))
                    .then_with(|| a.cmp(b))
            });
            let primary = ids[0];
            for dup_id in ids.into_iter().skip(1) {
                let is_empty = convs
                    .get(&dup_id)
                    .is_some_and(|c| c.total_message_count() == 0);
                if is_empty {
                    to_remove.push((dup_id, primary));
                }
            }
        }
    }

    if to_remove.is_empty() {
        return;
    }

    let mut peers_changed = false;
    for (dup_id, primary_id) in to_remove {
        if *DM_SELECTED.peek() == Some(dup_id) {
            *DM_SELECTED.write() = Some(primary_id);
        }
        let dup_str = dup_id.to_string();
        let primary_str = primary_id.to_string();
        PENDING_DM_INVITE_TOAST
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&dup_id);
        DM_UNOPENED.with_mut(|set| {
            if set.remove(&dup_str) {
                save_unopened(set);
            }
        });
        DM_PEERS.with_mut(|store| {
            for rec in store.by_peer.values_mut() {
                if rec.contract_id == dup_str {
                    rec.contract_id = primary_str.clone();
                    peers_changed = true;
                }
            }
            if store.by_contract.remove(&dup_str).is_some() {
                peers_changed = true;
            }
            if store.by_contract_member.remove(&dup_str).is_some() {
                peers_changed = true;
            }
            if store.by_contract_board.remove(&dup_str).is_some() {
                peers_changed = true;
            }
            if peers_changed {
                store.save();
            }
        });
        let _ = dm_contract::remove_conversation(dup_id).await;
        info!("Removed duplicate empty DM conversation {dup_id} (kept {primary_id})");
    }
    if peers_changed {
        schedule_persist_ui_state();
    }
}

#[derive(Clone)]
pub struct DmInboxRecord {
    pub key: ContractKey,
    pub params: DmInboxParametersV1,
    pub state: DmInboxStateV1,
    pub own_sk: Option<ForaSigningKey>,
    pub board_owner: Option<KeySetId>,
    pub synced: bool,
    pub last_fetch: i64,
}

pub static DM_INBOXES: GlobalSignal<HashMap<ContractInstanceId, DmInboxRecord>> =
    Global::new(HashMap::new);

pub fn inbox_key(recipient_id: KeySetId) -> ContractKey {
    let params = DmInboxParametersV1::new(recipient_id);
    let parameters = Parameters::from(to_cbor_vec(&params));
    contract_key_for(WasmAsset::DmInboxContract, parameters)
}

async fn inbox_contract(recipient_id: KeySetId) -> Result<ContractContainer, String> {
    let params = DmInboxParametersV1::new(recipient_id);
    let code = load_contract_code(WasmAsset::DmInboxContract).await?;
    Ok(ContractContainer::from(ContractWasmAPIVersion::V1(
        WrappedContract::new(code, Parameters::from(to_cbor_vec(&params))),
    )))
}

pub fn is_known_dm_inbox_contract(id: &ContractInstanceId) -> bool {
    DM_INBOXES.peek().contains_key(id)
}

pub fn params_bytes_for_instance_id(id: &ContractInstanceId) -> Option<Vec<u8>> {
    DM_INBOXES
        .peek()
        .get(id)
        .map(|rec| to_cbor_vec(&rec.params))
}

pub fn find_instance_by_id_str(id_str: &str) -> Option<(ContractInstanceId, Vec<u8>)> {
    DM_INBOXES
        .peek()
        .iter()
        .find(|(id, _)| id.to_string() == id_str)
        .map(|(&id, rec)| (id, to_cbor_vec(&rec.params)))
}

pub fn is_dm_inbox_contract_response(response: &ContractResponse) -> bool {
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => is_known_dm_inbox_contract(key.id()),
        ContractResponse::NotFound { instance_id } => is_known_dm_inbox_contract(instance_id),
        _ => false,
    }
}

fn current_own_inbox_identity() -> Option<(Option<KeySetId>, ForaSigningKey)> {
    let current = CURRENT_BOARD.peek().owner_key;
    if let Some(owner) = current {
        if let Some(data) = BOARDS.peek().map.get(&owner).filter(|b| !b.spectator) {
            return Some((Some(owner), data.self_sk.clone()));
        }
    }
    if let Some((board_owner, sk)) = DM_INBOXES
        .peek()
        .values()
        .find_map(|rec| rec.own_sk.as_ref().map(|sk| (rec.board_owner, sk.clone())))
    {
        return Some((board_owner, sk));
    }
    BOARDS
        .peek()
        .map
        .iter()
        .find(|(_, data)| !data.spectator)
        .map(|(owner, data)| (Some(*owner), data.self_sk.clone()))
}

fn sync_local_private_only_flag(recipient_id: &KeySetId, enabled: bool) {
    let vk_key = bs58::encode(recipient_id.as_bytes()).into_string();
    let mut changed = false;
    DM_PRIVATE_BOARDS_ONLY.with_mut(|map| {
        if map.get(&vk_key).copied() != Some(enabled) {
            map.insert(vk_key, enabled);
            save_private_boards_only(map);
            changed = true;
        }
    });
    if changed {
        schedule_persist_ui_state();
    }
}

/// Whether the current user's active DM inbox requires senders to attach a
/// blind board membership commitment from one of the user's private boards.
pub fn is_inbox_private_boards_only() -> bool {
    let recipient_id = {
        let current = CURRENT_BOARD.read().owner_key;
        let boards = BOARDS.read();
        current
            .and_then(|owner| {
                boards
                    .map
                    .get(&owner)
                    .filter(|b| !b.spectator)
                    .map(|b| b.self_sk.key_set_id())
            })
            .or_else(|| {
                DM_INBOXES
                    .read()
                    .values()
                    .find_map(|rec| rec.own_sk.as_ref().map(|sk| sk.key_set_id()))
            })
    };
    let Some(id) = recipient_id else {
        return false;
    };
    let cid = *inbox_key(id).id();
    if let Some(policy) = DM_INBOXES
        .read()
        .get(&cid)
        .and_then(|rec| rec.state.policy.clone())
    {
        return policy.require_board_commitment;
    }
    let vk_key = bs58::encode(id.as_bytes()).into_string();
    DM_PRIVATE_BOARDS_ONLY
        .read()
        .get(&vk_key)
        .copied()
        .unwrap_or(false)
}

/// Collect canonically sorted, deduplicated blind board commitment tags for
/// `recipient_id` across all private boards with decrypted secrets in `BOARDS`.
///
/// Prioritizes each board's latest secret version first, then fills remaining
/// capacity (up to `MAX_DM_INBOX_COMMITMENTS`) with recent rotated secret
/// versions so secret rotation remains smooth.
pub fn collect_own_private_board_tags(recipient_id: &KeySetId) -> Vec<KeySetId> {
    let boards = BOARDS.peek();
    let mut latest_matching: Vec<KeySetId> = Vec::new();
    let mut latest_other: Vec<KeySetId> = Vec::new();
    let mut prior_matching: Vec<KeySetId> = Vec::new();
    let mut prior_other: Vec<KeySetId> = Vec::new();

    for board in boards.map.values() {
        if !board.is_private() || board.secrets.is_empty() {
            continue;
        }
        let same_vk = board.self_sk.key_set_id() == *recipient_id;
        let mut versions: Vec<(u32, [u8; 32])> =
            board.secrets.iter().map(|(&v, &s)| (v, s)).collect();
        versions.compact_sort_by(|a, b| b.0.cmp(&a.0));

        // Prefer `current_secret()` as latest if available; otherwise highest version.
        let latest = board
            .current_secret()
            .copied()
            .unwrap_or_else(|| versions[0].1);
        let latest_tag = derive_board_commitment_tag(&latest, recipient_id);
        if same_vk {
            latest_matching.push(latest_tag);
        } else {
            latest_other.push(latest_tag);
        }

        for (_, secret) in versions.into_iter().take(4) {
            if secret == latest {
                continue;
            }
            let tag = derive_board_commitment_tag(&secret, recipient_id);
            if same_vk {
                prior_matching.push(tag);
            } else {
                prior_other.push(tag);
            }
        }
    }

    let mut selected: Vec<KeySetId> = Vec::new();
    let mut seen: HashSet<KeySetId> = HashSet::new();
    for tag in latest_matching
        .into_iter()
        .chain(latest_other)
        .chain(prior_matching)
        .chain(prior_other)
    {
        if selected.len() >= MAX_DM_INBOX_COMMITMENTS {
            break;
        }
        if seen.insert(tag) {
            selected.push(tag);
        }
    }
    selected.sort();
    selected.dedup();
    selected.truncate(MAX_DM_INBOX_COMMITMENTS);
    selected
}

async fn publish_own_inbox_policy(
    board_owner: Option<KeySetId>,
    own_sk: ForaSigningKey,
    policy: DmInboxPolicyV1,
) -> Result<(), String> {
    let recipient_id = own_sk.key_set_id();
    let key = inbox_key(recipient_id);
    let contract_id = *key.id();
    let params = DmInboxParametersV1::new(recipient_id);
    let enabled = policy.require_board_commitment;
    let delta = DmInboxDeltaV1 {
        recipient_keys: Some(own_sk.verifying_key()),
        entries: Vec::new(),
        dismissed: Vec::new(),
        policy: Some(policy),
    };

    let (already_synced, merged_state) = {
        let mut synced = false;
        let mut state_out = DmInboxStateV1::default();
        let mut apply_err = None;
        DM_INBOXES.with_mut(|map| {
            let rec = map.entry(contract_id).or_insert(DmInboxRecord {
                key,
                params: params.clone(),
                state: DmInboxStateV1::default(),
                own_sk: Some(own_sk.clone()),
                board_owner,
                synced: false,
                last_fetch: now_ms(),
            });
            rec.own_sk = Some(own_sk.clone());
            if board_owner.is_some() {
                rec.board_owner = board_owner;
            }
            if let Err(err) = rec.state.apply_delta(&params, &delta) {
                apply_err = Some(err);
                return;
            }
            synced = rec.synced;
            state_out = rec.state.clone();
        });
        if let Some(err) = apply_err {
            return Err(format!("invalid DM inbox policy: {err}"));
        }
        (synced, state_out)
    };

    sync_local_private_only_flag(&recipient_id, enabled);

    #[cfg(feature = "no-sync")]
    {
        let _ = (already_synced, merged_state, delta, key);
        Ok(())
    }

    #[cfg(not(feature = "no-sync"))]
    {
        if already_synced {
            let bytes = to_cbor_vec(&delta);
            send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
                key,
                data: UpdateData::Delta(bytes.into()),
            }))
            .await
            .map_err(|e| format!("update DM inbox policy: {e}"))
        } else {
            let container = inbox_contract(recipient_id).await?;
            let state_bytes = to_cbor_vec(&merged_state);
            send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
                contract: container,
                state: WrappedState::new(state_bytes),
                related_contracts: Default::default(),
                subscribe: false,
                blocking_subscribe: false,
            }))
            .await
            .map_err(|e| format!("publish DM inbox policy: {e}"))
        }
    }
}

/// Enable or disable the private-boards-only DM inbox policy for the active
/// identity, signing a new `DmInboxPolicyV1` generation and publishing it to
/// the user's personal `dm-inbox-contract`.
pub async fn set_inbox_private_boards_only(enabled: bool) -> Result<(), String> {
    let (board_owner, own_sk) =
        current_own_inbox_identity().ok_or_else(|| "No active forum identity found".to_string())?;
    let recipient_id = own_sk.key_set_id();
    let contract_id = *inbox_key(recipient_id).id();
    let prev_gen = DM_INBOXES
        .peek()
        .get(&contract_id)
        .and_then(|rec| rec.state.policy.as_ref())
        .map(|p| p.generation)
        .unwrap_or(0);
    let next_gen = prev_gen.saturating_add(1).max(1);
    let allowed_tags = if enabled {
        collect_own_private_board_tags(&recipient_id)
    } else {
        Vec::new()
    };
    let policy = DmInboxPolicyV1::new(&own_sk, next_gen, enabled, allowed_tags);
    publish_own_inbox_policy(board_owner, own_sk, policy).await
}

async fn maybe_refresh_policy_tags_for_inbox(
    contract_id: ContractInstanceId,
    board_owner: Option<KeySetId>,
    own_sk: ForaSigningKey,
) {
    let acquired = POLICY_REFRESH_IN_FLIGHT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(contract_id);
    if !acquired {
        return;
    }
    let _guard = PolicyRefreshGuard(contract_id);

    let recipient_id = own_sk.key_set_id();
    let current_policy = DM_INBOXES
        .peek()
        .get(&contract_id)
        .and_then(|rec| rec.state.policy.clone());
    let Some(policy) = current_policy else {
        return;
    };
    if !policy.require_board_commitment {
        return;
    }
    let expected_tags = collect_own_private_board_tags(&recipient_id);
    let has_missing = expected_tags
        .iter()
        .any(|tag| policy.allowed_tags.binary_search(tag).is_err());
    if !has_missing {
        return;
    }
    let mut merged_tags = expected_tags;
    let mut seen: HashSet<KeySetId> = merged_tags.iter().copied().collect();
    for tag in &policy.allowed_tags {
        if merged_tags.len() >= MAX_DM_INBOX_COMMITMENTS {
            break;
        }
        if seen.insert(*tag) {
            merged_tags.push(*tag);
        }
    }
    let next_gen = policy.generation.saturating_add(1).max(1);
    let updated_policy = DmInboxPolicyV1::new(&own_sk, next_gen, true, merged_tags);
    if let Err(err) = publish_own_inbox_policy(board_owner, own_sk, updated_policy).await {
        warn!("Background DM inbox policy tag refresh failed: {err}");
    }
}

/// Subscribe to and fetch the current user's personal DM inbox for the active
/// board (and any other loaded boards on this device).
pub async fn ensure_own_inbox_loaded() {
    #[cfg(not(feature = "no-sync"))]
    {
        let identities: Vec<(KeySetId, ForaSigningKey)> = {
            let boards = BOARDS.peek();
            let current = CURRENT_BOARD.peek().owner_key;
            let mut seen_identities: HashSet<KeySetId> = HashSet::new();
            let mut list = Vec::new();
            if let Some(owner) = current {
                if let Some(data) = boards.map.get(&owner).filter(|b| !b.spectator) {
                    if seen_identities.insert(data.self_sk.key_set_id()) {
                        list.push((owner, data.self_sk.clone()));
                    }
                }
            }
            for (owner, data) in boards.map.iter() {
                if Some(*owner) != current
                    && !data.spectator
                    && !boards.is_archived(*owner)
                    && seen_identities.insert(data.self_sk.key_set_id())
                {
                    list.push((*owner, data.self_sk.clone()));
                }
            }
            list
        };

        let now = now_ms();
        for (board_owner, self_sk) in identities {
            let recipient_id = self_sk.key_set_id();
            let key = inbox_key(recipient_id);
            let contract_id = *key.id();
            let (should_skip, is_synced) = DM_INBOXES
                .peek()
                .get(&contract_id)
                .map(|rec| {
                    (
                        rec.synced
                            || now.saturating_sub(rec.last_fetch) < UNSYNCED_RETRY_COOLDOWN_MS,
                        rec.synced,
                    )
                })
                .unwrap_or((false, false));
            if is_synced {
                let sk_for_refresh = self_sk.clone();
                crate::util::safe_spawn_local(async move {
                    maybe_refresh_policy_tags_for_inbox(
                        contract_id,
                        Some(board_owner),
                        sk_for_refresh,
                    )
                    .await;
                });
            }
            if should_skip {
                continue;
            }
            let params = DmInboxParametersV1::new(recipient_id);
            DM_INBOXES.with_mut(|map| {
                let entry = map.entry(contract_id).or_insert(DmInboxRecord {
                    key,
                    params,
                    state: DmInboxStateV1::default(),
                    own_sk: Some(self_sk.clone()),
                    board_owner: Some(board_owner),
                    synced: false,
                    last_fetch: now,
                });
                entry.own_sk = Some(self_sk.clone());
                entry.board_owner = Some(board_owner);
                entry.last_fetch = now;
            });
            // Additive PUT of an empty personal inbox with `subscribe: false`:
            // - If our inbox does not exist yet on Freenet, creates the 2-byte
            //   personal contract immediately; PutResponse then sends a single
            //   subscribing GET to pull pending entries and subscribe for push
            //   UpdateNotifications without risking Freenet's PUT+subscribe timeout
            //   or duplicating requests at startup.
            // - If it already exists, merges additively (keeping all entries).
            let send_res = match inbox_contract(recipient_id).await {
                Ok(container) => {
                    let empty_bytes = to_cbor_vec(&DmInboxStateV1::default());
                    send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
                        contract: container,
                        state: WrappedState::new(empty_bytes),
                        related_contracts: Default::default(),
                        subscribe: false,
                        blocking_subscribe: false,
                    }))
                    .await
                }
                Err(err) => {
                    warn!("Failed to load DM inbox contract WASM for personal inbox PUT: {err}");
                    send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
                        key: contract_id,
                        return_contract_code: false,
                        subscribe: true,
                        blocking_subscribe: false,
                    }))
                    .await
                }
            };
            if send_res.is_err() {
                DM_INBOXES.with_mut(|map| {
                    if let Some(rec) = map.get_mut(&contract_id) {
                        rec.last_fetch = 0;
                    }
                });
            }
        }
    }
}

/// Reset DM inbox sync state when the WebSocket connection drops
/// so reconnect re-subscribes immediately without hitting the retry cooldown.
/// (`dm_contract::reset_sync_state_on_disconnect()` handles `DM_CONVERSATIONS`.)
pub fn reset_sync_state_on_disconnect() {
    DM_INBOXES.with_mut(|map| {
        for rec in map.values_mut() {
            rec.synced = false;
            rec.last_fetch = 0;
        }
    });
}

/// Re-subscribe personal DM inboxes and all known DM conversations after a
/// WebSocket reconnect.
pub async fn resubscribe_after_reconnect() {
    #[cfg(not(feature = "no-sync"))]
    {
        reset_sync_state_on_disconnect();
        ensure_own_inbox_loaded().await;
        let ids: Vec<ContractInstanceId> = dm_contract::DM_CONVERSATIONS
            .peek()
            .keys()
            .copied()
            .collect();
        for id in ids {
            let _ = dm_contract::fetch_conversation(id).await;
        }
    }
}

/// Force a lightweight fetch of our own DM inbox(es) (e.g. while Messages page is open).
pub async fn refresh_own_inbox() {
    #[cfg(not(feature = "no-sync"))]
    {
        let own_ids: Vec<ContractInstanceId> = DM_INBOXES
            .peek()
            .iter()
            .filter(|(_, rec)| rec.own_sk.is_some())
            .map(|(id, _)| *id)
            .collect();
        if own_ids.is_empty() {
            ensure_own_inbox_loaded().await;
            return;
        }
        for id in own_ids {
            let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
                key: id,
                return_contract_code: false,
                subscribe: true,
                blocking_subscribe: false,
            }))
            .await;
        }
    }
}

pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            let Some(record) = DM_INBOXES.peek().get(key.id()).cloned() else {
                return Ok(());
            };
            let network = if state.as_ref().is_empty() {
                DmInboxStateV1::default()
            } else {
                fora_core::cbor_de::decode_slice::<DmInboxStateV1>(state.as_ref())
                    .map_err(|e| format!("decode dm inbox state: {e}"))?
            };
            network
                .verify(&record.params)
                .map_err(|e| format!("dm inbox state does not verify: {e}"))?;
            let entries = network.entries.clone();
            let mut merged_policy: Option<DmInboxPolicyV1> = None;
            DM_INBOXES.with_mut(|map| {
                if let Some(rec) = map.get_mut(key.id()) {
                    let mut merged = rec.state.clone();
                    let delta = DmInboxDeltaV1 {
                        recipient_keys: network.recipient_keys.clone(),
                        entries: network.entries.clone(),
                        dismissed: network.dismissed.clone(),
                        policy: network.policy.clone(),
                    };
                    if merged.apply_delta(&rec.params, &delta).is_ok() {
                        rec.state = merged;
                    } else {
                        rec.state = network;
                    }
                    merged_policy = rec.state.policy.clone();
                    rec.synced = true;
                }
            });
            if let Some(own_sk) = record.own_sk {
                if let Some(ref policy) = merged_policy {
                    sync_local_private_only_flag(
                        &record.params.recipient_id,
                        policy.require_board_commitment,
                    );
                    if policy.require_board_commitment {
                        let cid = *key.id();
                        let board_owner = record.board_owner;
                        let sk_for_refresh = own_sk.clone();
                        crate::util::safe_spawn_local(async move {
                            maybe_refresh_policy_tags_for_inbox(cid, board_owner, sk_for_refresh)
                                .await;
                        });
                    }
                }
                process_incoming_entries(*key.id(), own_sk, entries).await;
            }
        }
        ContractResponse::PutResponse { key } => {
            let is_own = DM_INBOXES
                .peek()
                .get(key.id())
                .is_some_and(|rec| rec.own_sk.is_some());
            DM_INBOXES.with_mut(|map| {
                if let Some(rec) = map.get_mut(key.id()) {
                    rec.synced = true;
                }
            });
            if is_own {
                let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
                    key: *key.id(),
                    return_contract_code: false,
                    subscribe: true,
                    blocking_subscribe: false,
                }))
                .await;
            }
        }
        ContractResponse::UpdateResponse { key, .. } => {
            DM_INBOXES.with_mut(|map| {
                if let Some(rec) = map.get_mut(key.id()) {
                    rec.synced = true;
                }
            });
        }
        ContractResponse::SubscribeResponse { key, subscribed } => {
            let already_synced = DM_INBOXES
                .peek()
                .get(key.id())
                .is_some_and(|rec| rec.synced);
            if subscribed && is_known_dm_inbox_contract(key.id()) && !already_synced {
                let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
                    key: *key.id(),
                    return_contract_code: false,
                    subscribe: false,
                    blocking_subscribe: false,
                }))
                .await;
            }
        }
        ContractResponse::UpdateNotification { key, update } => {
            let Some(record) = DM_INBOXES.peek().get(key.id()).cloned() else {
                return Ok(());
            };
            let mut next_state = record.state.clone();
            let mut changed = false;
            match update {
                UpdateData::State(bytes) if !bytes.as_ref().is_empty() => {
                    if let Ok(incoming) =
                        fora_core::cbor_de::decode_slice::<DmInboxStateV1>(bytes.as_ref())
                    {
                        let delta = DmInboxDeltaV1 {
                            recipient_keys: incoming.recipient_keys,
                            entries: incoming.entries,
                            dismissed: incoming.dismissed,
                            policy: incoming.policy,
                        };
                        if next_state.apply_delta(&record.params, &delta).is_ok() {
                            changed = true;
                        }
                    }
                }
                UpdateData::Delta(bytes) if !bytes.as_ref().is_empty() => {
                    if let Ok(delta) =
                        fora_core::cbor_de::decode_slice::<DmInboxDeltaV1>(bytes.as_ref())
                    {
                        if next_state.apply_delta(&record.params, &delta).is_ok() {
                            changed = true;
                        }
                    }
                }
                UpdateData::StateAndDelta { state, delta } => {
                    if !state.as_ref().is_empty() {
                        if let Ok(incoming) =
                            fora_core::cbor_de::decode_slice::<DmInboxStateV1>(state.as_ref())
                        {
                            let d = DmInboxDeltaV1 {
                                recipient_keys: incoming.recipient_keys,
                                entries: incoming.entries,
                                dismissed: incoming.dismissed,
                                policy: incoming.policy,
                            };
                            if next_state.apply_delta(&record.params, &d).is_ok() {
                                changed = true;
                            }
                        }
                    }
                    if !delta.as_ref().is_empty() {
                        if let Ok(d) =
                            fora_core::cbor_de::decode_slice::<DmInboxDeltaV1>(delta.as_ref())
                        {
                            if next_state.apply_delta(&record.params, &d).is_ok() {
                                changed = true;
                            }
                        }
                    }
                }
                _ => {}
            }
            if changed {
                let entries = next_state.entries.clone();
                let updated_policy = next_state.policy.clone();
                DM_INBOXES.with_mut(|map| {
                    if let Some(rec) = map.get_mut(key.id()) {
                        rec.state = next_state;
                        rec.synced = true;
                    }
                });
                if let Some(own_sk) = record.own_sk {
                    if let Some(ref policy) = updated_policy {
                        sync_local_private_only_flag(
                            &record.params.recipient_id,
                            policy.require_board_commitment,
                        );
                    }
                    process_incoming_entries(*key.id(), own_sk, entries).await;
                }
            }
        }
        ContractResponse::NotFound { instance_id } => {
            if let Some(params_bytes) = params_bytes_for_instance_id(&instance_id) {
                let _ = crate::components::app::contract_migration::maybe_start_standalone_probe(
                    crate::components::app::contract_migration::ContractKind::DmInbox,
                    instance_id,
                    params_bytes,
                )
                .await;
            }
        }
        _ => {}
    }
    Ok(())
}

async fn process_incoming_entries(
    inbox_contract_id: ContractInstanceId,
    own_sk: ForaSigningKey,
    entries: Vec<DmInboxEntryV1>,
) {
    let self_id = own_sk.key_set_id();
    for entry in entries {
        let entry_id_str = bs58::encode(entry.id).into_string();
        if SEEN_INBOX_IDS.peek().contains(&entry_id_str)
            || IN_FLIGHT_INBOX_IDS.peek().contains(&entry_id_str)
        {
            continue;
        }
        let ephemeral = X25519PublicKey::from(entry.ephemeral_pk);
        let plaintext = match crate::util::ecies::decrypt(
            &own_sk,
            &ephemeral,
            &entry.ciphertext,
            &entry.nonce,
        ) {
            Ok(bytes) => bytes,
            Err(e) => {
                warn!("DM inbox decrypt failed for entry {entry_id_str}: {e}");
                continue;
            }
        };
        let payload: DmInboxPayloadV1 = match fora_core::cbor_de::decode_slice(plaintext.as_slice()) {
            Ok(p) => p,
            Err(e) => {
                warn!("DM inbox payload decode failed: {e}");
                continue;
            }
        };
        let dm_contract_id = ContractInstanceId::new(payload.contract_id);
        let sender_member_id = MemberId::from(&entry.sender_vk);
        // Reject/dismiss any new DM invite from a blocked member so they cannot
        // open new conversations after the previous chat was deleted.
        if is_member_blocked_peek(&sender_member_id.to_string()) {
            SEEN_INBOX_IDS.with_mut(|seen| {
                seen.insert(entry_id_str.clone());
                save_seen_ids(seen);
            });
            schedule_persist_ui_state();
            let entry_id_bytes = entry.id;
            let own_sk_for_dismiss = own_sk.clone();
            crate::util::safe_spawn_local(async move {
                // Never copy untrusted `entry.created_at` into `dismissed_at`:
                // Year-2100 invites would otherwise push `min_dismissed_at` to the
                // ceiling and permanently brick the inbox.
                let dismissed_at =
                    now_ms().clamp(1, fora_core::dm_inbox::MAX_DM_INBOX_TIMESTAMP_MS - 1);
                let dismissal =
                    DmInboxDismissalV1::new(entry_id_bytes, dismissed_at, &own_sk_for_dismiss);
                let delta = DmInboxDeltaV1 {
                    recipient_keys: Some(own_sk_for_dismiss.verifying_key()),
                    entries: Vec::new(),
                    dismissed: vec![dismissal],
                    policy: None,
                };
                let key_opt = DM_INBOXES
                    .peek()
                    .get(&inbox_contract_id)
                    .map(|r| (r.key, r.params.clone()));
                if let Some((contract_key, params)) = key_opt {
                    DM_INBOXES.with_mut(|map| {
                        if let Some(rec) = map.get_mut(&inbox_contract_id) {
                            let _ = rec.state.apply_delta(&params, &delta);
                        }
                    });
                    let bytes = to_cbor_vec(&delta);
                    let _ = send_client_request(ClientRequest::ContractOp(
                        ContractRequest::Update {
                            key: contract_key,
                            data: UpdateData::Delta(bytes.into()),
                        },
                    ))
                    .await;
                }
            });
            continue;
        }
        // Verify that `payload.board_owner` refers to a real non-spectator board
        // on this device owned/joined with `self_id`, falling back to this inbox's
        // verified `board_owner` so a remote sender cannot spoof arbitrary board scopes.
        let (verified_board_owner, dm_profile_seed) = {
            let fallback_owner = DM_INBOXES
                .peek()
                .get(&inbox_contract_id)
                .and_then(|rec| rec.board_owner);
            let boards = BOARDS.peek();
            let resolve_verified = |candidate: KeySetId| {
                boards
                    .map
                    .get(&candidate)
                    .filter(|b| !b.spectator && b.self_sk.key_set_id() == self_id)
                    .map(|b| {
                        let seed = boards
                            .profile_for_board(b)
                            .map(|p| p.signing_key.to_bytes())
                            .unwrap_or_else(|| own_sk.to_bytes());
                        (candidate, seed)
                    })
            };
            let resolved = resolve_verified(payload.board_owner)
                .or_else(|| fallback_owner.and_then(resolve_verified));
            let Some(pair) = resolved else {
                warn!(
                    "Ignoring DM inbox entry {entry_id_str}: board_owner does not match any loaded board for this identity"
                );
                continue;
            };
            pair
        };

        let sender_name = live_nickname_for_member_id_peek(&sender_member_id.to_string())
            .or_else(|| {
                let s = payload.sender_nickname.trim().to_string();
                (!s.is_empty()).then_some(s)
            })
            .unwrap_or_else(|| crate::util::format_short_member_id(&sender_member_id.to_string()));

        // Guard in-flight so concurrent responses do not race; ONLY register peer,
        // mark seen, and dismiss from the inbox AFTER `join_from_link_with_meta_for_seed` succeeds!
        IN_FLIGHT_INBOX_IDS.with_mut(|set| {
            set.insert(entry_id_str.clone());
        });

        let token = payload.token;
        let key_version = payload.key_version;
        let conv_key = payload.key;
        let peer_vk_bytes = entry.sender_id().to_bytes();
        let name_for_toast = sender_name.clone();
        let name_for_peer = sender_name.clone();
        let title_for_delegate = Some(sender_name);
        let entry_id_bytes = entry.id;
        let own_sk_for_dismiss = own_sk.clone();
        crate::util::safe_spawn_local(async move {
            let join_res = dm_contract::join_from_link_with_meta_for_seed(
                dm_contract_id,
                token,
                key_version,
                conv_key,
                peer_vk_bytes,
                title_for_delegate,
                dm_profile_seed,
            )
            .await;
            IN_FLIGHT_INBOX_IDS.with_mut(|set| {
                set.remove(&entry_id_str);
            });
            match join_res {
                Ok(joined_identity) => {
                    register_peer(
                        verified_board_owner,
                        self_id,
                        sender_member_id,
                        dm_contract_id,
                        name_for_peer,
                    );
                    SEEN_INBOX_IDS.with_mut(|seen| {
                        seen.insert(entry_id_str.clone());
                        save_seen_ids(seen);
                    });
                    // Queue the "New DM from …" toast so it fires ONLY after at least
                    // one real visible message arrives from the peer (never on empty chats).
                    let currently_open = *DM_SELECTED.peek() == Some(dm_contract_id);
                    if !currently_open
                        && !is_conversation_muted_peek(dm_contract_id)
                        && !is_conversation_archived_peek(dm_contract_id)
                    {
                        PENDING_DM_INVITE_TOAST
                            .lock()
                            .unwrap_or_else(|e| e.into_inner())
                            .insert(dm_contract_id, name_for_toast.clone());
                    }
                    schedule_persist_ui_state();
                    if dm_delegate::active_identity_for_ops() == Some(joined_identity) {
                        let _ = dm_contract::fetch_conversation(dm_contract_id).await;
                    }
                    dedup_empty_peer_conversations().await;
                    on_conversation_state_updated(dm_contract_id);
                    // Dismiss the consumed entry from our personal inbox contract.
                    // Never copy untrusted `entry.created_at` into `dismissed_at`.
                    let dismissed_at =
                        now_ms().clamp(1, fora_core::dm_inbox::MAX_DM_INBOX_TIMESTAMP_MS - 1);
                    let dismissal =
                        DmInboxDismissalV1::new(entry_id_bytes, dismissed_at, &own_sk_for_dismiss);
                    let delta = DmInboxDeltaV1 {
                        recipient_keys: Some(own_sk_for_dismiss.verifying_key()),
                        entries: Vec::new(),
                        dismissed: vec![dismissal],
                        policy: None,
                    };
                    let key_opt = DM_INBOXES
                        .peek()
                        .get(&inbox_contract_id)
                        .map(|r| (r.key, r.params.clone()));
                    if let Some((contract_key, params)) = key_opt {
                        DM_INBOXES.with_mut(|map| {
                            if let Some(rec) = map.get_mut(&inbox_contract_id) {
                                let _ = rec.state.apply_delta(&params, &delta);
                            }
                        });
                        let bytes = to_cbor_vec(&delta);
                        let _ = send_client_request(ClientRequest::ContractOp(
                            ContractRequest::Update {
                                key: contract_key,
                                data: UpdateData::Delta(bytes.into()),
                            },
                        ))
                        .await;
                    }
                    info!("Auto-joined DM conversation {dm_contract_id} from {name_for_toast}");
                }
                Err(e) => {
                    warn!("Failed to auto-join DM conversation {dm_contract_id} (will retry): {e}");
                }
            }
        });
    }
}

/// Resolve the hybrid verifying key set for any member on the given board
/// (founding owner, transferred owner, inline member, or member shard).
pub fn resolve_member_vk(
    board_data: &crate::board_data::BoardData,
    target: MemberId,
) -> Option<VerifyingKeySet> {
    if MemberId::from(&board_data.owner_vk) == target {
        return board_data.owner_verifying_keys();
    }
    if let Some(vk) = board_data.board_state.ownership.owner_key_of(&target) {
        return Some(vk);
    }
    if let Some(m) = board_data
        .board_state
        .members
        .members
        .iter()
        .find(|m| m.member.id() == target)
    {
        return Some(m.member.member_vk.clone());
    }
    if let Some(entry) =
        crate::components::app::member_contract::find_member_entry(board_data.owner_vk, target)
    {
        return Some(entry.member.member.member_vk.clone());
    }
    None
}

async fn publish_inbox_entry(
    recipient_id: KeySetId,
    entry: DmInboxEntryV1,
) -> Result<(), String> {
    let key = inbox_key(recipient_id);
    let contract_id = *key.id();
    let params = DmInboxParametersV1::new(recipient_id);
    let delta = DmInboxDeltaV1 {
        recipient_keys: None,
        entries: vec![entry],
        dismissed: Vec::new(),
        policy: None,
    };

    let (already_synced, merged_state) = {
        let mut synced = false;
        let mut state_out = DmInboxStateV1::default();
        DM_INBOXES.with_mut(|map| {
            let rec = map.entry(contract_id).or_insert(DmInboxRecord {
                key,
                params: params.clone(),
                state: DmInboxStateV1::default(),
                own_sk: None,
                board_owner: None,
                synced: false,
                last_fetch: now_ms(),
            });
            let _ = rec.state.apply_delta(&params, &delta);
            synced = rec.synced;
            state_out = rec.state.clone();
        });
        (synced, state_out)
    };

    if already_synced {
        let bytes = to_cbor_vec(&delta);
        send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(bytes.into()),
        }))
        .await
        .map_err(|e| format!("update recipient DM inbox: {e}"))
    } else {
        // Additive PUT creates the personal inbox if absent or merges into it if present.
        let container = inbox_contract(recipient_id).await?;
        let state_bytes = to_cbor_vec(&merged_state);
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::new(state_bytes),
            related_contracts: Default::default(),
            subscribe: false,
            blocking_subscribe: false,
        }))
        .await
        .map_err(|e| format!("deliver DM invite to recipient inbox: {e}"))
    }
}

/// Resolve a board member's verifying keys, loading their member shard on
/// demand if not yet cached in memory.
async fn resolve_member_vk_with_load(
    board_owner: KeySetId,
    board_data: &crate::board_data::BoardData,
    target_member_id: MemberId,
) -> Option<VerifyingKeySet> {
    if let Some(vks) = resolve_member_vk(board_data, target_member_id) {
        return Some(vks);
    }
    crate::components::app::member_contract::load_member_shards_for(
        board_owner,
        [target_member_id],
    )
    .await;
    BOARDS
        .peek()
        .map
        .get(&board_owner)
        .and_then(|bd| resolve_member_vk(bd, target_member_id))
}

async fn deliver_dm_invite_to_inbox(
    board_owner: KeySetId,
    board_data: &crate::board_data::BoardData,
    target_vks: &VerifyingKeySet,
    contract_id: ContractInstanceId,
    token: [u8; 32],
    key_version: u32,
    key: [u8; 32],
) -> Result<(), String> {
    let self_member_id = board_data.self_sk.member_id();
    let target_id = identity_key_set_id(target_vks);
    let sender_nickname = board_data
        .display_nickname(self_member_id)
        .unwrap_or_else(|| crate::util::format_short_member_id(&self_member_id.to_string()));
    let contract_bytes: [u8; 32] = contract_id
        .as_bytes()
        .try_into()
        .map_err(|_| "DM contract id is not 32 bytes".to_string())?;

    let payload = DmInboxPayloadV1 {
        contract_id: contract_bytes,
        token,
        key_version,
        key,
        board_owner,
        sender_nickname,
    };
    let payload_bytes = to_cbor_vec(&payload);
    let (ciphertext, nonce, ephemeral_pk) =
        crate::util::ecies::try_encrypt(target_vks, &payload_bytes)?;

    let board_secret: Option<[u8; 32]> = if board_data.is_private() {
        board_data.current_secret().copied().or_else(|| {
            board_data
                .secrets
                .iter()
                .max_by_key(|(version, _)| *version)
                .map(|(_, secret)| *secret)
        })
    } else {
        None
    };
    let created_at = now_ms().clamp(1, fora_core::dm_inbox::MAX_DM_INBOX_TIMESTAMP_MS);
    let entry = DmInboxEntryV1::new_with_board_proof(
        &target_id,
        &board_data.self_sk,
        created_at,
        ephemeral_pk.to_bytes(),
        nonce,
        ciphertext,
        board_secret.as_ref(),
    );

    publish_inbox_entry(target_id, entry).await
}

/// Ensure a 1:1 personal DM contract exists with `target_member_id` on the
/// current board. Always hydrates persisted conversations from the DM delegate
/// first so an existing conversation (even empty) is reused rather than
/// duplicated; creates a new 1:1 `plaza-dm` contract only when none exists.
pub async fn ensure_dm_with_member(
    target_member_id: MemberId,
    target_nickname: String,
) -> Result<ContractInstanceId, String> {
    let (board_owner, board_data) = {
        let owner = CURRENT_BOARD
            .peek()
            .owner_key
            .ok_or_else(|| "No forum selected".to_string())?;
        let boards = BOARDS.peek();
        let data = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not found".to_string())?
            .clone();
        (owner, data)
    };

    let self_id = board_data.self_sk.key_set_id();
    let self_member_id = board_data.self_sk.member_id();
    if target_member_id == self_member_id {
        return Err("You cannot send a DM to yourself.".to_string());
    }

    if is_member_blocked_peek(&target_member_id.to_string()) {
        return Err(
            "You blocked this user. Unblock them from Messages → Blocked list first.".to_string(),
        );
    }

    // Hydrate existing DM conversations from the delegate BEFORE checking reuse
    // so reloading or clicking Send DM from Members/Profile never misses an
    // existing chat and spawns a duplicate.
    let _ = dm_delegate::ensure_identity_and_device().await;
    let _ = dm_contract::load_conversations().await;
    dedup_empty_peer_conversations().await;

    let peer_lock_key = DmPeerStore::peer_key(board_owner, self_id, target_member_id);
    let acquired = ENSURE_DM_IN_FLIGHT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(peer_lock_key.clone());
    if !acquired {
        return Err("Opening conversation…".to_string());
    }
    let _guard = EnsureDmGuard(peer_lock_key);

    if let Some(existing_id) =
        find_existing_conversation_for_peer(board_owner, self_id, target_member_id)
    {
        register_peer(
            board_owner,
            self_id,
            target_member_id,
            existing_id,
            target_nickname,
        );
        return Ok(existing_id);
    }

    let target_vks = resolve_member_vk_with_load(board_owner, &board_data, target_member_id)
        .await
        .ok_or_else(|| "Could not find this member's public key yet. Try again in a moment.".to_string())?;
    let target_id = identity_key_set_id(&target_vks);

    let (contract_id, token, key_version, key) = dm_contract::create_conversation_with_invite(
        target_id.to_bytes(),
        Some(target_nickname.clone()),
    )
    .await?;

    if let Err(err) = deliver_dm_invite_to_inbox(
        board_owner,
        &board_data,
        &target_vks,
        contract_id,
        token,
        key_version,
        key,
    )
    .await
    {
        let _ = dm_contract::remove_conversation(contract_id).await;
        return Err(err);
    }

    register_peer(
        board_owner,
        self_id,
        target_member_id,
        contract_id,
        target_nickname,
    );
    Ok(contract_id)
}

/// Lazily create (or reuse) a 1:1 DM conversation and send its first real message
/// before publishing the invite to the recipient's inbox so the peer never sees
/// an empty conversation or premature notification.
pub async fn send_first_dm_to_member(
    target_member_id: MemberId,
    target_nickname: String,
    text: String,
) -> Result<ContractInstanceId, String> {
    let (board_owner, board_data) = {
        let owner = CURRENT_BOARD
            .peek()
            .owner_key
            .ok_or_else(|| "No forum selected".to_string())?;
        let boards = BOARDS.peek();
        let data = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not found".to_string())?
            .clone();
        (owner, data)
    };

    if board_data.spectator {
        return Err("Join this forum before sending private messages.".to_string());
    }

    let self_id = board_data.self_sk.key_set_id();
    let self_member_id = board_data.self_sk.member_id();
    if target_member_id == self_member_id {
        return Err("You cannot send a DM to yourself.".to_string());
    }
    if is_member_blocked_peek(&target_member_id.to_string()) {
        return Err(
            "You blocked this user. Unblock them from Messages → Blocked list first.".to_string(),
        );
    }

    let _ = dm_delegate::ensure_identity_and_device().await;
    let _ = dm_contract::load_conversations().await;
    dedup_empty_peer_conversations().await;

    let peer_lock_key = DmPeerStore::peer_key(board_owner, self_id, target_member_id);
    let acquired = ENSURE_DM_IN_FLIGHT
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .insert(peer_lock_key.clone());
    if !acquired {
        return Err("Sending message…".to_string());
    }
    let _guard = EnsureDmGuard(peer_lock_key);

    // If a conversation already exists with this peer (even empty), reuse it.
    if let Some(existing_id) =
        find_existing_conversation_for_peer(board_owner, self_id, target_member_id)
    {
        register_peer(
            board_owner,
            self_id,
            target_member_id,
            existing_id,
            target_nickname,
        );
        if is_conversation_archived_peek(existing_id) {
            set_conversation_archived(existing_id, false);
        }
        let cid = send_or_recover_dm_with_reply(existing_id, text, None).await?;
        *DM_DRAFT_TARGET.write() = None;
        *DM_SELECTED.write() = Some(cid);
        mark_conversation_read(cid);
        return Ok(cid);
    }

    let target_vks = resolve_member_vk_with_load(board_owner, &board_data, target_member_id)
        .await
        .ok_or_else(|| "Could not find this member's public key yet. Try again in a moment.".to_string())?;
    let target_id = identity_key_set_id(&target_vks);

    let (contract_id, token, key_version, key) = dm_contract::create_conversation_with_invite(
        target_id.to_bytes(),
        Some(target_nickname.clone()),
    )
    .await?;

    // Send the first message BEFORE delivering the inbox invite so the peer's
    // initial fetch already includes the real message.
    if let Err(err) = dm_contract::send_message_with_reply(contract_id, text, None).await {
        let _ = dm_contract::remove_conversation(contract_id).await;
        return Err(err);
    }

    if let Err(err) = deliver_dm_invite_to_inbox(
        board_owner,
        &board_data,
        &target_vks,
        contract_id,
        token,
        key_version,
        key,
    )
    .await
    {
        let _ = dm_contract::remove_conversation(contract_id).await;
        return Err(err);
    }

    register_peer(
        board_owner,
        self_id,
        target_member_id,
        contract_id,
        target_nickname,
    );
    *DM_DRAFT_TARGET.write() = None;
    *DM_SELECTED.write() = Some(contract_id);
    mark_conversation_read(contract_id);
    Ok(contract_id)
}

/// Look up `(peer_member_id, peer_nickname)` for a DM conversation if known.
pub fn peer_for_conversation(contract_id: ContractInstanceId) -> Option<(MemberId, String)> {
    let cid = contract_id.to_string();
    let mid_str = {
        let store = DM_PEERS.read();
        store
            .by_contract_member
            .get(&cid)
            .cloned()
            .or_else(|| {
                store
                    .by_peer
                    .values()
                    .find(|rec| rec.contract_id == cid)
                    .map(|rec| rec.peer_member_id.clone())
            })
    }?;
    let mid = mid_str.parse::<MemberId>().ok()?;
    let nick = display_name_for_conversation(contract_id)
        .unwrap_or_else(|| crate::util::format_short_member_id(&mid_str));
    Some((mid, nick))
}

/// Send a message on `contract_id` (optionally replying to `reply_to`),
/// automatically recovering if an older conversation missed `accept_invite`.
pub async fn send_or_recover_dm(
    contract_id: ContractInstanceId,
    text: String,
) -> Result<ContractInstanceId, String> {
    send_or_recover_dm_with_reply(contract_id, text, None).await
}

pub async fn send_or_recover_dm_with_reply(
    contract_id: ContractInstanceId,
    text: String,
    reply_to: Option<fora_dm_core::DmMessageId>,
) -> Result<ContractInstanceId, String> {
    if is_conversation_peer_blocked_peek(contract_id) {
        return Err("You blocked this user. Unblock them to send messages.".to_string());
    }
    match dm_contract::send_message_with_reply(contract_id, text.clone(), reply_to).await {
        Ok(()) => {
            mark_conversation_read(contract_id);
            Ok(contract_id)
        }
        Err(err) if err.contains("member not found") => {
            let Some((peer_id, peer_nick)) = peer_for_conversation(contract_id) else {
                return Err(err);
            };
            warn!(
                "DM conversation {contract_id} missing local member; auto-recovering 1:1 chat with {peer_nick}"
            );
            let new_cid = ensure_dm_with_member(peer_id, peer_nick).await?;
            if new_cid == contract_id {
                return Err(err);
            }
            dm_contract::send_message_with_reply(new_cid, text, reply_to).await?;
            mark_conversation_read(new_cid);
            *DM_SELECTED.write() = Some(new_cid);
            Ok(new_cid)
        }
        Err(err) => Err(err),
    }
}

/// Open an existing 1:1 DM conversation with `target_member_id` if one already
/// exists on this board (even empty), or stage a local lazy draft without
/// creating a Freenet contract or notifying the peer until the first message
/// is actually sent.
async fn open_dm_with_member_inner(
    target_member_id: MemberId,
    target_nickname: String,
    navigate: bool,
) -> Result<(), String> {
    let (board_owner, board_data) = {
        let owner = CURRENT_BOARD
            .peek()
            .owner_key
            .ok_or_else(|| "No forum selected".to_string())?;
        let boards = BOARDS.peek();
        let data = boards
            .map
            .get(&owner)
            .ok_or_else(|| "Forum not found".to_string())?
            .clone();
        (owner, data)
    };
    if board_data.spectator {
        return Err(crate::i18n::t("Join this forum before sending private messages."));
    }
    let self_id = board_data.self_sk.key_set_id();
    let self_member_id = board_data.self_sk.member_id();
    if target_member_id == self_member_id {
        return Err(crate::i18n::t("You cannot send a DM to yourself."));
    }
    if is_member_blocked_peek(&target_member_id.to_string()) {
        return Err(crate::i18n::t(
            "You blocked this user. Unblock them from Messages → Blocked list first.",
        ));
    }

    let _ = dm_delegate::ensure_identity_and_device().await;
    let _ = dm_contract::load_conversations().await;
    dedup_empty_peer_conversations().await;

    if let Some(existing_id) =
        find_existing_conversation_for_peer(board_owner, self_id, target_member_id)
    {
        register_peer(
            board_owner,
            self_id,
            target_member_id,
            existing_id,
            target_nickname,
        );
        if is_conversation_archived_peek(existing_id) {
            set_conversation_archived(existing_id, false);
        }
        *DM_DRAFT_TARGET.write() = None;
        *DM_SELECTED.write() = Some(existing_id);
        mark_conversation_read(existing_id);
        if navigate {
            navigate_to_messages_page();
        }
        let _ = dm_contract::fetch_conversation(existing_id).await;
        return Ok(());
    }

    // Warm up the target member's shard in the background if needed, without
    // creating any DM contract or notifying the recipient yet.
    if resolve_member_vk(&board_data, target_member_id).is_none() {
        crate::util::safe_spawn_local(async move {
            crate::components::app::member_contract::load_member_shards_for(
                board_owner,
                [target_member_id],
            )
            .await;
        });
    }

    *DM_SELECTED.write() = None;
    *DM_DRAFT_TARGET.write() = Some(DmDraftTarget {
        board_owner,
        member_id: target_member_id,
        nickname: target_nickname,
    });
    if navigate {
        navigate_to_messages_page();
    }
    Ok(())
}

/// Open the integrated Messages page directly on the 1:1 DM chat (or lazy draft)
/// with `target_member_id`.
pub async fn open_dm_with_member(target_member_id: MemberId, target_nickname: String) {
    if let Err(error) = open_dm_with_member_inner(target_member_id, target_nickname, true).await {
        crate::components::app::toasts::show_error(error);
    }
}

/// Open a 1:1 DM chat (or lazy draft) while already on the Messages page.
pub async fn open_dm_with_member_in_place(
    target_member_id: MemberId,
    target_nickname: String,
) -> Result<(), String> {
    open_dm_with_member_inner(target_member_id, target_nickname, false).await
}

/// Send the same private message individually to each selected member via their
/// own 1:1 personal DM contract.
pub async fn send_dm_to_members(
    targets: Vec<(MemberId, String)>,
    text: String,
) -> (usize, usize) {
    let mut sent = 0usize;
    let mut failed = 0usize;
    for (member_id, nickname) in targets {
        match ensure_dm_with_member(member_id, nickname).await {
            Ok(contract_id) => match send_or_recover_dm(contract_id, text.clone()).await {
                Ok(_) => {
                    sent += 1;
                }
                Err(err) => {
                    warn!("Failed to send DM to {member_id}: {err}");
                    failed += 1;
                }
            },
            Err(err) => {
                warn!("Failed to prepare DM for {member_id}: {err}");
                failed += 1;
            }
        }
    }
    (sent, failed)
}

#[cfg(test)]
mod unscoped_dm_tests {
    use super::should_show_unscoped_conversation;

    #[test]
    fn unscoped_unsynced_or_empty_orphans_are_hidden_unless_selected() {
        // Stale / migrated / broken-code-hash record stuck in Syncing... with no messages
        assert!(!should_show_unscoped_conversation(false, false, false));
        // Unsynced even if cached messages exist
        assert!(!should_show_unscoped_conversation(false, false, true));
        // Synced but completely empty (no messages)
        assert!(!should_show_unscoped_conversation(false, true, false));
        // Active unscoped chat (e.g. joined via /dm/join/ and synced with messages)
        assert!(should_show_unscoped_conversation(false, true, true));
    }

    #[test]
    fn explicitly_selected_unscoped_conversation_stays_visible_while_joining() {
        assert!(should_show_unscoped_conversation(true, false, false));
        assert!(should_show_unscoped_conversation(true, true, false));
        assert!(should_show_unscoped_conversation(true, false, true));
        assert!(should_show_unscoped_conversation(true, true, true));
    }
}
