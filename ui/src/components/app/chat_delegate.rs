use fora_core::sort::CompactSort;
use crate::components::app::{BOARDS, CURRENT_BOARD};
use dioxus::logger::tracing::{error, info, warn};
use dioxus::prelude::*;
use freenet_stdlib::client_api::ClientRequest::DelegateOp;
use freenet_stdlib::client_api::DelegateRequest;
use freenet_stdlib::prelude::{
    CodeHash, Delegate, DelegateContainer, DelegateKey, DelegateWasmAPIVersion, Parameters,
};
use futures::channel::oneshot;
use futures::future::{select, Either};
use fora_core::chat_delegate::{
    ChatDelegateKey, ChatDelegateRequestMsg, ChatDelegateResponseMsg, RequestId,
    SIGNING_KEY_EXPORT_PREFIX,
};
use fora_core::crypto::{ForaSigningKey, KeySetId};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

// Constant for the boards storage key
pub const BOARDS_STORAGE_KEY: &[u8] = b"boards_data";

/// Dedicated signing key vault persisted separately from `boards_data` so raw
/// private signing keys are never written into the main board-state blob.
pub const SIGNING_KEYS_VAULT_STORAGE_KEY: &[u8] = b"signing_keys_vault_v1";

/// Images this device uploaded, kept apart from the board map: the raw blob
/// state can reach 24 MiB and must not delay the board list at startup.
pub const OWNED_IMAGES_STORAGE_KEY: &[u8] = b"owned_images_data";
pub const SECTION_BOARDS_STORAGE_KEY: &[u8] = b"section_boards_data";
pub const SEARCH_INDEX_STORAGE_KEY: &[u8] = b"search_index_data";
pub const PENDING_DELTAS_STORAGE_KEY: &[u8] = b"pending_deltas_v1";

/// Image uploads waiting in the composer, kept apart from the board map for
/// the same reason: the queued file bytes can reach 24 MiB.
pub const PENDING_UPLOADS_STORAGE_KEY: &[u8] = b"pending_uploads_data";

/// DM read watermarks, seen inbox entries, and peer metadata persisted in the
/// delegate so read status survives reloads inside Freenet's sandboxed iframe.
pub const DM_UI_STATE_STORAGE_KEY: &[u8] = b"dm_ui_state_v1";

/// Per-board favorite members persisted in the delegate so favorites survive
/// reloads inside Freenet's sandboxed iframe.
pub const MEMBER_FAVORITES_STORAGE_KEY: &[u8] = b"member_favorites_v1";

/// UI preferences (theme, reading width, page sizes) persisted in the delegate
/// so display settings survive reloads inside Freenet's sandboxed iframe.
pub const UI_PREFS_STORAGE_KEY: &[u8] = b"ui_prefs_v1";

/// Imageboards (Beta) local preferences, owner seeds, Safety Mod identity,
/// favorites, aliases, and filters persisted in the delegate (and synced to Vault).
pub const IB_PREFS_STORAGE_KEY: &[u8] = b"ib_prefs_v1";

/// Personal bookmarks & following fallback persisted in the delegate so even
/// devices without an active Vault keep them across sandbox reloads.
pub const BOOKMARKS_FOLLOWS_STORAGE_KEY: &[u8] = b"bookmarks_follows_v1";

/// Local Time Machine forum snapshots persisted in the delegate (IndexedDB is
/// blocked inside Freenet's opaque-origin sandboxed iframe).
pub const TIME_MACHINE_STORAGE_KEY: &[u8] = b"time_machine_v1";

/// Local Time Machine imageboard snapshots persisted in the delegate.
pub const IB_TIME_MACHINE_STORAGE_KEY: &[u8] = b"ib_time_machine_v1";

/// Personal standalone media share history persisted in the delegate (and synced to Vault).
pub const MEDIA_SHARES_STORAGE_KEY: &[u8] = b"media_shares_v1";

/// Verified Bitcoin mainnet block-hash cache observed via `freenet/freenet-bitcoin`
/// (compact CBOR+LZ4, <= 512 blocks, ~12 KiB) so PoW Signal anti-pre-mining checks
/// survive page reloads across a full 72-hour epoch.
pub const BTC_TIP_CACHE_STORAGE_KEY: &[u8] = b"btc_tip_cache_v1";

/// Set by the test reset page. The deployed shell runs the app in a sandboxed
/// frame with no same-origin storage, so a delegate key is the only place the
/// test can persist this choice across the reload.
pub const SKIP_LEGACY_STORAGE_KEY: &[u8] = b"skip_legacy_migration";

static SKIP_LEGACY: AtomicBool = AtomicBool::new(false);
static SKIP_LEGACY_LOADED: AtomicBool = AtomicBool::new(false);

pub fn skip_legacy_cached() -> bool {
    SKIP_LEGACY.load(Ordering::SeqCst)
}

pub fn is_skip_legacy_loaded() -> bool {
    SKIP_LEGACY_LOADED.load(Ordering::SeqCst)
}

pub(crate) fn set_skip_legacy_cached(value: bool) {
    SKIP_LEGACY.store(value, Ordering::SeqCst);
    SKIP_LEGACY_LOADED.store(true, Ordering::SeqCst);
}

// Cipher material for `DelegateRequest::RegisterDelegate`. freenet-stdlib 0.12
// dropped the `DEFAULT_CIPHER`/`DEFAULT_NONCE` associated constants, but the
// values are wire-visible: the node derives the storage key for the delegate's
// secret store from them. They must stay identical to what previous builds sent
// or every existing delegate secret becomes unreadable.
const DEFAULT_CIPHER: [u8; 32] = [
    0, 24, 22, 150, 112, 207, 24, 65, 182, 161, 169, 227, 66, 182, 237, 215, 206, 164, 58, 161, 64,
    108, 157, 195, 0, 0, 0, 0, 0, 0, 0, 0,
];
const DEFAULT_NONCE: [u8; 24] = [
    57, 18, 79, 116, 63, 134, 93, 39, 208, 161, 156, 229, 222, 247, 111, 79, 210, 126, 127, 55,
    224, 150, 139, 80,
];

// =============================================================================
// LEGACY DELEGATE MIGRATION
// When the delegate WASM changes (dependency updates, code changes), the delegate
// key changes and old secrets become inaccessible. This migration code attempts
// to load board data from known previous delegate keys and migrate it to the
// current delegate.
// TODO: Remove entries older than 3 months once users have migrated.
// =============================================================================

// Previous delegate keys for migration, generated from `legacy_delegates.toml`
// by `ui/build.rs`. Each entry is (delegate_key, code_hash). Add entries with
// `cargo make add-migration`, never by hand.
include!(concat!(env!("OUT_DIR"), "/legacy_delegates.rs"));

/// Check if a delegate key matches a generation older than the one in this build.
/// The registry also keeps the current baseline so the next re-key can prove
/// the outgoing hash was recorded. That baseline is not a legacy delegate.
pub fn is_legacy_delegate_key(key_bytes: &[u8]) -> bool {
    if chat_delegate_key().bytes() == key_bytes {
        return false;
    }
    LEGACY_DELEGATES
        .iter()
        .any(|(dk, _)| dk.as_slice() == key_bytes)
}

/// Check if an error message references a delegate generation older than this build.
/// Also wakes any pending legacy migration waiter targeting the named delegate so
/// migration moves on immediately instead of waiting for a timeout.
pub fn is_legacy_delegate_error(error_msg: &str) -> bool {
    let current = bs58::encode(chat_delegate_key().bytes()).into_string();
    let matched_keys: Vec<[u8; 32]> = LEGACY_DELEGATES
        .iter()
        .filter_map(|(dk, _)| {
            let encoded = bs58::encode(dk).into_string();
            (encoded != current && error_msg.contains(&encoded)).then_some(*dk)
        })
        .collect();
    if matched_keys.is_empty() {
        return false;
    }
    fail_pending_legacy_waiters(&matched_keys, "legacy delegate not found");
    true
}

// Prefixes for different pending request types (disjoint per operation so
// overlapping Get/Store/Delete calls for the same storage key never collide).
const GET_PREFIX: &[u8] = b"__get:";
const STORE_PREFIX: &[u8] = b"__store:";
const DELETE_PREFIX: &[u8] = b"__delete:";
const LIST_REQUEST_KEY: &[u8] = b"__list_request__";
const EXPORT_ALL_REQUEST_KEY: &[u8] = b"__export_all_request__";
const SIGNING_KEY_PREFIX: &[u8] = b"__signing_key:";
const PUBLIC_KEY_PREFIX: &[u8] = b"__public_key:";
const SIGN_PREFIX: &[u8] = b"__sign:";

static CHAT_DELEGATE_KEY: std::sync::LazyLock<DelegateKey> = std::sync::LazyLock::new(|| {
    crate::constants::delegate_key_for(
        crate::constants::WasmAsset::ChatDelegate,
        Parameters::from(Vec::<u8>::new()),
    )
});

pub(crate) fn chat_delegate_key() -> DelegateKey {
    CHAT_DELEGATE_KEY.clone()
}

/// Atomic counter for generating unique request IDs
static REQUEST_ID_COUNTER: AtomicU64 = AtomicU64::new(1);

/// Generate a unique request ID for signing requests
pub fn generate_request_id() -> RequestId {
    REQUEST_ID_COUNTER.fetch_add(1, Ordering::Relaxed)
}

type PendingDelegateWaiter = (
    u64,
    oneshot::Sender<Result<ChatDelegateResponseMsg, String>>,
);
type PendingDelegateWaiterMap = HashMap<Vec<u8>, std::collections::VecDeque<PendingDelegateWaiter>>;
type PendingLegacyDelegateWaiterMap =
    HashMap<([u8; 32], Vec<u8>), std::collections::VecDeque<PendingDelegateWaiter>>;

/// Registry for pending delegate requests.
/// Uses a FIFO queue per (operation, key) tagged with a unique waiter ID so
/// concurrent requests never overwrite or cancel each other on timeout/error.
static PENDING_REQUESTS: std::sync::LazyLock<Mutex<PendingDelegateWaiterMap>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// Registry for pending legacy delegate migration requests, isolated from
/// current-delegate `PENDING_REQUESTS` and keyed by `(delegate_key, op_key)` so
/// responses from an older delegate generation never collide with current ops.
static PENDING_LEGACY_REQUESTS: std::sync::LazyLock<Mutex<PendingLegacyDelegateWaiterMap>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// Tracks `(board_key -> verifying_key)` pairs already mirrored into the current
/// `fora-delegate`'s `signing_key:*` store so repeated saves do not spam IPC,
/// while profile switches or new boards/profiles are immediately mirrored.
static MIRRORED_SIGNING_KEYS: std::sync::LazyLock<Mutex<HashMap<[u8; 32], [u8; 32]>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// Holds a decoded, scrubbed `Boards` snapshot when `BOARDS_STORAGE_KEY` arrives
/// before `SIGNING_KEYS_VAULT_STORAGE_KEY` on startup. Never applied to active
/// `BOARDS` until the vault arrives and hydrates every key.
static PENDING_SCRUBBED_BOARDS: std::sync::LazyLock<
    Mutex<Option<(crate::board_data::Boards, bool)>>,
> = std::sync::LazyLock::new(|| Mutex::new(None));

pub(crate) fn stash_pending_scrubbed_boards(
    boards: crate::board_data::Boards,
    is_legacy_delegate: bool,
) {
    if let Ok(mut guard) = PENDING_SCRUBBED_BOARDS.lock() {
        *guard = Some((boards, is_legacy_delegate));
    }
}

pub(crate) fn take_pending_scrubbed_boards() -> Option<(crate::board_data::Boards, bool)> {
    PENDING_SCRUBBED_BOARDS
        .lock()
        .ok()
        .and_then(|mut guard| guard.take())
}

pub(crate) fn has_pending_scrubbed_boards() -> bool {
    PENDING_SCRUBBED_BOARDS
        .lock()
        .ok()
        .is_some_and(|guard| guard.is_some())
}

pub(crate) fn clear_pending_scrubbed_boards() {
    if let Ok(mut guard) = PENDING_SCRUBBED_BOARDS.lock() {
        *guard = None;
    }
}

fn prefixed_key(prefix: &[u8], suffix: &[u8]) -> Vec<u8> {
    let mut key = Vec::with_capacity(prefix.len() + suffix.len());
    key.extend_from_slice(prefix);
    key.extend_from_slice(suffix);
    key
}

fn response_tracking_key(response: &ChatDelegateResponseMsg) -> Vec<u8> {
    match response {
        ChatDelegateResponseMsg::GetResponse { key, .. } => {
            prefixed_key(GET_PREFIX, key.as_bytes())
        }
        ChatDelegateResponseMsg::StoreResponse { key, .. } => {
            prefixed_key(STORE_PREFIX, key.as_bytes())
        }
        ChatDelegateResponseMsg::DeleteResponse { key, .. } => {
            prefixed_key(DELETE_PREFIX, key.as_bytes())
        }
        ChatDelegateResponseMsg::ListResponse { .. } => LIST_REQUEST_KEY.to_vec(),
        ChatDelegateResponseMsg::ExportAllResponse { .. } => EXPORT_ALL_REQUEST_KEY.to_vec(),
        ChatDelegateResponseMsg::StoreSigningKeyResponse { board_key, .. } => {
            prefixed_key(SIGNING_KEY_PREFIX, board_key)
        }
        ChatDelegateResponseMsg::GetPublicKeyResponse { board_key, .. } => {
            prefixed_key(PUBLIC_KEY_PREFIX, board_key)
        }
        ChatDelegateResponseMsg::SignResponse {
            board_key,
            request_id,
            ..
        } => {
            let mut key = prefixed_key(SIGN_PREFIX, board_key);
            key.extend_from_slice(&request_id.to_le_bytes());
            key
        }
    }
}

/// Complete a pending delegate request matching `response` (operation + key).
/// Called by the response handler when a delegate response is received.
pub fn complete_pending_response(response: ChatDelegateResponseMsg) -> bool {
    match &response {
        ChatDelegateResponseMsg::StoreResponse { result: Err(e), .. }
        | ChatDelegateResponseMsg::DeleteResponse { result: Err(e), .. }
        | ChatDelegateResponseMsg::StoreSigningKeyResponse { result: Err(e), .. } => {
            crate::components::app::report_if_kek_degraded(e);
        }
        _ => {}
    }
    let key_bytes = response_tracking_key(&response);
    complete_pending_request_bytes(&key_bytes, response)
}

/// Complete a pending legacy-delegate migration request matching `(delegate_key, response)`.
pub fn complete_legacy_pending_response(
    delegate_key_bytes: &[u8],
    mut response: ChatDelegateResponseMsg,
) -> bool {
    let Ok(target_key) = <[u8; 32]>::try_from(delegate_key_bytes) else {
        return false;
    };
    let op_key = response_tracking_key(&response);
    let map_key = (target_key, op_key);
    loop {
        let sender = {
            let Ok(mut pending) = PENDING_LEGACY_REQUESTS.lock() else {
                return false;
            };
            let popped = pending
                .get_mut(&map_key)
                .and_then(|queue| queue.pop_front())
                .map(|(_, sender)| sender);
            if pending
                .get(&map_key)
                .is_some_and(|queue| queue.is_empty())
            {
                pending.remove(&map_key);
            }
            popped
        };
        let Some(sender) = sender else {
            return false;
        };
        match sender.send(Ok(response)) {
            Ok(()) => return true,
            Err(Ok(unsent)) => response = unsent,
            Err(Err(_)) => return false,
        }
    }
}

fn remove_pending_legacy_waiter(target_key: [u8; 32], op_key: &[u8], waiter_id: u64) {
    if let Ok(mut pending) = PENDING_LEGACY_REQUESTS.lock() {
        let map_key = (target_key, op_key.to_vec());
        if let Some(queue) = pending.get_mut(&map_key) {
            queue.retain(|(id, _)| *id != waiter_id);
            if queue.is_empty() {
                pending.remove(&map_key);
            }
        }
    }
}

fn fail_pending_legacy_waiters(matched_keys: &[[u8; 32]], reason: &str) {
    if let Ok(mut pending) = PENDING_LEGACY_REQUESTS.lock() {
        let keys_to_remove: Vec<([u8; 32], Vec<u8>)> = pending
            .keys()
            .filter(|(target_key, _)| matched_keys.contains(target_key))
            .cloned()
            .collect();
        for key in keys_to_remove {
            if let Some(queue) = pending.remove(&key) {
                for (_, sender) in queue {
                    let _ = sender.send(Err(reason.to_string()));
                }
            }
        }
    }
}

/// Mirror every board's `self_sk` and every stored `IdentityProfile`'s
/// `signing_key` into `fora-delegate`'s `signing_key:*` store so private keys
/// stay backed inside the delegate across saves, loads, and migrations.
///
/// Boards take precedence over profiles for any shared `BoardKey`, and
/// already-mirrored `(board_key, verifying_key)` pairs are skipped so repeated
/// saves do not issue redundant delegate round-trips.
pub(crate) fn spawn_mirror_signing_keys(boards: &crate::board_data::Boards) {
    let mut board_entries: Vec<(KeySetId, [u8; 32], ForaSigningKey, bool)> =
        Vec::with_capacity(boards.map.len());
    let mut claimed_keys: HashSet<[u8; 32]> = HashSet::with_capacity(boards.map.len());

    for (owner_vk, board_data) in &boards.map {
        if crate::board_data::Boards::is_scrubbed_key(&board_data.self_sk) {
            continue;
        }
        let delegate_board_key = board_data.board_key();
        claimed_keys.insert(delegate_board_key);
        board_entries.push((
            *owner_vk,
            delegate_board_key,
            board_data.self_sk.clone(),
            board_data.key_migrated_to_delegate,
        ));
    }

    let mut profile_entries: Vec<([u8; 32], ForaSigningKey)> = Vec::new();
    for profile in &boards.profiles {
        if crate::board_data::Boards::is_scrubbed_key(&profile.signing_key) {
            continue;
        }
        let profile_key = profile.signing_key.key_set_id().to_bytes();
        if !claimed_keys.contains(&profile_key) {
            claimed_keys.insert(profile_key);
            profile_entries.push((profile_key, profile.signing_key.clone()));
        }
    }

    let already_mirrored: HashMap<[u8; 32], [u8; 32]> = MIRRORED_SIGNING_KEYS
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();

    for (board_owner_vk, delegate_board_key, signing_key, key_migrated_flag) in board_entries {
        let vk_bytes = signing_key.key_set_id().to_bytes();
        if already_mirrored.get(&delegate_board_key) == Some(&vk_bytes) && key_migrated_flag {
            continue;
        }
        wasm_bindgen_futures::spawn_local(async move {
            let migrated =
                crate::signing::migrate_signing_key(delegate_board_key, &signing_key).await;
            if migrated {
                if let Ok(mut guard) = MIRRORED_SIGNING_KEYS.lock() {
                    guard.insert(delegate_board_key, vk_bytes);
                }
                crate::util::defer(move || {
                    BOARDS.with_mut(|boards| {
                        if let Some(board_data) = boards.map.get_mut(&board_owner_vk) {
                            board_data.key_migrated_to_delegate = true;
                        }
                    });
                });
            }
        });
    }

    for (profile_key, signing_key) in profile_entries {
        if already_mirrored.get(&profile_key) == Some(&profile_key) {
            continue;
        }
        wasm_bindgen_futures::spawn_local(async move {
            let migrated = crate::signing::migrate_signing_key(profile_key, &signing_key).await;
            if migrated {
                if let Ok(mut guard) = MIRRORED_SIGNING_KEYS.lock() {
                    guard.insert(profile_key, profile_key);
                }
            }
        });
    }
}

/// Fail every in-flight chat delegate waiter immediately (e.g. on WebSocket
/// disconnect) so callers do not stall until their 30s timeout expires.
pub fn fail_all_pending(reason: &str) {
    let mut failed = 0usize;
    if let Ok(mut pending) = PENDING_REQUESTS.lock() {
        for (_, queue) in pending.drain() {
            for (_, sender) in queue {
                let _ = sender.send(Err(reason.to_string()));
                failed += 1;
            }
        }
    }
    if let Ok(mut pending) = PENDING_LEGACY_REQUESTS.lock() {
        for (_, queue) in pending.drain() {
            for (_, sender) in queue {
                let _ = sender.send(Err(reason.to_string()));
                failed += 1;
            }
        }
    }
    if failed > 0 {
        warn!("Failed {failed} pending chat delegate request(s): {reason}");
    }
}

/// Remove a specific waiter from `PENDING_REQUESTS` (on send failure or timeout).
fn remove_pending_waiter(key_bytes: &[u8], waiter_id: u64) {
    if let Ok(mut pending) = PENDING_REQUESTS.lock() {
        if let Some(queue) = pending.get_mut(key_bytes) {
            queue.retain(|(id, _)| *id != waiter_id);
            if queue.is_empty() {
                pending.remove(key_bytes);
            }
        }
    }
}

/// Internal function to complete the oldest live pending request for `key_bytes`.
fn complete_pending_request_bytes(
    key_bytes: &[u8],
    mut response: ChatDelegateResponseMsg,
) -> bool {
    loop {
        let sender = {
            let Ok(mut pending) = PENDING_REQUESTS.lock() else {
                return false;
            };
            let popped = pending
                .get_mut(key_bytes)
                .and_then(|queue| queue.pop_front())
                .map(|(_, sender)| sender);
            if pending
                .get(key_bytes)
                .is_some_and(|queue| queue.is_empty())
            {
                pending.remove(key_bytes);
            }
            popped
        };
        let Some(sender) = sender else {
            return false;
        };
        match sender.send(Ok(response)) {
            Ok(()) => {
                info!(
                    "Completed pending request for key: {:?}",
                    String::from_utf8_lossy(key_bytes)
                );
                return true;
            }
            Err(Ok(unsent)) => {
                // Waiter timed out and dropped its receiver; try next waiter in queue.
                response = unsent;
            }
            Err(Err(_)) => return false,
        }
    }
}

pub async fn set_up_chat_delegate() -> Result<(), String> {
    let delegate = create_chat_delegate_container().await?;

    info!("Registering chat delegate");
    let api_result = crate::components::app::send_client_request(DelegateOp(
        DelegateRequest::RegisterDelegate {
            delegate,
            cipher: DEFAULT_CIPHER,
            nonce: DEFAULT_NONCE,
        },
    ))
    .await;

    match api_result {
        Ok(_) => {
            info!("Chat delegate registered successfully");
            // NOTE: We don't await load_boards_from_delegate() here because it would
            // deadlock - it waits for a response that comes through the same message
            // loop that called us. Instead, we fire off the request and let the
            // response be handled by the response_handler through the message loop.
            //
            // On WebSocket reconnect, BOARDS_LOADED is already true and
            // `BoardSynchronizer::process_boards()` handles re-subscribing all
            // Disconnected boards; skipping `fire_load_boards_request()` prevents a
            // duplicate PUT storm across every board.
            let boards_already_loaded = *crate::components::app::BOARDS_LOADED.peek();
            if !boards_already_loaded {
                // Request the signing key vault first so it arrives before (or alongside)
                // `boards_data` and can hydrate scrubbed keys immediately.
                fire_load_signing_key_vault_request().await;
                fire_load_boards_request().await;
                // Read the test opt-out before any legacy request. The response
                // handler stores it in `SKIP_LEGACY`; the migration below runs
                // after a short delay so this message loop stays free to deliver
                // that response.
                fire_skip_legacy_request().await;

                // Also try to migrate from any older delegate generation (fire and forget)
                wasm_bindgen_futures::spawn_local(async {
                    futures_timer::Delay::new(std::time::Duration::from_millis(2000)).await;
                    fire_legacy_migration_request().await;
                });

                // The first load request can race the delegate channel setup and
                // its response is dropped. Retry once if BOARDS_LOADED is still false.
                crate::util::safe_spawn_local(async {
                    for _ in 0..8 {
                        if *crate::components::app::BOARDS_LOADED.peek() {
                            return;
                        }
                        futures_timer::Delay::new(std::time::Duration::from_millis(250)).await;
                    }
                    if !*crate::components::app::BOARDS_LOADED.peek() {
                        info!("Boards load did not arrive, reading the store directly");
                        match load_boards_direct().await {
                            Ok(_) => {}
                            Err(error) => warn!("Direct board load failed: {error}"),
                        }
                    }
                });
            }

            if !*crate::util::hd_wallet::HD_STORE_LOADED.peek() {
                fire_load_master_seed_request().await;
            }
            if !crate::components::app::dm_inbox_contract::is_ui_state_loaded() {
                fire_load_dm_ui_state_request().await;
            }
            if !crate::components::members::is_favorites_loaded() {
                fire_load_member_favorites_request().await;
            }
            if !crate::components::app::is_ui_prefs_loaded() {
                fire_load_ui_prefs_request().await;
            }
            if !crate::components::app::imageboard_contract::is_ib_prefs_loaded() {
                fire_load_ib_prefs_request().await;
            }
            if !crate::components::bookmarks_modal::is_bookmarks_follows_loaded() {
                fire_load_bookmarks_follows_request().await;
            }
            if !crate::components::app::time_machine::is_time_machine_loaded() {
                fire_load_time_machine_request().await;
            }
            if !crate::components::app::ib_time_machine::is_ib_time_machine_loaded() {
                fire_load_ib_time_machine_request().await;
            }
            if !crate::util::media_share::is_media_shares_loaded() {
                fire_load_media_shares_request().await;
            }

            // Retry auxiliary delegate reads (including HD master seed) if the
            // initial Get raced registration, then release UI startup gates.
            crate::util::safe_spawn_local(async {
                futures_timer::Delay::new(std::time::Duration::from_millis(2000)).await;
                if !*crate::util::hd_wallet::HD_STORE_LOADED.peek() {
                    fire_load_master_seed_request().await;
                }
                if !crate::components::app::dm_inbox_contract::is_ui_state_loaded() {
                    fire_load_dm_ui_state_request().await;
                }
                if !crate::components::members::is_favorites_loaded() {
                    fire_load_member_favorites_request().await;
                }
                if !crate::components::app::is_ui_prefs_loaded() {
                    fire_load_ui_prefs_request().await;
                }
                if !crate::components::app::imageboard_contract::is_ib_prefs_loaded() {
                    fire_load_ib_prefs_request().await;
                }
                if !crate::components::bookmarks_modal::is_bookmarks_follows_loaded() {
                    fire_load_bookmarks_follows_request().await;
                }
                if !crate::components::app::time_machine::is_time_machine_loaded() {
                    fire_load_time_machine_request().await;
                }
                if !crate::components::app::ib_time_machine::is_ib_time_machine_loaded() {
                    fire_load_ib_time_machine_request().await;
                }
                if !crate::util::media_share::is_media_shares_loaded() {
                    fire_load_media_shares_request().await;
                }
                futures_timer::Delay::new(std::time::Duration::from_millis(3000)).await;
                if !*crate::util::hd_wallet::HD_STORE_LOADED.peek() {
                    fire_load_master_seed_request().await;
                }
                if !crate::components::app::dm_inbox_contract::is_ui_state_loaded() {
                    crate::components::app::dm_inbox_contract::apply_persisted_ui_state(None);
                }
                if !crate::components::members::is_favorites_loaded() {
                    crate::components::members::apply_persisted_favorites(None);
                }
                if !crate::components::app::is_ui_prefs_loaded() {
                    crate::components::app::apply_persisted_ui_prefs(None);
                }
                if !crate::components::app::imageboard_contract::is_ib_prefs_loaded() {
                    crate::components::app::imageboard_contract::apply_persisted_ib_prefs(None);
                }
                if !crate::components::bookmarks_modal::is_bookmarks_follows_loaded() {
                    crate::components::bookmarks_modal::apply_persisted_bookmarks_follows(None);
                }
                if !crate::components::app::time_machine::is_time_machine_loaded() {
                    crate::components::app::time_machine::apply_persisted_time_machine(None);
                }
                if !crate::components::app::ib_time_machine::is_ib_time_machine_loaded() {
                    crate::components::app::ib_time_machine::apply_persisted_ib_time_machine(None);
                }
                if !crate::util::media_share::is_media_shares_loaded() {
                    crate::util::media_share::apply_persisted_media_shares(None);
                }
                // Give the second HD master seed retry a final grace window,
                // then release the HD_STORE_LOADED gate so startup never hangs.
                if !*crate::util::hd_wallet::HD_STORE_LOADED.peek() {
                    futures_timer::Delay::new(std::time::Duration::from_millis(3000)).await;
                    if !*crate::util::hd_wallet::HD_STORE_LOADED.peek() {
                        warn!("HD master seed load timed out; releasing HD_STORE_LOADED gate");
                        crate::util::hd_wallet::apply_loaded_hd_store(None);
                    }
                }
            });

            Ok(())
        }
        Err(e) => Err(format!("Failed to register chat delegate: {}", e)),
    }
}

/// Fire a delegate request to a specific delegate key without waiting for the
/// response. Returns whether the request reached the node.
async fn fire_delegate_request_to(
    delegate_key: DelegateKey,
    request: ChatDelegateRequestMsg,
) -> bool {
    let mut payload = Vec::new();
    if let Err(e) = ciborium::ser::into_writer(&request, &mut payload) {
        error!("Failed to serialize delegate request: {}", e);
        return false;
    }

    let app_msg = freenet_stdlib::prelude::ApplicationMessage::new(payload);

    let delegate_request = DelegateOp(DelegateRequest::ApplicationMessages {
        key: delegate_key,
        params: Parameters::from(Vec::<u8>::new()),
        inbound: vec![freenet_stdlib::prelude::InboundDelegateMsg::ApplicationMessage(app_msg)],
    });

    let api_result = crate::components::app::send_client_request(delegate_request).await;

    if let Err(e) = api_result {
        error!("Failed to send delegate request: {}", e);
        false
    } else {
        true
    }
}

/// Fire a delegate request without waiting for the response. The response is
/// handled by the response_handler through the message loop, so this is safe
/// to call from inside it. Returns whether the request reached the node.
async fn fire_delegate_request(request: ChatDelegateRequestMsg) -> bool {
    let ok = fire_delegate_request_to(chat_delegate_key(), request).await;
    if ok {
        info!("Delegate request sent, response will be handled by message loop");
    }
    ok
}

/// Fire a request to load the dedicated signing key vault from delegate storage
/// without waiting for response.
pub(crate) async fn fire_load_signing_key_vault_request() {
    info!("Firing request to load signing key vault from delegate storage");
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(SIGNING_KEYS_VAULT_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Fire a request to load the HD Master Seed store from delegate storage.
pub(crate) async fn fire_load_master_seed_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(crate::util::hd_wallet::MASTER_SEED_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Persist the device's HD Master Seed store into the chat delegate
/// (unconditional overwrite — used by explicit 24-word restore and after
/// non-clobber verification).
pub async fn store_master_seed_to_delegate(
    store: &crate::util::hd_wallet::MasterSeedStoreV1,
) -> Result<(), String> {
    let bytes = store.encode()?;
    match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(crate::util::hd_wallet::MASTER_SEED_STORAGE_KEY.to_vec()),
        value: bytes,
    })
    .await?
    {
        ChatDelegateResponseMsg::StoreResponse { result: Ok(()), .. } => Ok(()),
        ChatDelegateResponseMsg::StoreResponse {
            result: Err(err), ..
        } => Err(err),
        other => Err(format!("Unexpected response storing HD master seed: {other:?}")),
    }
}

/// Safely persist an HD Master Seed store without ever clobbering a different
/// `hd_master_seed_v1` already stored in `fora-delegate`.
///
/// - If the delegate holds a different valid seed, returns `Ok(Some(existing))`
///   without writing so the caller can hydrate `HD_STORE` from it.
/// - If the delegate holds the same seed, merges monotonic counters/timestamps
///   and writes the updated metadata, returning `Ok(None)`.
/// - If the delegate has no valid seed, writes `store` and returns `Ok(None)`.
pub async fn store_master_seed_if_absent_to_delegate(
    store: &crate::util::hd_wallet::MasterSeedStoreV1,
) -> Result<Option<crate::util::hd_wallet::MasterSeedStoreV1>, String> {
    let to_write = match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(crate::util::hd_wallet::MASTER_SEED_STORAGE_KEY.to_vec()),
    })
    .await?
    {
        ChatDelegateResponseMsg::GetResponse {
            value: Some(bytes), ..
        } => {
            if let Some(existing) = crate::util::hd_wallet::MasterSeedStoreV1::decode(&bytes) {
                if existing.master_seed != store.master_seed {
                    warn!(
                        "Delegate already holds a different hd_master_seed_v1; refusing to clobber"
                    );
                    return Ok(Some(existing));
                }
                let mut merged = store.clone();
                merged.next_profile_index =
                    merged.next_profile_index.max(existing.next_profile_index);
                merged.next_board_owner_index = merged
                    .next_board_owner_index
                    .max(existing.next_board_owner_index);
                merged.last_vault_revision =
                    merged.last_vault_revision.max(existing.last_vault_revision);
                merged.backup_confirmed_at =
                    merged.backup_confirmed_at.or(existing.backup_confirmed_at);
                merged.backup_nudge_dismissed_at = merged
                    .backup_nudge_dismissed_at
                    .or(existing.backup_nudge_dismissed_at);
                merged
            } else {
                store.clone()
            }
        }
        ChatDelegateResponseMsg::GetResponse { value: None, .. } => store.clone(),
        other => {
            return Err(format!(
                "Unexpected response checking HD master seed before store: {other:?}"
            ));
        }
    };
    store_master_seed_to_delegate(&to_write).await?;
    Ok(None)
}

/// Fire a request to load boards from delegate storage without waiting for response.
async fn fire_load_boards_request() {
    info!("Firing request to load boards from delegate storage");
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Fetch `SIGNING_KEYS_VAULT_STORAGE_KEY` from the active delegate and merge it
/// into the in-memory vault cache. Returns `Ok(true)` if the delegate held a
/// non-empty vault, `Ok(false)` if missing/empty, or `Err` on transport failure.
pub(crate) async fn fetch_and_cache_key_vault() -> Result<bool, String> {
    match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(SIGNING_KEYS_VAULT_STORAGE_KEY.to_vec()),
    })
    .await?
    {
        ChatDelegateResponseMsg::GetResponse { value, .. } => Ok(
            crate::board_data::Boards::merge_loaded_key_vault_bytes(value.as_deref()),
        ),
        other => Err(format!(
            "Unexpected response reading signing key vault: {other:?}"
        )),
    }
}

/// Persist `boards`' real signing keys into `SIGNING_KEYS_VAULT_STORAGE_KEY`
/// (merged additively with the live delegate vault so no key is ever dropped).
/// Returns `true` ONLY when the delegate's live vault is confirmed to hold all
/// merged keys AND `boards` holds no scrubbed sentinel keys — signaling it is
/// safe to scrub `boards_data`.
async fn store_signing_key_vault(boards: &crate::board_data::Boards) -> bool {
    if boards.has_any_scrubbed_keys() {
        warn!("Refusing to scrub boards_data: boards still contain scrubbed sentinel keys");
        return false;
    }
    // Always probe the live delegate vault before deciding whether a write can
    // be skipped: another tab (or a local reset) may have modified or cleared
    // `signing_keys_vault_v1` while this tab's in-memory cache stayed warm.
    let remote_bytes = match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(SIGNING_KEYS_VAULT_STORAGE_KEY.to_vec()),
    })
    .await
    {
        Ok(ChatDelegateResponseMsg::GetResponse { value, .. }) => {
            crate::board_data::Boards::merge_loaded_key_vault_bytes(value.as_deref());
            value
        }
        Ok(other) => {
            warn!("Unexpected response pre-loading signing key vault before save: {other:?}");
            None
        }
        Err(error) => {
            warn!("Could not pre-load signing key vault before save: {error}");
            None
        }
    };
    let (vault_bytes, merged_vault) = match boards.prepare_key_vault_for_save() {
        Ok(pair) => pair,
        Err(error) => {
            warn!("Failed to encode signing key vault (leaving boards_data un-scrubbed): {error}");
            return false;
        }
    };
    if merged_vault.is_empty()
        || crate::board_data::Boards::remote_key_vault_matches(
            remote_bytes.as_deref(),
            &merged_vault,
        )
    {
        return true;
    }
    match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(SIGNING_KEYS_VAULT_STORAGE_KEY.to_vec()),
        value: vault_bytes,
    })
    .await
    {
        Ok(ChatDelegateResponseMsg::StoreResponse { result: Ok(()), .. }) => {
            crate::board_data::Boards::commit_saved_key_vault(merged_vault);
            true
        }
        Ok(ChatDelegateResponseMsg::StoreResponse {
            result: Err(error), ..
        }) => {
            warn!("Failed to store signing key vault (leaving boards_data un-scrubbed): {error}");
            false
        }
        Ok(other) => {
            warn!("Unexpected StoreResponse for signing key vault (leaving boards_data un-scrubbed): {other:?}");
            false
        }
        Err(error) => {
            warn!("Failed to store signing key vault (leaving boards_data un-scrubbed): {error}");
            false
        }
    }
}

/// Background upgrade helper for old un-scrubbed `boards_data` blobs: extracts
/// and persists `SIGNING_KEYS_VAULT_STORAGE_KEY` so subsequent saves can scrub
/// `boards_data` safely.
pub(crate) fn spawn_upgrade_key_vault_from_boards(boards: &crate::board_data::Boards) {
    if boards.has_any_scrubbed_keys() || (boards.map.is_empty() && boards.profiles.is_empty()) {
        return;
    }
    let boards_clone = boards.clone();
    wasm_bindgen_futures::spawn_local(async move {
        if LOCAL_RESET.load(Ordering::SeqCst) {
            return;
        }
        if store_signing_key_vault(&boards_clone).await {
            info!("Upgraded signing key vault in delegate from legacy un-scrubbed boards_data");
        }
    });
}

async fn fire_skip_legacy_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(SKIP_LEGACY_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load the image index after the board list is already on screen.
pub(crate) async fn fire_load_owned_images_request() {
    info!("Firing request to load owned images from delegate storage");
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(OWNED_IMAGES_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load the composer queues after the board list is already on screen.
pub(crate) async fn fire_load_pending_uploads_request() {
    info!("Firing request to load pending uploads from delegate storage");
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(PENDING_UPLOADS_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load persisted DM read watermarks / seen inbox ids / peer names from delegate.
pub(crate) async fn fire_load_dm_ui_state_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(DM_UI_STATE_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load persisted favorite members from delegate.
pub(crate) async fn fire_load_member_favorites_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(MEMBER_FAVORITES_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load persisted UI preferences (theme, reading width, page sizes) from delegate.
pub(crate) async fn fire_load_ui_prefs_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(UI_PREFS_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load persisted Imageboards preferences & owner/mod keys from delegate.
pub(crate) async fn fire_load_ib_prefs_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(IB_PREFS_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load persisted bookmarks & following list from delegate.
pub(crate) async fn fire_load_bookmarks_follows_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(BOOKMARKS_FOLLOWS_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load persisted Forum Time Machine snapshots from delegate.
pub(crate) async fn fire_load_time_machine_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(TIME_MACHINE_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load persisted Imageboards Time Machine snapshots from delegate.
pub(crate) async fn fire_load_ib_time_machine_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(IB_TIME_MACHINE_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Load persisted personal standalone media share history from delegate.
pub(crate) async fn fire_load_media_shares_request() {
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(MEDIA_SHARES_STORAGE_KEY.to_vec()),
    })
    .await;
}

/// Persist personal standalone media share history into the delegate.
pub(crate) async fn save_media_shares_to_delegate(payload: Vec<u8>) {
    store_auxiliary_key(MEDIA_SHARES_STORAGE_KEY, payload).await;
}

/// Store an arbitrary auxiliary key-value blob in the chat delegate.
pub(crate) async fn store_auxiliary_key(key: &'static [u8], value: Vec<u8>) {
    if LOCAL_RESET.load(Ordering::SeqCst) {
        return;
    }
    let _ = fire_delegate_request(ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(key.to_vec()),
        value,
    })
    .await;
}

/// Store a raw blob in `chat_delegate` and await confirmation.
pub async fn save_raw_value_to_delegate(key: &[u8], value: Vec<u8>) -> Result<(), String> {
    match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(key.to_vec()),
        value,
    })
    .await?
    {
        ChatDelegateResponseMsg::StoreResponse { result, .. } => result,
        other => Err(format!("Unexpected StoreResponse: {}", describe_response(&other))),
    }
}

/// Load a raw blob from `chat_delegate`.
pub async fn load_raw_value_from_delegate(key: &[u8]) -> Result<Option<Vec<u8>>, String> {
    match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(key.to_vec()),
    })
    .await?
    {
        ChatDelegateResponseMsg::GetResponse { value, .. } => Ok(value),
        other => Err(format!("Unexpected GetResponse: {}", describe_response(&other))),
    }
}

/// Delete a raw blob from `chat_delegate`.
pub async fn delete_raw_value_from_delegate(key: &[u8]) -> Result<(), String> {
    match send_delegate_request(ChatDelegateRequestMsg::DeleteRequest {
        key: ChatDelegateKey::new(key.to_vec()),
    })
    .await?
    {
        ChatDelegateResponseMsg::DeleteResponse { result, .. } => result,
        other => Err(format!("Unexpected DeleteResponse: {}", describe_response(&other))),
    }
}

/// True while a reset deletes the local stores; saves must not rewrite them.
pub(crate) static LOCAL_RESET: AtomicBool = AtomicBool::new(false);

pub fn is_local_reset() -> bool {
    LOCAL_RESET.load(Ordering::SeqCst)
}

/// Delete the local board list and image index. The boards stay on the
/// network; this only clears this device.
///
/// The deletes are fire-and-forget; a short wait lets the delegate process
/// them before the reload starts a fresh Get for the same keys. `skip_legacy`
/// is set by the test reset so the legacy delegates are not migrated back.
pub async fn reset_local_data(skip_legacy: bool) -> Result<(), String> {
    LOCAL_RESET.store(true, Ordering::SeqCst);
    if let Ok(mut guard) = MIRRORED_SIGNING_KEYS.lock() {
        guard.clear();
    }
    if let Ok(mut present) = PRESENT_LEGACY_DELEGATES.lock() {
        present.clear();
    }
    crate::board_data::Boards::clear_cached_key_vault();
    if let Ok(mut guard) = LAST_SAVED_BOARDS_HASH.lock() {
        *guard = None;
    }
    clear_pending_scrubbed_boards();
    let keys_to_clear: [&[u8]; 17] = [
        BOARDS_STORAGE_KEY,
        SIGNING_KEYS_VAULT_STORAGE_KEY,
        crate::util::hd_wallet::MASTER_SEED_STORAGE_KEY,
        OWNED_IMAGES_STORAGE_KEY,
        PENDING_UPLOADS_STORAGE_KEY,
        SECTION_BOARDS_STORAGE_KEY,
        SEARCH_INDEX_STORAGE_KEY,
        DM_UI_STATE_STORAGE_KEY,
        MEMBER_FAVORITES_STORAGE_KEY,
        UI_PREFS_STORAGE_KEY,
        IB_PREFS_STORAGE_KEY,
        BOOKMARKS_FOLLOWS_STORAGE_KEY,
        TIME_MACHINE_STORAGE_KEY,
        IB_TIME_MACHINE_STORAGE_KEY,
        MEDIA_SHARES_STORAGE_KEY,
        BTC_TIP_CACHE_STORAGE_KEY,
        crate::util::viso::VISO_PENDING_STORAGE_KEY,
    ];
    for key in keys_to_clear {
        let sent = fire_delegate_request(ChatDelegateRequestMsg::DeleteRequest {
            key: ChatDelegateKey::new(key.to_vec()),
        })
        .await;
        if !sent {
            LOCAL_RESET.store(false, Ordering::SeqCst);
            return Err(format!(
                "could not clear {}",
                String::from_utf8_lossy(key)
            ));
        }
    }
    // Also wipe all older legacy delegate generations (best-effort, fire-and-forget)
    // so previous board/identity/seed material on the local node is erased too.
    let current_key = chat_delegate_key();
    for (legacy_key_bytes, legacy_code_hash) in LEGACY_DELEGATES.iter() {
        if legacy_key_bytes.as_slice() == current_key.bytes() {
            continue;
        }
        let legacy_key = DelegateKey::new(*legacy_key_bytes, CodeHash::new(*legacy_code_hash));
        for key in keys_to_clear {
            let _ = fire_delegate_request_to(
                legacy_key.clone(),
                ChatDelegateRequestMsg::DeleteRequest {
                    key: ChatDelegateKey::new(key.to_vec()),
                },
            )
            .await;
        }
    }
    // The test reset keeps the legacy delegates out of the next load: the
    // migration would otherwise repopulate the old boards and bury the run in
    // invalid-signature update storms.
    let marker = if skip_legacy {
        set_skip_legacy_cached(true);
        ChatDelegateRequestMsg::StoreRequest {
            key: ChatDelegateKey::new(SKIP_LEGACY_STORAGE_KEY.to_vec()),
            value: vec![1],
        }
    } else {
        set_skip_legacy_cached(false);
        ChatDelegateRequestMsg::DeleteRequest {
            key: ChatDelegateKey::new(SKIP_LEGACY_STORAGE_KEY.to_vec()),
        }
    };
    if !fire_delegate_request(marker).await {
        LOCAL_RESET.store(false, Ordering::SeqCst);
        return Err("could not store the legacy migration choice".to_string());
    }
    // The deletes are fire-and-forget. Give the delegate a moment to process
    // them before the reload starts a fresh Get for the same keys.
    crate::util::sleep(std::time::Duration::from_secs(2)).await;
    Ok(())
}

/// Serializes delegate saves. A Store and a Get share the pending-request key
/// `boards_data`, so two overlapping saves would drop one response
/// ("Response channel was cancelled"). A save requested while one runs is
/// repeated once after it finishes.
static SAVE_RUNNING: AtomicBool = AtomicBool::new(false);
static SAVE_AGAIN: AtomicBool = AtomicBool::new(false);

/// Active reference count of in-flight save-merge `boards_data` reads.
/// The response handler must not run the startup load path while > 0.
static BOARDS_READ_FOR_MERGE: AtomicUsize = AtomicUsize::new(0);

pub(crate) fn is_boards_read_for_merge() -> bool {
    BOARDS_READ_FOR_MERGE.load(Ordering::SeqCst) > 0
}

struct AtomicCounterGuard(&'static AtomicUsize);

impl AtomicCounterGuard {
    fn acquire(counter: &'static AtomicUsize) -> Self {
        counter.fetch_add(1, Ordering::SeqCst);
        Self(counter)
    }
}

impl Drop for AtomicCounterGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Save boards to the delegate storage
/// Save and wait for the write to finish, including a save already in flight.
/// Restore uses this so the reload cannot race the delegate write.
pub async fn save_boards_and_wait() -> Result<(), String> {
    for _ in 0..400 {
        if !SAVE_RUNNING.load(Ordering::SeqCst) {
            break;
        }
        crate::util::sleep(std::time::Duration::from_millis(25)).await;
    }
    save_boards_to_delegate().await?;
    // If the call was coalesced into an earlier save, wait and write once more
    // with the caller's state.
    crate::util::sleep(std::time::Duration::from_millis(200)).await;
    if SAVE_RUNNING.load(Ordering::SeqCst) || SAVE_AGAIN.load(Ordering::SeqCst) {
        for _ in 0..400 {
            if !SAVE_RUNNING.load(Ordering::SeqCst) {
                break;
            }
            crate::util::sleep(std::time::Duration::from_millis(25)).await;
        }
        save_boards_to_delegate().await?;
    }
    Ok(())
}

/// Write the current board map directly, bypassing the save queue. The import
/// path uses this when an in-flight save may be waiting on a merge request.
/// Set while a backup import owns the board store. Periodic saves skip so a
/// stale empty map cannot overwrite the imported one.
pub static IMPORT_IN_PROGRESS: AtomicBool = AtomicBool::new(false);

/// Read the stored board map directly and merge it. This bypasses the
/// fire-and-forget startup response, which can be consumed by a save read.
pub async fn load_boards_direct() -> Result<usize, String> {
    // Fetch the signing key vault alongside `boards_data` so scrubbed keys are
    // always hydrated before `BOARDS` is exposed to the UI.
    let (vault_result, boards_result) = futures::future::join(
        send_delegate_request(ChatDelegateRequestMsg::GetRequest {
            key: ChatDelegateKey::new(SIGNING_KEYS_VAULT_STORAGE_KEY.to_vec()),
        }),
        send_delegate_request(ChatDelegateRequestMsg::GetRequest {
            key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
        }),
    )
    .await;

    let vault_had_keys = match vault_result {
        Ok(ChatDelegateResponseMsg::GetResponse { value, .. }) => {
            crate::board_data::Boards::merge_loaded_key_vault_bytes(value.as_deref())
        }
        Ok(other) => {
            warn!("Unexpected response reading signing key vault during direct load: {other:?}");
            false
        }
        Err(error) => {
            warn!("Failed reading signing key vault during direct load: {error}");
            false
        }
    };

    let response = boards_result?;
    let bytes = match response {
        ChatDelegateResponseMsg::GetResponse { value: Some(bytes), .. } => bytes,
        _ => {
            clear_pending_scrubbed_boards();
            *crate::components::app::BOARDS_LOADED.write() = true;
            return Ok(0);
        }
    };
    let mut boards = match crate::board_data::Boards::decode(bytes.as_slice()) {
        Some(boards) => boards,
        None => {
            clear_pending_scrubbed_boards();
            *crate::components::app::DELEGATE_HAD_BOARDS.write() = true;
            *crate::components::app::BOARDS_LOADED.write() = true;
            crate::components::app::toasts::show_error(
                "Could not decode stored forums from the delegate. Restore from your 24-word recovery phrase or backup file.",
            );
            return Err("The stored board map does not decode".to_string());
        }
    };

    let was_scrubbed = boards.has_any_scrubbed_keys();
    if was_scrubbed {
        if !crate::board_data::Boards::cached_key_vault_loaded() {
            let _ = fetch_and_cache_key_vault().await;
        }
        let hydrated = boards.hydrate_from_cached_key_vault();
        info!("Hydrated {hydrated} signing key(s) from vault during direct load");
        if boards.has_any_scrubbed_keys() {
            let (dropped_boards, dropped_profiles) = boards.strip_unhydrated_scrubbed_entries();
            error!(
                "Direct board load missing vault keys for {dropped_boards} board(s) and {dropped_profiles} profile(s); stripping unhydrated entries and unblocking UI"
            );
            *crate::components::app::DELEGATE_HAD_BOARDS.write() = true;
            crate::components::app::toasts::show_error(
                "Some signing keys are missing from local delegate storage and could not be loaded. Restore from your 24-word recovery phrase or backup file.",
            );
            if boards.map.is_empty() && boards.profiles.is_empty() {
                clear_pending_scrubbed_boards();
                *crate::components::app::BOARDS_LOADED.write() = true;
                return Err("Signing key vault missing keys required for stored boards".to_string());
            }
        }
    } else if !vault_had_keys && (!boards.map.is_empty() || !boards.profiles.is_empty()) {
        // Legacy un-scrubbed `boards_data`: extract and persist the vault in
        // the background so future saves can scrub `boards_data` seamlessly.
        spawn_upgrade_key_vault_from_boards(&boards);
    }

    clear_pending_scrubbed_boards();
    let count = boards.map.len();
    if count == 0 && !crate::components::app::BOARDS.peek().map.is_empty() {
        info!("Ignoring an empty direct board load over a non-empty map");
        *crate::components::app::BOARDS_LOADED.write() = true;
        return Ok(0);
    }

    if count > 0 {
        *crate::components::app::DELEGATE_HAD_BOARDS.write() = true;
    }

    let had_legacy_images = !boards.owned_images.is_empty();
    let had_legacy_pending = boards
        .map
        .values()
        .any(|board| !board.pending_uploads.is_empty());
    let board_keys: Vec<_> = boards.map.keys().copied().collect();
    // Mirror every loaded board and profile signing key into `fora-delegate`.
    spawn_mirror_signing_keys(&boards);
    let states_for_put: Vec<(KeySetId, fora_core::ChatBoardStateV1)> = boards
        .map
        .iter()
        .map(|(key, board_data)| (*key, board_data.board_state.clone()))
        .collect();

    BOARDS.with_mut(|current| {
        if let Err(error) = current.merge(boards) {
            warn!("Could not merge the direct board load: {error}");
        } else {
            let profiles = current.profiles.clone();
            for board_data in current.map.values_mut() {
                if board_data.board_state.configuration.configuration.privacy_mode
                    == fora_core::board_state::privacy::PrivacyMode::Private
                {
                    let owner_vk = board_data.owner_vk;
                    let extra_keys: Vec<ForaSigningKey> = profiles
                        .iter()
                        .flat_map(|profile| {
                            [
                                profile.signing_key.clone(),
                                profile.derive_for_board(&owner_vk),
                            ]
                        })
                        .collect();
                    board_data.decrypt_board_secrets_with_extra_keys(&extra_keys);
                    board_data.decrypt_pq_board_secrets();
                    if board_data.is_current_owner()
                        && board_data.distribute_missing_board_secrets()
                    {
                        crate::components::app::mark_needs_sync(board_data.owner_vk);
                    }
                }
                board_data.decrypt_category_secrets();
            }
        }
    });

    crate::util::owned_images::note_legacy(had_legacy_images);
    crate::util::pending_uploads::note_legacy(had_legacy_pending);
    *crate::components::app::BOARDS_LOADED.write() = true;

    let migrations = crate::components::app::BOARDS.peek().migrated_boards.len();
    info!("Direct board load complete: {count} board(s), {migrations} migration(s)");

    // Load auxiliary data (images, pending uploads) in the background.
    crate::util::safe_spawn_local(async {
        fire_load_owned_images_request().await;
        fire_load_pending_uploads_request().await;
    });

    crate::components::app::document_title::update_document_title();

    // Register in SYNC_INFO, republish and subscribe.
    for board_key in board_keys {
        crate::components::app::sync_info::SYNC_INFO.with_mut(|sync_info| {
            sync_info.register_new_board(board_key);
            sync_info.update_sync_status(
                &board_key,
                crate::components::app::sync_info::BoardSyncStatus::Subscribing,
            );
        });
        // `republish_board` sends Put for real states (`handle_put_response`
        // subscribes once the node confirms and caches the contract) or a
        // subscribing GET for unsigned placeholder states.
        if let Some((_, state)) = states_for_put.iter().find(|(key, _)| key == &board_key) {
            if let Err(e) =
                crate::components::app::freenet_api::response_handler::republish_board(
                    board_key, state,
                )
                .await
            {
                warn!(
                    "Direct load: failed to re-publish board {:?}: {}",
                    crate::util::owner_vk_to_contract_key(&board_key).id(),
                    e
                );
            }
        } else {
            let contract_key = crate::util::owner_vk_to_contract_key(&board_key);
            let subscribe_req = freenet_stdlib::client_api::ClientRequest::ContractOp(
                freenet_stdlib::client_api::ContractRequest::Subscribe {
                    key: *contract_key.id(),
                    summary: None,
                },
            );
            if let Err(e) = crate::components::app::send_client_request(subscribe_req).await {
                warn!(
                    "Direct load: failed to subscribe to board {:?}: {}",
                    contract_key.id(),
                    e
                );
            }
        }
    }

    crate::util::safe_spawn_local(async {
        futures_timer::Delay::new(std::time::Duration::from_millis(1500)).await;
        let _ = crate::components::app::freenet_api::board_synchronizer::send_upgrade_pointers()
            .await;
    });
    Ok(count)
}

/// Check the delegate copy really contains these boards after an import.
pub async fn stored_boards_contain(keys: &[KeySetId]) -> Result<bool, String> {
    let response = send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
    })
    .await?;
    let bytes = match response {
        ChatDelegateResponseMsg::GetResponse { value: Some(bytes), .. } => bytes,
        _ => return Ok(false),
    };
    let Some(boards) = crate::board_data::Boards::decode(bytes.as_slice()) else {
        return Ok(false);
    };
    Ok(keys.iter().all(|key| boards.map.contains_key(key)))
}

pub async fn save_boards_direct() -> Result<(), String> {
    if LOCAL_RESET.load(Ordering::SeqCst) {
        info!("Skipping direct delegate save during reset");
        return Ok(());
    }
    let mut boards_clone = {
        let mut clone = BOARDS.peek().clone();
        clone.current_board_key = CURRENT_BOARD.peek().owner_key;
        clone
    };
    spawn_mirror_signing_keys(&boards_clone);
    // Persist the dedicated signing key vault FIRST; only scrub `boards_data`
    // if the vault write succeeded and `boards_clone` has real keys.
    let vault_saved = store_signing_key_vault(&boards_clone).await;
    let boards_data = {
        let unsynced = crate::components::app::NEEDS_SYNC.peek().clone();
        boards_clone.compact_for_delegate_storage(&unsynced);
        if vault_saved && !boards_clone.has_any_scrubbed_keys() {
            boards_clone.scrub_private_keys_for_storage();
        }
        let mut buffer = Vec::new();
        ciborium::ser::into_writer(&boards_clone, &mut buffer)
            .map_err(|e| format!("Failed to serialize boards: {}", e))?;
        buffer
    };
    match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
        value: boards_data,
    })
    .await
    {
        Ok(ChatDelegateResponseMsg::StoreResponse { result, .. }) => result,
        Ok(other) => Err(format!("Unexpected response: {:?}", other)),
        Err(e) => Err(e),
    }
}

struct AtomicFlagGuard(&'static AtomicBool);

impl Drop for AtomicFlagGuard {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// BLAKE3 hash of the last `boards_data` payload written by this tab, used to
/// skip redundant decode/PQ-rehydration in `merge_stored_boards()` and no-op
/// 375 KB `StoreRequest` writes when no other tab modified `boards_data`.
static LAST_SAVED_BOARDS_HASH: std::sync::LazyLock<std::sync::Mutex<Option<[u8; 32]>>> =
    std::sync::LazyLock::new(|| std::sync::Mutex::new(None));

pub async fn save_boards_to_delegate() -> Result<(), String> {
    loop {
        if SAVE_RUNNING.swap(true, Ordering::SeqCst) {
            SAVE_AGAIN.store(true, Ordering::SeqCst);
            return Ok(());
        }
        let guard = AtomicFlagGuard(&SAVE_RUNNING);
        let result = save_boards_once().await;
        drop(guard);
        if !SAVE_AGAIN.swap(false, Ordering::SeqCst) {
            return result;
        }
    }
}

async fn save_boards_once() -> Result<(), String> {
    // A reset is deleting the stores; a save now would put them back.
    if LOCAL_RESET.load(Ordering::SeqCst) {
        info!("Skipping delegate save during reset");
        return Ok(());
    }
    {
        let boards = BOARDS.peek();
        let had_boards = *crate::components::app::DELEGATE_HAD_BOARDS.peek();
        if boards.map.is_empty()
            && boards.removed.is_empty()
            && (had_boards || boards.profiles.is_empty())
        {
            // An empty map with no removal tombstones (and no profiles on a
            // fresh device) is never a valid incremental state: it is either
            // the result of a load race or a reset. Writing it would wipe the
            // board store (seen after a profile switch).
            info!("Skipping delegate save of an empty board map");
            return Ok(());
        }
    }
    if IMPORT_IN_PROGRESS.load(Ordering::SeqCst) {
        info!("Skipping delegate save during import");
        return Ok(());
    }

    // Never write before the initial load has completed: at startup `BOARDS` is
    // empty and `CURRENT_BOARD` may already be set from the URL, so a save here
    // would store an empty map and wipe the boards kept in the delegate.
    if !*crate::components::app::BOARDS_LOADED.peek() {
        info!("Skipping delegate save: boards not loaded yet");
        return Ok(());
    }

    // Never replace real stored boards with an empty map unless explicit
    // removal tombstones explain why the map is empty (e.g. deleting the last
    // board). Otherwise something rejected them and overwriting would destroy
    // the user's data for good.
    if *crate::components::app::DELEGATE_HAD_BOARDS.peek() {
        let boards = BOARDS.peek();
        if boards.map.is_empty() && boards.removed.is_empty() {
            warn!("Skipping delegate save: stored boards would be overwritten with an empty map");
            return Ok(());
        }
    }

    merge_stored_boards().await;

    // The image index lives under its own key. Write it first: if the process
    // stops between the two stores, the bigger data is already safe and the
    // next save rewrites the small board map. Do not write the board map when
    // the index failed, or an old blob's entries would be dropped for good.
    if let Err(error) = crate::util::owned_images::save_if_dirty().await {
        warn!("Could not save the owned images, keeping the board map: {error}");
        return Err(format!("owned images were not saved: {error}"));
    }
    // Same for the composer queues: their bytes belong in their own key, and a
    // failed write must not strip them from an old board blob.
    if let Err(error) = crate::util::pending_uploads::save_if_dirty().await {
        warn!("Could not save the pending uploads, keeping the board map: {error}");
        return Err(format!("pending uploads were not saved: {error}"));
    }

    info!("Saving boards to delegate storage");

    // Clone the current boards data to avoid holding the read lock across awaits.
    let mut boards_clone = {
        let mut clone = BOARDS.peek().clone();
        // Include the current board selection
        clone.current_board_key = CURRENT_BOARD.peek().owner_key;
        clone
    };
    // Ensure every board and profile signing key stays mirrored in fora-delegate.
    spawn_mirror_signing_keys(&boards_clone);
    // Persist the dedicated signing key vault FIRST; only scrub `boards_data`
    // when the vault write succeeded and `boards_clone` holds real keys.
    let vault_saved = store_signing_key_vault(&boards_clone).await;

    let boards_data = {
        let unsynced = crate::components::app::NEEDS_SYNC.peek().clone();
        boards_clone.compact_for_delegate_storage(&unsynced);
        if vault_saved && !boards_clone.has_any_scrubbed_keys() {
            boards_clone.scrub_private_keys_for_storage();
        }
        let mut buffer = Vec::new();
        ciborium::ser::into_writer(&boards_clone, &mut buffer)
            .map_err(|e| format!("Failed to serialize boards: {}", e))?;
        buffer
    };

    // Create a store request for the boards data
    let new_boards_hash = *blake3::hash(&boards_data).as_bytes();
    if LAST_SAVED_BOARDS_HASH
        .lock()
        .ok()
        .and_then(|g| *g)
        .is_some_and(|prev| prev == new_boards_hash)
    {
        debug!("Skipping redundant boards_data delegate write (bytes unchanged)");
        return Ok(());
    }

    let request = ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
        value: boards_data,
    };

    // Send the request to the delegate
    match send_delegate_request(request).await {
        Ok(ChatDelegateResponseMsg::StoreResponse { result, .. }) => {
            if result.is_ok() {
                if let Ok(mut guard) = LAST_SAVED_BOARDS_HASH.lock() {
                    *guard = Some(new_boards_hash);
                }
            }
            result
        }
        Ok(other) => Err(format!("Unexpected response: {:?}", other)),
        Err(e) => Err(e),
    }
}

/// Add boards that another tab stored but this one never loaded. Local entries
/// win: they may hold changes this tab has not saved yet.
async fn merge_stored_boards() {
    // Never run a save-merge read before the initial startup boards load has
    // completed, so the two `BOARDS_STORAGE_KEY` reads can never misroute each other.
    if !*crate::components::app::BOARDS_LOADED.peek() {
        info!("Skipping merge_stored_boards: initial boards load not completed yet");
        return;
    }

    let merge_guard = AtomicCounterGuard::acquire(&BOARDS_READ_FOR_MERGE);
    let stored_bytes = match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
    })
    .await
    {
        Ok(ChatDelegateResponseMsg::GetResponse {
            value: Some(bytes), ..
        }) => Some(bytes),
        _ => None,
    };
    drop(merge_guard);

    let Some(stored_bytes) = stored_bytes else {
        return;
    };
    let stored_hash = *blake3::hash(stored_bytes.as_slice()).as_bytes();
    if LAST_SAVED_BOARDS_HASH
        .lock()
        .ok()
        .and_then(|g| *g)
        .is_some_and(|prev| prev == stored_hash)
        && crate::board_data::Boards::cached_key_vault_loaded()
    {
        debug!("Skipping merge_stored_boards: delegate boards_data matches last write from this tab");
        return;
    }
    let Some(mut stored) = crate::board_data::Boards::decode(stored_bytes.as_slice()) else {
        return;
    };
    // Hydrate any scrubbed boards written by another tab before merging them
    // into our live map, and refresh the cached vault so this tab's subsequent
    // vault save never drops another tab's keys.
    if stored.has_any_scrubbed_keys() || !crate::board_data::Boards::cached_key_vault_loaded() {
        let _ = fetch_and_cache_key_vault().await;
        if stored.has_any_scrubbed_keys() {
            stored.hydrate_from_cached_key_vault();
        }
    }
    let mut added = 0usize;
    BOARDS.with_mut(|boards| {
        if boards.board_order.is_empty() {
            boards.board_order = stored.board_order;
        }
        // Preserve archived state ONLY for boards that exist in `stored` but
        // were never loaded into this tab; for boards already known locally,
        // `boards.archived` is authoritative (including when empty after
        // restoring the last archived forum).
        for key in stored.archived {
            if !boards.map.contains_key(&key)
                && !boards.removed.contains(&key)
                && stored.map.contains_key(&key)
                && !boards.archived.contains(&key)
            {
                boards.archived.push(key);
            }
        }
        for (key, ts) in stored.removed_at {
            let entry = boards.removed_at.entry(key).or_insert(ts);
            if ts > *entry {
                *entry = ts;
            }
        }
        for (key, ts) in stored.joined_at {
            let entry = boards.joined_at.entry(key).or_insert(ts);
            if ts > *entry {
                *entry = ts;
            }
        }
        for hash in stored.blocked_image_hashes {
            if !boards.blocked_image_hashes.contains(&hash) {
                boards.blocked_image_hashes.push(hash);
            }
        }
        for entry in stored.migrated_boards {
            if !boards
                .migrated_boards
                .iter()
                .any(|(owner, key)| *owner == entry.0 && key.id() == entry.1.id())
            {
                boards.migrated_boards.push(entry);
            }
        }
        // Merge profile tombstones (newest timestamp wins) and profiles from
        // another tab, matching `Boards::merge` semantics.
        for (pid, ts) in stored.forgotten_profiles {
            let entry = boards.forgotten_profiles.entry(pid).or_insert(ts);
            if ts > *entry {
                *entry = ts;
            }
        }
        for (idx, ts) in stored.forgotten_hd_profiles {
            let entry = boards.forgotten_hd_profiles.entry(idx).or_insert(ts);
            if ts > *entry {
                *entry = ts;
            }
        }
        for (idx, name) in stored.archived_hd_profile_names {
            if !name.trim().is_empty() {
                boards.archived_hd_profile_names.entry(idx).or_insert(name);
            }
        }
        boards.profiles.retain(|p| {
            boards
                .forgotten_profiles
                .get(&p.id).is_none_or(|&rem_ts| rem_ts < p.updated_at as i64)
                && !p.hd_index.is_some_and(|idx| {
                    boards
                        .forgotten_hd_profiles
                        .get(&idx)
                        .is_some_and(|&rem_ts| rem_ts >= p.updated_at as i64)
                })
        });
        for profile in stored.profiles {
            if crate::board_data::Boards::is_scrubbed_key(&profile.signing_key) {
                warn!("Skipping unhydrated scrubbed profile from another tab during save-merge");
                continue;
            }
            if boards.is_profile_forgotten(&profile.id, profile.hd_index, profile.updated_at) {
                continue;
            }
            boards.remember_profile(profile);
        }

        for key in stored.removed {
            // A board re-added in this session (import or rejoin) with a strictly
            // newer `joined_at` must not be tombstoned again by another tab's copy.
            let rejoined_locally = boards.map.contains_key(&key)
                && boards.joined_at.get(&key).copied().unwrap_or(0)
                    > boards.removed_at.get(&key).copied().unwrap_or(0);
            if rejoined_locally || boards.map.contains_key(&key) || boards.removed.contains(&key) {
                continue;
            }
            boards.removed.push(key);
        }
        for (key, board) in stored.map {
            // A board another tab left must not come back through this save.
            if boards.removed.contains(&key) {
                continue;
            }
            // Never insert an unhydrated sentinel board into the live map.
            if crate::board_data::Boards::is_scrubbed_key(&board.self_sk)
                || board
                    .owner_sk
                    .as_ref()
                    .is_some_and(crate::board_data::Boards::is_scrubbed_key)
            {
                warn!("Skipping unhydrated scrubbed board from another tab during save-merge");
                continue;
            }
            if let std::collections::hash_map::Entry::Vacant(entry) = boards.map.entry(key) {
                entry.insert(board);
                added += 1;
            }
        }
    });
    if added > 0 {
        info!("Merged {added} boards stored by another tab");
    }
}

async fn create_chat_delegate_container() -> Result<DelegateContainer, String> {
    let delegate_code =
        crate::constants::load_delegate_code(crate::constants::WasmAsset::ChatDelegate).await?;
    let params = Parameters::from(Vec::<u8>::new());
    let delegate = Delegate::from((&delegate_code, &params));
    Ok(DelegateContainer::Wasm(DelegateWasmAPIVersion::V1(delegate)))
}

/// Extract the tracking key from a request message (disjoint per operation).
fn get_request_key(request: &ChatDelegateRequestMsg) -> Vec<u8> {
    match request {
        // Key-value storage operations
        ChatDelegateRequestMsg::StoreRequest { key, .. } => {
            prefixed_key(STORE_PREFIX, key.as_bytes())
        }
        ChatDelegateRequestMsg::GetRequest { key } => prefixed_key(GET_PREFIX, key.as_bytes()),
        ChatDelegateRequestMsg::DeleteRequest { key } => {
            prefixed_key(DELETE_PREFIX, key.as_bytes())
        }
        ChatDelegateRequestMsg::ListRequest => LIST_REQUEST_KEY.to_vec(),
        ChatDelegateRequestMsg::ExportAllRequest => EXPORT_ALL_REQUEST_KEY.to_vec(),

        // Signing key management
        ChatDelegateRequestMsg::StoreSigningKey { board_key, .. } => {
            prefixed_key(SIGNING_KEY_PREFIX, board_key)
        }
        ChatDelegateRequestMsg::GetPublicKey { board_key } => {
            prefixed_key(PUBLIC_KEY_PREFIX, board_key)
        }

        // Signing operations - use prefix + board_key + request_id for uniqueness
        ChatDelegateRequestMsg::SignMessage {
            board_key,
            request_id,
            ..
        }
        | ChatDelegateRequestMsg::SignMember {
            board_key,
            request_id,
            ..
        }
        | ChatDelegateRequestMsg::SignBan {
            board_key,
            request_id,
            ..
        }
        | ChatDelegateRequestMsg::SignConfig {
            board_key,
            request_id,
            ..
        }
        | ChatDelegateRequestMsg::SignMemberInfo {
            board_key,
            request_id,
            ..
        }
        | ChatDelegateRequestMsg::SignSecretVersion {
            board_key,
            request_id,
            ..
        }
        | ChatDelegateRequestMsg::SignEncryptedSecret {
            board_key,
            request_id,
            ..
        }
        | ChatDelegateRequestMsg::SignUpgrade {
            board_key,
            request_id,
            ..
        }
        | ChatDelegateRequestMsg::SignAdmin {
            board_key,
            request_id,
            ..
        }
        | ChatDelegateRequestMsg::SignRequest {
            board_key,
            request_id,
            ..
        } => {
            let mut key = SIGN_PREFIX.to_vec();
            key.extend_from_slice(board_key);
            key.extend_from_slice(&request_id.to_le_bytes());
            key
        }
    }
}

/// One-line summary of a delegate request. The payloads can reach tens of
/// megabytes (board map, image index, composer queues): formatting the whole
/// request freezes the page before it is sent.
fn describe_request(request: &ChatDelegateRequestMsg) -> String {
    match request {
        ChatDelegateRequestMsg::StoreRequest { key, value } => format!(
            "StoreRequest key={:?} value_bytes={}",
            String::from_utf8_lossy(key.as_bytes()),
            value.len()
        ),
        ChatDelegateRequestMsg::GetRequest { key } => format!(
            "GetRequest key={:?}",
            String::from_utf8_lossy(key.as_bytes())
        ),
        ChatDelegateRequestMsg::DeleteRequest { key } => format!(
            "DeleteRequest key={:?}",
            String::from_utf8_lossy(key.as_bytes())
        ),
        ChatDelegateRequestMsg::ListRequest => "ListRequest".to_string(),
        ChatDelegateRequestMsg::ExportAllRequest => "ExportAllRequest".to_string(),
        ChatDelegateRequestMsg::StoreSigningKey {
            signing_key_bytes, ..
        } => format!("StoreSigningKey key_bytes={}", signing_key_bytes.len()),
        ChatDelegateRequestMsg::GetPublicKey { .. } => "GetPublicKey".to_string(),
        ChatDelegateRequestMsg::SignMessage { message_bytes, .. } => {
            format!("SignMessage bytes={}", message_bytes.len())
        }
        ChatDelegateRequestMsg::SignMember { member_bytes, .. } => {
            format!("SignMember bytes={}", member_bytes.len())
        }
        ChatDelegateRequestMsg::SignBan { ban_bytes, .. } => {
            format!("SignBan bytes={}", ban_bytes.len())
        }
        ChatDelegateRequestMsg::SignConfig { config_bytes, .. } => {
            format!("SignConfig bytes={}", config_bytes.len())
        }
        ChatDelegateRequestMsg::SignMemberInfo {
            member_info_bytes, ..
        } => format!("SignMemberInfo bytes={}", member_info_bytes.len()),
        ChatDelegateRequestMsg::SignSecretVersion { record_bytes, .. } => {
            format!("SignSecretVersion bytes={}", record_bytes.len())
        }
        ChatDelegateRequestMsg::SignEncryptedSecret { secret_bytes, .. } => {
            format!("SignEncryptedSecret bytes={}", secret_bytes.len())
        }
        ChatDelegateRequestMsg::SignUpgrade { upgrade_bytes, .. } => {
            format!("SignUpgrade bytes={}", upgrade_bytes.len())
        }
        ChatDelegateRequestMsg::SignAdmin { admin_bytes, .. } => {
            format!("SignAdmin bytes={}", admin_bytes.len())
        }
        ChatDelegateRequestMsg::SignRequest {
            payload,
            governance,
            ..
        } => format!(
            "SignRequest bytes={} governance={governance}",
            payload.len()
        ),
    }
}

/// One-line summary of a delegate response, for the same reason.
fn describe_response(response: &ChatDelegateResponseMsg) -> String {
    match response {
        ChatDelegateResponseMsg::GetResponse { key, value } => format!(
            "GetResponse key={:?} value_bytes={}",
            String::from_utf8_lossy(key.as_bytes()),
            value.as_ref().map_or(0, Vec::len)
        ),
        ChatDelegateResponseMsg::ListResponse { keys } => {
            format!("ListResponse keys={}", keys.len())
        }
        ChatDelegateResponseMsg::StoreResponse {
            key,
            value_size,
            result,
        } => format!(
            "StoreResponse key={:?} value_size={value_size} result={result:?}",
            String::from_utf8_lossy(key.as_bytes())
        ),
        ChatDelegateResponseMsg::DeleteResponse { key, result } => format!(
            "DeleteResponse key={:?} result={result:?}",
            String::from_utf8_lossy(key.as_bytes())
        ),
        ChatDelegateResponseMsg::ExportAllResponse { entries, truncated } => format!(
            "ExportAllResponse entries={} truncated={truncated}",
            entries.len()
        ),
        ChatDelegateResponseMsg::StoreSigningKeyResponse { result, .. } => {
            format!("StoreSigningKeyResponse result={result:?}")
        }
        ChatDelegateResponseMsg::GetPublicKeyResponse { public_key, .. } => {
            format!("GetPublicKeyResponse found={}", public_key.is_some())
        }
        ChatDelegateResponseMsg::SignResponse {
            request_id,
            signature,
            ..
        } => format!(
            "SignResponse request={request_id} ok={}",
            signature.is_ok()
        ),
    }
}

pub async fn send_delegate_request(
    request: ChatDelegateRequestMsg,
) -> Result<ChatDelegateResponseMsg, String> {
    info!("Sending delegate request: {}", describe_request(&request));

    // Serialize before registering a waiter so serialization errors never leak
    // an entry in PENDING_REQUESTS.
    let mut payload = Vec::new();
    ciborium::ser::into_writer(&request, &mut payload)
        .map_err(|e| format!("Failed to serialize request: {}", e))?;

    info!("Serialized request payload size: {} bytes", payload.len());

    // Get the operation-disjoint key bytes and a unique waiter ID
    let key_bytes = get_request_key(&request);
    let waiter_id = generate_request_id();

    // Create a oneshot channel to receive the response
    let (sender, receiver) = oneshot::channel();

    // Register the pending waiter in the FIFO queue for this (op, key)
    {
        let mut pending = PENDING_REQUESTS
            .lock()
            .map_err(|e| format!("Failed to lock pending requests: {}", e))?;
        pending
            .entry(key_bytes.clone())
            .or_default()
            .push_back((waiter_id, sender));
    }

    let delegate_key = chat_delegate_key();
    let app_msg = freenet_stdlib::prelude::ApplicationMessage::new(payload);

    // Prepare the delegate request, targeting the delegate using its key
    let delegate_request = DelegateOp(DelegateRequest::ApplicationMessages {
        key: delegate_key, // Target the delegate instance
        params: Parameters::from(Vec::<u8>::new()),
        inbound: vec![freenet_stdlib::prelude::InboundDelegateMsg::ApplicationMessage(app_msg)],
    });

    // Send through the shared API handle and wait cooperatively for it.
    let api_result = crate::components::app::send_client_request(delegate_request).await;

    // Handle send errors - remove only our waiter if send failed
    if let Err(e) = api_result {
        remove_pending_waiter(&key_bytes, waiter_id);
        return Err(format!("Failed to send delegate request: {}", e));
    }

    info!("Request sent, waiting for response...");

    // Wait for the response with a timeout
    // Use WASM-compatible sleep from util module
    let timeout = Box::pin(crate::util::sleep(std::time::Duration::from_secs(30)));

    match select(receiver, timeout).await {
        Either::Left((response, _)) => match response {
            Ok(Ok(resp)) => {
                info!("Received delegate response: {}", describe_response(&resp));
                Ok(resp)
            }
            Ok(Err(reason)) => Err(reason),
            Err(_) => Err("Response channel was cancelled".to_string()),
        },
        Either::Right((_, _)) => {
            // Timeout occurred - remove only our waiter
            remove_pending_waiter(&key_bytes, waiter_id);
            Err("Timeout waiting for delegate response".to_string())
        }
    }
}

// =============================================================================
// LEGACY DELEGATE MIGRATION IMPLEMENTATION
// =============================================================================

/// localStorage key prefix to track whether legacy migration has been completed
/// for the current delegate generation.
#[allow(dead_code)]
const LEGACY_MIGRATION_FLAG: &str = "fora_legacy_migration_done";

#[cfg(target_arch = "wasm32")]
fn legacy_migration_storage_key() -> String {
    format!(
        "{LEGACY_MIGRATION_FLAG}:{}",
        bs58::encode(chat_delegate_key().bytes()).into_string()
    )
}

/// Known application KV keys to probe when falling back to V2/V3 legacy
/// delegates (in addition to everything returned by `ListRequest`).
const KNOWN_LEGACY_APP_KEYS: &[&[u8]] = &[
    SIGNING_KEYS_VAULT_STORAGE_KEY,
    crate::util::hd_wallet::MASTER_SEED_STORAGE_KEY,
    BOARDS_STORAGE_KEY,
    OWNED_IMAGES_STORAGE_KEY,
    PENDING_UPLOADS_STORAGE_KEY,
    SECTION_BOARDS_STORAGE_KEY,
    SEARCH_INDEX_STORAGE_KEY,
    DM_UI_STATE_STORAGE_KEY,
    MEMBER_FAVORITES_STORAGE_KEY,
    UI_PREFS_STORAGE_KEY,
    IB_PREFS_STORAGE_KEY,
    BOOKMARKS_FOLLOWS_STORAGE_KEY,
    TIME_MACHINE_STORAGE_KEY,
    IB_TIME_MACHINE_STORAGE_KEY,
    MEDIA_SHARES_STORAGE_KEY,
    BTC_TIP_CACHE_STORAGE_KEY,
];

/// Check if legacy migration has already been done for this delegate generation.
fn is_legacy_migration_done() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                return storage
                    .get_item(&legacy_migration_storage_key())
                    .ok()
                    .flatten()
                    .is_some();
            }
        }
        false
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        // Non-WASM: assume migration not needed (testing environment)
        true
    }
}

/// Mark legacy migration as done in localStorage for the current delegate generation.
pub fn mark_legacy_migration_done() {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                if let Err(e) = storage.set_item(&legacy_migration_storage_key(), "true") {
                    warn!("Failed to set legacy migration flag: {:?}", e);
                } else {
                    info!("Legacy migration marked as done");
                }
            }
        }
    }
}

/// Guard to prevent repeated legacy migration attempts within the same session.
static LEGACY_MIGRATION_ATTEMPTED: AtomicBool = AtomicBool::new(false);

/// Legacy delegate keys confirmed present on the node during
/// `fire_legacy_migration_request()`, mapped to whether that generation holds a
/// `SIGNING_KEYS_VAULT_STORAGE_KEY` (meaning it supports scrubbed `boards_data`).
static PRESENT_LEGACY_DELEGATES: std::sync::LazyLock<Mutex<HashMap<[u8; 32], bool>>> =
    std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

/// Send a single request to a specific legacy delegate generation and wait for
/// its correlated response (or immediate not-found error / timeout).
async fn send_legacy_delegate_request(
    delegate_key: DelegateKey,
    request: ChatDelegateRequestMsg,
    timeout_dur: std::time::Duration,
) -> Result<ChatDelegateResponseMsg, String> {
    let mut payload = Vec::new();
    ciborium::ser::into_writer(&request, &mut payload)
        .map_err(|e| format!("Failed to serialize legacy request: {e}"))?;

    let target_key: [u8; 32] = delegate_key
        .bytes()
        .try_into()
        .map_err(|_| "Invalid legacy delegate key length".to_string())?;
    let op_key = get_request_key(&request);
    let waiter_id = generate_request_id();
    let (sender, receiver) = oneshot::channel();

    {
        let mut pending = PENDING_LEGACY_REQUESTS
            .lock()
            .map_err(|e| format!("Failed to lock legacy pending requests: {e}"))?;
        pending
            .entry((target_key, op_key.clone()))
            .or_default()
            .push_back((waiter_id, sender));
    }

    let app_msg = freenet_stdlib::prelude::ApplicationMessage::new(payload);
    let delegate_request = DelegateOp(DelegateRequest::ApplicationMessages {
        key: delegate_key,
        params: Parameters::from(Vec::<u8>::new()),
        inbound: vec![freenet_stdlib::prelude::InboundDelegateMsg::ApplicationMessage(app_msg)],
    });

    if let Err(e) = crate::components::app::send_client_request(delegate_request).await {
        remove_pending_legacy_waiter(target_key, &op_key, waiter_id);
        return Err(format!("Failed to send legacy delegate request: {e}"));
    }

    let timeout = Box::pin(crate::util::sleep(timeout_dur));
    match select(receiver, timeout).await {
        Either::Left((Ok(res), _)) => res,
        Either::Left((Err(_), _)) => Err("Legacy response channel cancelled".to_string()),
        Either::Right((_, _)) => {
            remove_pending_legacy_waiter(target_key, &op_key, waiter_id);
            Err("Timeout waiting for legacy delegate response".to_string())
        }
    }
}

enum LegacyFetchOutcome {
    /// Legacy delegate is not present on this node.
    NotPresent,
    /// Exported entries ready for never-clobber migration.
    /// `truncated` is true if `ExportAllResponse` hit the host/index cap.
    Entries {
        entries: Vec<(ChatDelegateKey, Vec<u8>)>,
        truncated: bool,
    },
}

/// Fetch all origin-scoped secrets from one legacy `fora-delegate` generation.
///
/// Supports both:
/// - New-generation predecessors (implementing `ExportAllRequest` -> single round-trip
///   returning all KV keys + `signing_key:*` entries with a truncation guard).
/// - Existing `V2`/`V3` predecessors (which reject `ExportAllRequest` and answer
///   `ListRequest` + `GetRequest`).
async fn fetch_legacy_delegate_entries(
    legacy_delegate_key: DelegateKey,
    current_keys: &Option<HashSet<Vec<u8>>>,
) -> LegacyFetchOutcome {
    let export_fut = Box::pin(send_legacy_delegate_request(
        legacy_delegate_key.clone(),
        ChatDelegateRequestMsg::ExportAllRequest,
        std::time::Duration::from_secs(10),
    ));
    let list_fut = Box::pin(send_legacy_delegate_request(
        legacy_delegate_key.clone(),
        ChatDelegateRequestMsg::ListRequest,
        std::time::Duration::from_secs(10),
    ));

    let (listed_keys, mut truncated) = match select(export_fut, list_fut).await {
        Either::Left((Ok(ChatDelegateResponseMsg::ExportAllResponse { entries, truncated }), remaining_list)) => {
            if !truncated {
                return LegacyFetchOutcome::Entries {
                    entries,
                    truncated: false,
                };
            }
            warn!("Legacy delegate ExportAllResponse reported truncation; falling back to key-by-key migration without marking complete");
            let keys = match remaining_list.await {
                Ok(ChatDelegateResponseMsg::ListResponse { keys }) => keys,
                _ => Vec::new(),
            };
            (keys, true)
        }
        Either::Left((Err(err), _)) if err.contains("not found") => {
            return LegacyFetchOutcome::NotPresent;
        }
        Either::Right((Err(err), _)) if err.contains("not found") => {
            return LegacyFetchOutcome::NotPresent;
        }
        Either::Right((Ok(ChatDelegateResponseMsg::ListResponse { keys }), remaining_export)) => {
            // Give a new-generation delegate a brief grace window if ListResponse
            // raced ahead of ExportAllResponse; V2/V3 delegates reject ExportAllRequest
            // immediately and fall through to ListRequest + GetRequest below.
            let grace = Box::pin(crate::util::sleep(std::time::Duration::from_millis(250)));
            match select(remaining_export, grace).await {
                Either::Left((
                    Ok(ChatDelegateResponseMsg::ExportAllResponse { entries, truncated }),
                    _,
                )) => {
                    if !truncated {
                        return LegacyFetchOutcome::Entries {
                            entries,
                            truncated: false,
                        };
                    }
                    warn!("Legacy delegate ExportAllResponse reported truncation; falling back to key-by-key migration");
                    (keys, true)
                }
                Either::Left((Err(err), _)) if err.contains("not found") => {
                    return LegacyFetchOutcome::NotPresent;
                }
                _ => (keys, false),
            }
        }
        Either::Left((_, remaining_list)) => match remaining_list.await {
            Ok(ChatDelegateResponseMsg::ListResponse { keys }) => (keys, false),
            Err(err) if err.contains("not found") => return LegacyFetchOutcome::NotPresent,
            _ => return LegacyFetchOutcome::NotPresent,
        },
        Either::Right((_, remaining_export)) => match remaining_export.await {
            Ok(ChatDelegateResponseMsg::ExportAllResponse { entries, truncated }) => {
                return LegacyFetchOutcome::Entries { entries, truncated };
            }
            _ => return LegacyFetchOutcome::NotPresent,
        },
    };

    // V2/V3 fallback (or truncated fallback): collect every listed key plus
    // known app keys and fetch each needed key via GetRequest.
    let mut keys_to_fetch: Vec<ChatDelegateKey> = Vec::new();
    let mut seen: HashSet<Vec<u8>> = HashSet::new();
    for key in listed_keys {
        if key.as_bytes() == SKIP_LEGACY_STORAGE_KEY {
            continue;
        }
        if seen.insert(key.0.clone()) {
            keys_to_fetch.push(key);
        }
    }
    for &known in KNOWN_LEGACY_APP_KEYS {
        if seen.insert(known.to_vec()) {
            keys_to_fetch.push(ChatDelegateKey::new(known.to_vec()));
        }
    }

    let mut entries = Vec::new();
    for key in keys_to_fetch {
        // Never-clobber fast path: skip fetching keys the current delegate already
        // holds, except `OWNED_IMAGES_STORAGE_KEY` and `SIGNING_KEYS_VAULT_STORAGE_KEY`
        // which perform an additive never-clobber merge.
        if key.as_bytes() != OWNED_IMAGES_STORAGE_KEY
            && key.as_bytes() != SIGNING_KEYS_VAULT_STORAGE_KEY
            && current_keys
                .as_ref()
                .is_some_and(|existing| existing.contains(key.as_bytes()))
        {
            continue;
        }
        match send_legacy_delegate_request(
            legacy_delegate_key.clone(),
            ChatDelegateRequestMsg::GetRequest { key: key.clone() },
            std::time::Duration::from_secs(15),
        )
        .await
        {
            Ok(ChatDelegateResponseMsg::GetResponse {
                value: Some(value), ..
            }) => {
                entries.push((key, value));
            }
            Ok(ChatDelegateResponseMsg::GetResponse { value: None, .. }) => {}
            Err(err) if err.contains("not found") => {
                return LegacyFetchOutcome::NotPresent;
            }
            Err(err) => {
                warn!(
                    "Failed to fetch legacy key {:?}: {err}",
                    String::from_utf8_lossy(key.as_bytes())
                );
                truncated = true;
            }
            Ok(_) => {}
        }
    }

    LegacyFetchOutcome::Entries { entries, truncated }
}

/// Check whether the current delegate already holds `key_bytes`, falling back
/// to a live `GetRequest` if the initial `ListRequest` was unavailable.
async fn current_delegate_has_key(
    current_keys: &Option<HashSet<Vec<u8>>>,
    key_bytes: &[u8],
) -> Result<bool, String> {
    if let Some(existing) = current_keys {
        return Ok(existing.contains(key_bytes));
    }
    match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(key_bytes.to_vec()),
    })
    .await?
    {
        ChatDelegateResponseMsg::GetResponse { value, .. } => Ok(value.is_some()),
        other => Err(format!("Unexpected GetResponse while probing current delegate: {other:?}")),
    }
}

/// Apply migrated `boards_data` bytes into runtime state, mirror all signing keys,
/// republish & subscribe boards, and persist to the current delegate.
async fn migrate_legacy_boards_bytes(boards_bytes: Vec<u8>) -> Result<bool, String> {
    let Some(mut loaded_boards) = crate::board_data::Boards::decode(&boards_bytes) else {
        return Err("Failed to decode legacy boards_data".to_string());
    };
    if loaded_boards.map.is_empty() {
        return Ok(false);
    }
    if loaded_boards.has_any_scrubbed_keys() {
        if !crate::board_data::Boards::cached_key_vault_loaded() {
            let _ = fetch_and_cache_key_vault().await;
        }
        let hydrated = loaded_boards.hydrate_from_cached_key_vault();
        info!("Hydrated {hydrated} signing key(s) for legacy boards_data migration");
        if loaded_boards.has_any_scrubbed_keys() {
            return Err(
                "Legacy boards_data contains scrubbed keys missing from signing key vault"
                    .to_string(),
            );
        }
    }
    if !BOARDS.peek().map.is_empty() {
        info!("Skipping legacy boards_data migration: current session already has boards");
        return Ok(false);
    }

    *crate::components::app::DELEGATE_HAD_BOARDS.write() = true;
    let had_legacy_images = !loaded_boards.owned_images.is_empty();
    let had_legacy_pending = loaded_boards
        .map
        .values()
        .any(|board| !board.pending_uploads.is_empty());
    let board_keys: Vec<_> = loaded_boards.map.keys().copied().collect();
    let states_for_put: Vec<(KeySetId, fora_core::ChatBoardStateV1)> = loaded_boards
        .map
        .iter()
        .map(|(key, board_data)| (*key, board_data.board_state.clone()))
        .collect();

    // Mirror every board and profile signing key into the current delegate.
    spawn_mirror_signing_keys(&loaded_boards);

    BOARDS.with_mut(|current| {
        if let Err(error) = current.merge(loaded_boards) {
            warn!("Could not merge legacy boards: {error}");
        } else {
            let profiles = current.profiles.clone();
            for board_data in current.map.values_mut() {
                if board_data.board_state.configuration.configuration.privacy_mode
                    == fora_core::board_state::privacy::PrivacyMode::Private
                {
                    let owner_vk = board_data.owner_vk;
                    let extra_keys: Vec<ForaSigningKey> = profiles
                        .iter()
                        .flat_map(|profile| {
                            [
                                profile.signing_key.clone(),
                                profile.derive_for_board(&owner_vk),
                            ]
                        })
                        .collect();
                    board_data.decrypt_board_secrets_with_extra_keys(&extra_keys);
                    board_data.decrypt_pq_board_secrets();
                    if board_data.is_current_owner()
                        && board_data.distribute_missing_board_secrets()
                    {
                        crate::components::app::mark_needs_sync(board_data.owner_vk);
                    }
                }
                board_data.decrypt_category_secrets();
            }
        }
    });

    crate::util::owned_images::note_legacy(had_legacy_images);
    crate::util::pending_uploads::note_legacy(had_legacy_pending);
    *crate::components::app::BOARDS_LOADED.write() = true;
    crate::components::app::document_title::update_document_title();

    for board_key in board_keys {
        crate::components::app::sync_info::SYNC_INFO.with_mut(|sync_info| {
            sync_info.register_new_board(board_key);
            sync_info.update_sync_status(
                &board_key,
                crate::components::app::sync_info::BoardSyncStatus::Subscribing,
            );
        });
        // `republish_board` sends Put for real states (`handle_put_response`
        // subscribes once the node confirms and caches the contract) or a
        // subscribing GET for unsigned placeholder states.
        if let Some((_, state)) = states_for_put.iter().find(|(key, _)| key == &board_key) {
            if let Err(e) =
                crate::components::app::freenet_api::response_handler::republish_board(
                    board_key, state,
                )
                .await
            {
                warn!(
                    "Legacy migration: failed to re-publish board {:?}: {e}",
                    crate::util::owner_vk_to_contract_key(&board_key).id()
                );
            }
        } else {
            let contract_key = crate::util::owner_vk_to_contract_key(&board_key);
            let subscribe_req = freenet_stdlib::client_api::ClientRequest::ContractOp(
                freenet_stdlib::client_api::ContractRequest::Subscribe {
                    key: *contract_key.id(),
                    summary: None,
                },
            );
            if let Err(e) = crate::components::app::send_client_request(subscribe_req).await {
                warn!(
                    "Legacy migration: failed to subscribe to board {:?}: {e}",
                    contract_key.id()
                );
            }
        }
    }

    save_boards_to_delegate().await?;
    Ok(true)
}

/// Merge legacy `owned_images_data` entries into the current delegate without
/// ever modifying or overwriting existing instances in the current delegate.
async fn merge_legacy_owned_images(legacy_bytes: Vec<u8>) -> Result<(), String> {
    let legacy_list: Vec<crate::board_data::OwnedImage> =
        fora_core::cbor_de::decode_slice(legacy_bytes.as_slice())
            .map_err(|e| format!("decode legacy owned_images: {e}"))?;
    if legacy_list.is_empty() {
        return Ok(());
    }

    let current_bytes = match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(OWNED_IMAGES_STORAGE_KEY.to_vec()),
    })
    .await?
    {
        ChatDelegateResponseMsg::GetResponse { value, .. } => value,
        other => return Err(format!("unexpected GetResponse for owned_images: {other:?}")),
    };

    let mut current_list: Vec<crate::board_data::OwnedImage> = match current_bytes {
        Some(bytes) => fora_core::cbor_de::decode_slice(bytes.as_slice()).unwrap_or_default(),
        None => Vec::new(),
    };

    let existing_instances: HashSet<_> = current_list
        .iter()
        .map(|entry| entry.image.instance)
        .collect();
    let missing: Vec<crate::board_data::OwnedImage> = legacy_list
        .into_iter()
        .filter(|entry| !existing_instances.contains(&entry.image.instance))
        .collect();

    if missing.is_empty() {
        return Ok(());
    }

    let missing_count = missing.len();
    current_list.extend(missing.clone());
    let mut merged_bytes = Vec::new();
    ciborium::ser::into_writer(&current_list, &mut merged_bytes)
        .map_err(|e| format!("encode merged owned_images: {e}"))?;

    match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(OWNED_IMAGES_STORAGE_KEY.to_vec()),
        value: merged_bytes,
    })
    .await?
    {
        ChatDelegateResponseMsg::StoreResponse { result: Ok(()), .. } => {
            info!("Merged {missing_count} missing legacy owned image(s) into current delegate");
            crate::util::defer(move || {
                crate::util::owned_images::apply_loaded(Some(missing));
            });
            Ok(())
        }
        ChatDelegateResponseMsg::StoreResponse {
            result: Err(err), ..
        } => Err(err),
        other => Err(format!("unexpected StoreResponse for owned_images: {other:?}")),
    }
}

/// Merge legacy `signing_keys_vault_v1` entries into the current delegate
/// using strict never-clobber additive semantics (inserts missing keys without
/// overwriting existing entries). Returns `Ok(true)` if the current delegate
/// was updated.
async fn merge_legacy_key_vault(legacy_bytes: Vec<u8>) -> Result<bool, String> {
    let current_bytes = match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(SIGNING_KEYS_VAULT_STORAGE_KEY.to_vec()),
    })
    .await?
    {
        ChatDelegateResponseMsg::GetResponse { value, .. } => value,
        other => {
            return Err(format!(
                "unexpected GetResponse for signing_keys_vault_v1: {other:?}"
            ))
        }
    };

    let Some(merged_bytes) = crate::board_data::Boards::merge_legacy_key_vault_bytes(
        current_bytes.as_deref(),
        legacy_bytes.as_slice(),
    )?
    else {
        return Ok(false);
    };

    match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(SIGNING_KEYS_VAULT_STORAGE_KEY.to_vec()),
        value: merged_bytes,
    })
    .await?
    {
        ChatDelegateResponseMsg::StoreResponse { result: Ok(()), .. } => {
            info!("Merged legacy signing_keys_vault_v1 into current delegate");
            Ok(true)
        }
        ChatDelegateResponseMsg::StoreResponse {
            result: Err(err), ..
        } => Err(err),
        other => Err(format!(
            "unexpected StoreResponse for signing_keys_vault_v1: {other:?}"
        )),
    }
}

/// Migrate ALL origin-scoped secrets (boards, owned images, pending uploads,
/// DM UI state, member favorites, section boards, search index, signing keys,
/// and any future app keys) from previous `fora-delegate` generations into the
/// current delegate using strict never-clobber semantics.
async fn fire_legacy_migration_request() {
    if skip_legacy_cached() {
        info!("Legacy migration disabled by the stored test choice");
        return;
    }
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            let hash = window.location().hash().unwrap_or_default();
            if hash.starts_with("#/test-") || hash.starts_with("#/enable-") {
                info!("Legacy migration skipped on a developer/test route");
                return;
            }
            // The deployed shell runs the app in a sandboxed frame without
            // same-origin storage, so a test cannot set the localStorage flag.
            let search = window.location().search().unwrap_or_default();
            if search.contains("skipLegacy=1") {
                info!("Legacy migration disabled by the URL");
                return;
            }
            if let Ok(Some(storage)) = window.local_storage() {
                if storage
                    .get_item("fora-skip-legacy")
                    .ok()
                    .flatten()
                    .as_deref()
                    == Some("1")
                {
                    info!("Legacy migration disabled for this test device");
                    return;
                }
            }
        }
    }
    // Check if migration has already been done for this delegate generation.
    if is_legacy_migration_done() {
        info!("Legacy migration already done for current delegate, skipping");
        return;
    }

    // Only attempt migration once per session to avoid error spam on reconnect.
    if LEGACY_MIGRATION_ATTEMPTED.swap(true, Ordering::SeqCst) {
        info!("Legacy migration already attempted this session, skipping");
        return;
    }

    // Iterate newest legacy generation first so newer legacy data takes precedence
    // over older generations while never clobbering the current delegate.
    let legacy_targets: Vec<_> = LEGACY_DELEGATES
        .iter()
        .rev()
        .filter(|(key_bytes, _)| chat_delegate_key().bytes() != key_bytes.as_slice())
        .copied()
        .collect();

    if legacy_targets.is_empty() {
        mark_legacy_migration_done();
        return;
    }

    info!(
        "Attempting full secret migration from {} legacy delegate(s)",
        legacy_targets.len()
    );

    // Snapshot keys already held by the current delegate to enforce never-clobber.
    let mut current_keys: Option<HashSet<Vec<u8>>> =
        match send_delegate_request(ChatDelegateRequestMsg::ListRequest).await {
            Ok(ChatDelegateResponseMsg::ListResponse { keys }) => {
                Some(keys.into_iter().map(|k| k.0).collect())
            }
            _ => None,
        };

    // Guard against the startup race where `fire_legacy_migration_request()`
    // runs before the asynchronous `GetResponse("skip_legacy_migration")` arrives.
    if skip_legacy_cached()
        || current_keys
            .as_ref()
            .is_some_and(|keys| keys.contains(SKIP_LEGACY_STORAGE_KEY))
    {
        set_skip_legacy_cached(true);
        info!("Legacy migration disabled by stored skip marker in delegate");
        return;
    }

    let mut any_incomplete = false;

    for (idx, (key_bytes, code_hash_bytes)) in legacy_targets.into_iter().enumerate() {
        let legacy_delegate_key = DelegateKey::new(key_bytes, CodeHash::new(code_hash_bytes));
        let entries = match fetch_legacy_delegate_entries(legacy_delegate_key, &current_keys).await
        {
            LegacyFetchOutcome::NotPresent => {
                info!("Legacy delegate #{idx} not present on node");
                continue;
            }
            LegacyFetchOutcome::Entries { entries, truncated } => {
                if truncated {
                    any_incomplete = true;
                }
                let has_key_vault = entries
                    .iter()
                    .any(|(k, _)| k.as_bytes() == SIGNING_KEYS_VAULT_STORAGE_KEY);
                if let Ok(mut present) = PRESENT_LEGACY_DELEGATES.lock() {
                    present.insert(key_bytes, has_key_vault);
                }
                entries
            }
        };

        if entries.is_empty() {
            continue;
        }
        info!(
            "Legacy delegate #{idx} returned {} secret(s) to check for migration",
            entries.len()
        );

        // Always process `signing_keys_vault_v1` before `boards_data` so a
        // scrubbed legacy board map can hydrate immediately from the vault.
        let mut entries = entries;
        entries.compact_sort_by_key(|(key, _)| {
            if key.as_bytes() == SIGNING_KEYS_VAULT_STORAGE_KEY {
                0u8
            } else if key.as_bytes() == BOARDS_STORAGE_KEY {
                2u8
            } else {
                1u8
            }
        });

        for (key, value) in entries {
            let key_bytes = key.as_bytes();
            if key_bytes == SKIP_LEGACY_STORAGE_KEY {
                continue;
            }

            // 0. Dedicated signing key vault (`signing_keys_vault_v1`): additive
            //    never-clobber merge so missing legacy keys are preserved.
            if key_bytes == SIGNING_KEYS_VAULT_STORAGE_KEY {
                match merge_legacy_key_vault(value).await {
                    Ok(updated) => {
                        if updated {
                            if let Some(ref mut set) = current_keys {
                                set.insert(SIGNING_KEYS_VAULT_STORAGE_KEY.to_vec());
                            }
                        }
                    }
                    Err(err) => {
                        warn!("Legacy signing_keys_vault_v1 merge failed: {err}");
                        any_incomplete = true;
                    }
                }
                continue;
            }

            // 1. Exported signing keys (`signing_key:<32-byte board_key>`).
            if let Some(board_key_slice) = key_bytes.strip_prefix(SIGNING_KEY_EXPORT_PREFIX) {
                if let (Ok(board_key), Ok(signing_key_bytes)) = (
                    <[u8; 32]>::try_from(board_key_slice),
                    <[u8; 32]>::try_from(value.as_slice()),
                ) {
                    match send_delegate_request(ChatDelegateRequestMsg::GetPublicKey { board_key })
                        .await
                    {
                        Ok(ChatDelegateResponseMsg::GetPublicKeyResponse {
                            public_key: None,
                            ..
                        }) => {
                            match send_delegate_request(ChatDelegateRequestMsg::StoreSigningKey {
                                board_key,
                                signing_key_bytes,
                            })
                            .await
                            {
                                Ok(ChatDelegateResponseMsg::StoreSigningKeyResponse {
                                    result: Ok(()),
                                    ..
                                }) => {
                                    info!("Migrated legacy signing key into current delegate");
                                }
                                Ok(other) => {
                                    warn!("Failed migrating legacy signing key: {other:?}");
                                    any_incomplete = true;
                                }
                                Err(err) => {
                                    warn!("Failed migrating legacy signing key: {err}");
                                    any_incomplete = true;
                                }
                            }
                        }
                        Ok(ChatDelegateResponseMsg::GetPublicKeyResponse {
                            public_key: Some(_),
                            ..
                        }) => {
                            // Never-clobber: current delegate already holds a signing key.
                        }
                        _ => {
                            any_incomplete = true;
                        }
                    }
                }
                continue;
            }

            // 2. Primary board map (`boards_data`): strict never-clobber.
            if key_bytes == BOARDS_STORAGE_KEY {
                match current_delegate_has_key(&current_keys, BOARDS_STORAGE_KEY).await {
                    Ok(true) => {
                        info!("Current delegate already holds boards_data; preserving current data");
                    }
                    Ok(false) => match migrate_legacy_boards_bytes(value).await {
                        Ok(did_migrate) => {
                            if did_migrate {
                                if let Some(ref mut set) = current_keys {
                                    set.insert(BOARDS_STORAGE_KEY.to_vec());
                                }
                            }
                        }
                        Err(err) => {
                            warn!("Legacy boards_data migration failed: {err}");
                            any_incomplete = true;
                        }
                    },
                    Err(err) => {
                        warn!("Could not check current boards_data before migration: {err}");
                        any_incomplete = true;
                    }
                }
                continue;
            }

            // 3. Owned images (`owned_images_data`): additive never-clobber merge.
            if key_bytes == OWNED_IMAGES_STORAGE_KEY {
                match current_delegate_has_key(&current_keys, OWNED_IMAGES_STORAGE_KEY).await {
                    Ok(true) => {
                        if let Err(err) = merge_legacy_owned_images(value).await {
                            warn!("Legacy owned_images merge failed: {err}");
                            any_incomplete = true;
                        }
                    }
                    Ok(false) => {
                        let value_for_ui = value.clone();
                        match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
                            key: key.clone(),
                            value,
                        })
                        .await
                        {
                            Ok(ChatDelegateResponseMsg::StoreResponse {
                                result: Ok(()), ..
                            }) => {
                                info!("Migrated legacy owned_images_data to current delegate");
                                if let Some(ref mut set) = current_keys {
                                    set.insert(OWNED_IMAGES_STORAGE_KEY.to_vec());
                                }
                                if let Ok(list) = fora_core::cbor_de::decode_slice::<                                    Vec<crate::board_data::OwnedImage>>(value_for_ui.as_slice())
                                {
                                    crate::util::defer(move || {
                                        crate::util::owned_images::apply_loaded(Some(list));
                                    });
                                }
                            }
                            other => {
                                warn!("Failed to migrate owned_images_data: {other:?}");
                                any_incomplete = true;
                            }
                        }
                    }
                    Err(err) => {
                        warn!("Could not probe current owned_images_data: {err}");
                        any_incomplete = true;
                    }
                }
                continue;
            }

            // 4. All other keys (pending_uploads_data, dm_ui_state_v1,
            //    member_favorites_v1, section_boards_data, search_index_data,
            //    dm_inbox_meta, and any future app keys): strict never-clobber copy.
            match current_delegate_has_key(&current_keys, key_bytes).await {
                Ok(true) => continue,
                Ok(false) => {
                    let value_for_ui = value.clone();
                    match send_delegate_request(ChatDelegateRequestMsg::StoreRequest {
                        key: key.clone(),
                        value,
                    })
                    .await
                    {
                        Ok(ChatDelegateResponseMsg::StoreResponse {
                            result: Ok(()), ..
                        }) => {
                            info!(
                                "Migrated legacy key {:?} to current delegate",
                                String::from_utf8_lossy(key_bytes)
                            );
                            if let Some(ref mut set) = current_keys {
                                set.insert(key_bytes.to_vec());
                            }
                            if key_bytes == PENDING_UPLOADS_STORAGE_KEY {
                                if let Some(store) =
                                    crate::util::pending_uploads::decode_store(&value_for_ui)
                                {
                                    crate::util::defer(move || {
                                        crate::util::pending_uploads::apply_store(Some(store));
                                    });
                                }
                            } else if key_bytes == DM_UI_STATE_STORAGE_KEY {
                                crate::util::defer(move || {
                                    crate::components::app::dm_inbox_contract::apply_persisted_ui_state(
                                        Some(value_for_ui),
                                    );
                                });
                            } else if key_bytes == MEMBER_FAVORITES_STORAGE_KEY {
                                crate::util::defer(move || {
                                    crate::components::members::apply_persisted_favorites(Some(
                                        value_for_ui,
                                    ));
                                });
                            } else if key_bytes == UI_PREFS_STORAGE_KEY {
                                crate::util::defer(move || {
                                    crate::components::app::apply_persisted_ui_prefs(Some(
                                        value_for_ui,
                                    ));
                                });
                            } else if key_bytes == IB_PREFS_STORAGE_KEY {
                                crate::util::defer(move || {
                                    crate::components::app::imageboard_contract::apply_persisted_ib_prefs(Some(
                                        value_for_ui,
                                    ));
                                });
                            } else if key_bytes == BOOKMARKS_FOLLOWS_STORAGE_KEY {
                                crate::util::defer(move || {
                                    crate::components::bookmarks_modal::apply_persisted_bookmarks_follows(Some(
                                        value_for_ui,
                                    ));
                                });
                            } else if key_bytes == TIME_MACHINE_STORAGE_KEY {
                                crate::util::defer(move || {
                                    crate::components::app::time_machine::apply_persisted_time_machine(Some(
                                        value_for_ui,
                                    ));
                                });
                            } else if key_bytes == IB_TIME_MACHINE_STORAGE_KEY {
                                crate::util::defer(move || {
                                    crate::components::app::ib_time_machine::apply_persisted_ib_time_machine(Some(
                                        value_for_ui,
                                    ));
                                });
                            } else if key_bytes == MEDIA_SHARES_STORAGE_KEY {
                                crate::util::defer(move || {
                                    crate::util::media_share::apply_persisted_media_shares(Some(
                                        value_for_ui,
                                    ));
                                });
                            } else if key_bytes == BTC_TIP_CACHE_STORAGE_KEY {
                                crate::util::defer(move || {
                                    crate::components::app::freenet_bitcoin::apply_persisted_btc_tip_cache(Some(
                                        value_for_ui,
                                    ));
                                });
                            } else if key_bytes == crate::util::hd_wallet::MASTER_SEED_STORAGE_KEY {
                                if let Some(parsed) =
                                    crate::util::hd_wallet::MasterSeedStoreV1::decode(&value_for_ui)
                                {
                                    let sync_on = parsed.vault_sync_enabled;
                                    crate::util::hd_wallet::cache_active_master_seed(Some(
                                        parsed.master_seed,
                                    ));
                                    crate::util::defer(move || {
                                        crate::util::hd_wallet::apply_loaded_hd_store(Some(parsed));
                                        if sync_on {
                                            crate::util::safe_spawn_local(async {
                                                let _ = crate::components::app::vault_contract::load_and_subscribe_vault().await;
                                            });
                                        }
                                    });
                                }
                            }
                        }
                        other => {
                            warn!(
                                "Failed to migrate legacy key {:?}: {other:?}",
                                String::from_utf8_lossy(key_bytes)
                            );
                            any_incomplete = true;
                        }
                    }
                }
                Err(err) => {
                    warn!(
                        "Could not probe current key {:?}: {err}",
                        String::from_utf8_lossy(key_bytes)
                    );
                    any_incomplete = true;
                }
            }
        }
    }

    if !any_incomplete {
        mark_legacy_migration_done();
        compact_older_legacy_delegates().await;
    } else {
        warn!("Legacy migration was incomplete or truncated; will retry on next startup");
    }
}

/// Compact `boards_data` and re-fetchable cache keys (`section_boards_data`,
/// `search_index_data`) on legacy delegate generations older than the single
/// newest rollback generation after data has been verified in the current
/// delegate. Keeps all keys and unrecoverable fields intact (never deleting
/// keys) while stripping bulky re-fetchable contract caches so hosted-node
/// per-user secret quotas (`--per-user-secret-quota`) are never exhausted
/// across upgrades.
pub async fn compact_older_legacy_delegates() {
    let present_map: HashMap<[u8; 32], bool> = PRESENT_LEGACY_DELEGATES
        .lock()
        .map(|guard| guard.clone())
        .unwrap_or_default();
    if present_map.is_empty() {
        return;
    }

    let legacy_targets: Vec<_> = LEGACY_DELEGATES
        .iter()
        .rev()
        .filter(|(key_bytes, _)| chat_delegate_key().bytes() != key_bytes.as_slice())
        .collect();
    // Keep the newest legacy generation intact as the rollback fallback.
    if legacy_targets.len() <= 1 {
        return;
    }

    let targets_to_compact: Vec<([u8; 32], [u8; 32], bool)> = legacy_targets
        .into_iter()
        .skip(1)
        .filter_map(|&(key_bytes, code_hash_bytes)| {
            present_map
                .get(&key_bytes)
                .copied()
                .map(|supports_vault| (key_bytes, code_hash_bytes, supports_vault))
        })
        .collect();
    if targets_to_compact.is_empty() {
        return;
    }

    let scrubbed_compact_bytes = if targets_to_compact.iter().any(|(_, _, v)| *v) {
        let mut boards_clone = BOARDS.peek().clone();
        if boards_clone.map.is_empty() {
            None
        } else {
            boards_clone.compact_for_legacy_archive();
            boards_clone.scrub_private_keys_for_storage();
            let mut buffer = Vec::new();
            ciborium::ser::into_writer(&boards_clone, &mut buffer)
                .ok()
                .map(|_| buffer)
        }
    } else {
        None
    };

    let mut empty_list_bytes = Vec::new();
    let _ = ciborium::ser::into_writer(&Vec::<()>::new(), &mut empty_list_bytes);

    for (idx, (key_bytes, code_hash_bytes, supports_vault)) in
        targets_to_compact.into_iter().enumerate()
    {
        let legacy_delegate_key = DelegateKey::new(key_bytes, CodeHash::new(code_hash_bytes));
        let mut entries_to_write: Vec<(&[u8], Vec<u8>)> = Vec::with_capacity(3);
        if supports_vault {
            if let Some(ref compact_bytes) = scrubbed_compact_bytes {
                entries_to_write.push((BOARDS_STORAGE_KEY, compact_bytes.clone()));
            }
        }
        entries_to_write.push((SECTION_BOARDS_STORAGE_KEY, empty_list_bytes.clone()));
        entries_to_write.push((SEARCH_INDEX_STORAGE_KEY, empty_list_bytes.clone()));

        for (storage_key, value) in entries_to_write {
            let request = ChatDelegateRequestMsg::StoreRequest {
                key: ChatDelegateKey::new(storage_key.to_vec()),
                value,
            };
            let mut payload = Vec::new();
            if ciborium::ser::into_writer(&request, &mut payload).is_err() {
                continue;
            }
            let app_msg = freenet_stdlib::prelude::ApplicationMessage::new(payload);
            let delegate_request = DelegateOp(DelegateRequest::ApplicationMessages {
                key: legacy_delegate_key.clone(),
                params: Parameters::from(Vec::<u8>::new()),
                inbound: vec![
                    freenet_stdlib::prelude::InboundDelegateMsg::ApplicationMessage(app_msg),
                ],
            });
            if let Err(e) = crate::components::app::send_client_request(delegate_request).await {
                info!(
                    "Skipping legacy delegate compaction #{idx} ({}): {e}",
                    String::from_utf8_lossy(storage_key)
                );
                break;
            }
        }
    }
}

#[cfg(test)]
mod legacy_registry_tests {
    use super::{chat_delegate_key, is_legacy_delegate_error, is_legacy_delegate_key};

    #[test]
    fn the_day1_delegate_is_not_treated_as_legacy() {
        let current = chat_delegate_key();
        assert!(!is_legacy_delegate_key(current.bytes()));
        let encoded = bs58::encode(current.bytes()).into_string();
        assert!(!is_legacy_delegate_error(&format!(
            "delegate {encoded} not found in store"
        )));
    }
}
