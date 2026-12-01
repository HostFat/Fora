use crate::components::app::{BOARDS, CURRENT_BOARD};
use dioxus::logger::tracing::{error, info, warn};
use dioxus::prelude::*;
use freenet_stdlib::client_api::ClientRequest::DelegateOp;
use freenet_stdlib::client_api::DelegateRequest;
use freenet_stdlib::prelude::{
    CodeHash, Delegate, DelegateCode, DelegateContainer, DelegateKey, DelegateWasmAPIVersion,
    Parameters,
};
use futures::channel::oneshot;
use futures::future::{select, Either};
use plaza_core::chat_delegate::{
    ChatDelegateKey, ChatDelegateRequestMsg, ChatDelegateResponseMsg, RequestId,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Mutex;

// Constant for the boards storage key
pub const BOARDS_STORAGE_KEY: &[u8] = b"boards_data";

/// Images this device uploaded, kept apart from the board map: the raw blob
/// state can reach 24 MiB and must not delay the board list at startup.
pub const OWNED_IMAGES_STORAGE_KEY: &[u8] = b"owned_images_data";
pub const SECTION_BOARDS_STORAGE_KEY: &[u8] = b"section_boards_data";
pub const SEARCH_INDEX_STORAGE_KEY: &[u8] = b"search_index_data";

/// Image uploads waiting in the composer, kept apart from the board map for
/// the same reason: the queued file bytes can reach 24 MiB.
pub const PENDING_UPLOADS_STORAGE_KEY: &[u8] = b"pending_uploads_data";

/// DM read watermarks, seen inbox entries, and peer metadata persisted in the
/// delegate so read status survives reloads inside Freenet's sandboxed iframe.
pub const DM_UI_STATE_STORAGE_KEY: &[u8] = b"dm_ui_state_v1";

/// Per-board favorite members persisted in the delegate so favorites survive
/// reloads inside Freenet's sandboxed iframe.
pub const MEMBER_FAVORITES_STORAGE_KEY: &[u8] = b"member_favorites_v1";

/// Set by the test reset page. The deployed shell runs the app in a sandboxed
/// frame with no same-origin storage, so a delegate key is the only place the
/// test can persist this choice across the reload.
pub const SKIP_LEGACY_STORAGE_KEY: &[u8] = b"skip_legacy_migration";

static SKIP_LEGACY: AtomicBool = AtomicBool::new(false);

pub fn skip_legacy_cached() -> bool {
    SKIP_LEGACY.load(Ordering::SeqCst)
}

pub(crate) fn set_skip_legacy_cached(value: bool) {
    SKIP_LEGACY.store(value, Ordering::SeqCst);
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
pub fn is_legacy_delegate_error(error_msg: &str) -> bool {
    let current = bs58::encode(chat_delegate_key().bytes()).into_string();
    LEGACY_DELEGATES.iter().any(|(dk, _)| {
        let encoded = bs58::encode(dk).into_string();
        encoded != current && error_msg.contains(&encoded)
    })
}

// Prefixes for different pending request types (disjoint per operation so
// overlapping Get/Store/Delete calls for the same storage key never collide).
const GET_PREFIX: &[u8] = b"__get:";
const STORE_PREFIX: &[u8] = b"__store:";
const DELETE_PREFIX: &[u8] = b"__delete:";
const LIST_REQUEST_KEY: &[u8] = b"__list_request__";
const SIGNING_KEY_PREFIX: &[u8] = b"__signing_key:";
const PUBLIC_KEY_PREFIX: &[u8] = b"__public_key:";
const SIGN_PREFIX: &[u8] = b"__sign:";

const CHAT_DELEGATE_WASM: &[u8] = crate::constants::CHAT_DELEGATE_WASM;

static CHAT_DELEGATE_KEY: std::sync::LazyLock<DelegateKey> = std::sync::LazyLock::new(|| {
    let delegate_code = DelegateCode::from(CHAT_DELEGATE_WASM.to_vec());
    let params = Parameters::from(Vec::<u8>::new());
    let delegate = Delegate::from((&delegate_code, &params));
    delegate.key().clone()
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

/// Registry for pending delegate requests.
/// Uses a FIFO queue per (operation, key) tagged with a unique waiter ID so
/// concurrent requests never overwrite or cancel each other on timeout/error.
static PENDING_REQUESTS: std::sync::LazyLock<
    Mutex<
        HashMap<
            Vec<u8>,
            std::collections::VecDeque<(u64, oneshot::Sender<ChatDelegateResponseMsg>)>,
        >,
    >,
> = std::sync::LazyLock::new(|| Mutex::new(HashMap::new()));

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
    let key_bytes = response_tracking_key(&response);
    complete_pending_request_bytes(&key_bytes, response)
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
        match sender.send(response) {
            Ok(()) => {
                info!(
                    "Completed pending request for key: {:?}",
                    String::from_utf8_lossy(key_bytes)
                );
                return true;
            }
            Err(unsent) => {
                // Waiter timed out and dropped its receiver; try next waiter in queue.
                response = unsent;
            }
        }
    }
}

pub async fn set_up_chat_delegate() -> Result<(), String> {
    let delegate = create_chat_delegate_container();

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
            // The response handler will process GetResponse and populate boards.
            fire_load_boards_request().await;
            fire_load_dm_ui_state_request().await;
            fire_load_member_favorites_request().await;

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
            wasm_bindgen_futures::spawn_local(async {
                for _ in 0..8 {
                    if *crate::components::app::BOARDS_LOADED.read() {
                        return;
                    }
                    futures_timer::Delay::new(std::time::Duration::from_millis(250)).await;
                }
                if !*crate::components::app::BOARDS_LOADED.read() {
                    info!("Boards load did not arrive, reading the store directly");
                    match load_boards_direct().await {
                        Ok(_) => {}
                        Err(error) => warn!("Direct board load failed: {error}"),
                    }
                }
            });

            // Retry auxiliary delegate reads if the initial Get raced registration,
            // then release the startup gate so unread badges never stay hidden.
            wasm_bindgen_futures::spawn_local(async {
                futures_timer::Delay::new(std::time::Duration::from_millis(2000)).await;
                if !crate::components::app::dm_inbox_contract::is_ui_state_loaded() {
                    fire_load_dm_ui_state_request().await;
                }
                if !crate::components::members::is_favorites_loaded() {
                    fire_load_member_favorites_request().await;
                }
                futures_timer::Delay::new(std::time::Duration::from_millis(3000)).await;
                if !crate::components::app::dm_inbox_contract::is_ui_state_loaded() {
                    crate::components::app::dm_inbox_contract::apply_persisted_ui_state(None);
                }
                if !crate::components::members::is_favorites_loaded() {
                    crate::components::members::apply_persisted_favorites(None);
                }
            });

            Ok(())
        }
        Err(e) => Err(format!("Failed to register chat delegate: {}", e)),
    }
}

/// Fire a delegate request without waiting for the response. The response is
/// handled by the response_handler through the message loop, so this is safe
/// to call from inside it. Returns whether the request reached the node.
async fn fire_delegate_request(request: ChatDelegateRequestMsg) -> bool {
    // Serialize and send the request without waiting for response
    let mut payload = Vec::new();
    if let Err(e) = ciborium::ser::into_writer(&request, &mut payload) {
        error!("Failed to serialize delegate request: {}", e);
        return false;
    }

    let delegate_key = chat_delegate_key();

    let app_msg = freenet_stdlib::prelude::ApplicationMessage::new(payload);

    let delegate_request = DelegateOp(DelegateRequest::ApplicationMessages {
        key: delegate_key,
        params: Parameters::from(Vec::<u8>::new()),
        inbound: vec![freenet_stdlib::prelude::InboundDelegateMsg::ApplicationMessage(app_msg)],
    });

    // Send without waiting for response
    let api_result = crate::components::app::send_client_request(delegate_request).await;

    if let Err(e) = api_result {
        error!("Failed to send delegate request: {}", e);
        false
    } else {
        info!("Delegate request sent, response will be handled by message loop");
        true
    }
}

/// Fire a request to load boards from delegate storage without waiting for response.
async fn fire_load_boards_request() {
    info!("Firing request to load boards from delegate storage");
    let _ = fire_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
    })
    .await;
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

/// True while a reset deletes the local stores; saves must not rewrite them.
pub(crate) static LOCAL_RESET: AtomicBool = AtomicBool::new(false);

/// Delete the local board list and image index. The boards stay on the
/// network; this only clears this device.
///
/// The deletes are fire-and-forget; a short wait lets the delegate process
/// them before the reload starts a fresh Get for the same keys. `skip_legacy`
/// is set by the test reset so the legacy delegates are not migrated back.
pub async fn reset_local_data(skip_legacy: bool) -> Result<(), String> {
    LOCAL_RESET.store(true, Ordering::SeqCst);
    for key in [
        BOARDS_STORAGE_KEY,
        OWNED_IMAGES_STORAGE_KEY,
        PENDING_UPLOADS_STORAGE_KEY,
        SECTION_BOARDS_STORAGE_KEY,
        SEARCH_INDEX_STORAGE_KEY,
        DM_UI_STATE_STORAGE_KEY,
        MEMBER_FAVORITES_STORAGE_KEY,
    ] {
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

/// Load boards from the delegate storage (with response waiting - use outside message loop only)
#[allow(dead_code)]
pub async fn load_boards_from_delegate() -> Result<(), String> {
    info!("Loading boards from delegate storage");

    // Create a get request for the boards data
    let request = ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
    };

    // Send the request to the delegate
    match send_delegate_request(request).await {
        Ok(_) => {
            info!("Sent request to load boards from delegate");
            Ok(())
        }
        Err(e) => {
            warn!("Failed to load boards from delegate: {}", e);
            // Don't fail the app if we can't load boards
            Ok(())
        }
    }
}

/// Serializes delegate saves. A Store and a Get share the pending-request key
/// `boards_data`, so two overlapping saves would drop one response
/// ("Response channel was cancelled"). A save requested while one runs is
/// repeated once after it finishes.
static SAVE_RUNNING: AtomicBool = AtomicBool::new(false);
static SAVE_AGAIN: AtomicBool = AtomicBool::new(false);

/// Set while a save reads the stored map before writing. The response handler
/// must not run the startup load path for that read.
pub(crate) static BOARDS_READ_FOR_MERGE: AtomicBool = AtomicBool::new(false);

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
    let response = send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
    })
    .await?;
    let bytes = match response {
        ChatDelegateResponseMsg::GetResponse { value: Some(bytes), .. } => bytes,
        _ => {
            *crate::components::app::BOARDS_LOADED.write() = true;
            return Ok(0);
        }
    };
    let boards = crate::board_data::Boards::decode(bytes.as_slice())
        .ok_or("The stored board map does not decode")?;
    let count = boards.map.len();
    if count == 0 && !crate::components::app::BOARDS.read().map.is_empty() {
        info!("Ignoring an empty direct board load over a non-empty map");
        *crate::components::app::BOARDS_LOADED.write() = true;
        return Ok(0);
    }

    if count > 0 {
        *crate::components::app::DELEGATE_HAD_BOARDS.write() = true;
        mark_legacy_migration_done();
    }

    let had_legacy_images = !boards.owned_images.is_empty();
    let had_legacy_pending = boards
        .map
        .values()
        .any(|board| !board.pending_uploads.is_empty());
    let board_keys: Vec<_> = boards.map.keys().copied().collect();
    let signing_keys: Vec<_> = boards
        .map
        .iter()
        .map(|(key, board_data)| (*key, board_data.board_key(), board_data.self_sk.clone()))
        .collect();
    let states_for_put: Vec<(ed25519_dalek::VerifyingKey, plaza_core::ChatBoardStateV1)> = boards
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
                    == plaza_core::board_state::privacy::PrivacyMode::Private
                {
                    let owner_vk = board_data.owner_vk;
                    let extra_keys: Vec<ed25519_dalek::SigningKey> = profiles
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

    let migrations = crate::components::app::BOARDS.read().migrated_boards.len();
    info!("Direct board load complete: {count} board(s), {migrations} migration(s)");

    // Load auxiliary data (images, pending uploads) in the background.
    wasm_bindgen_futures::spawn_local(async {
        fire_load_owned_images_request().await;
        fire_load_pending_uploads_request().await;
    });

    crate::components::app::document_title::update_document_title();

    // Migrate signing keys to delegate for loaded boards.
    for (board_key, delegate_board_key, signing_key) in signing_keys {
        wasm_bindgen_futures::spawn_local(async move {
            let migrated =
                crate::signing::migrate_signing_key(delegate_board_key, &signing_key).await;
            if migrated {
                crate::util::defer(move || {
                    BOARDS.with_mut(|boards| {
                        if let Some(board_data) = boards.map.get_mut(&board_key) {
                            board_data.key_migrated_to_delegate = true;
                        }
                    });
                });
            }
        });
    }

    // Mark initial sync complete, register in SYNC_INFO, republish and subscribe.
    for board_key in board_keys {
        crate::components::app::notifications::mark_initial_sync_complete(&board_key);
        crate::components::app::sync_info::SYNC_INFO.with_mut(|sync_info| {
            sync_info.register_new_board(board_key);
            sync_info.update_sync_status(
                &board_key,
                crate::components::app::sync_info::BoardSyncStatus::Subscribing,
            );
        });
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
        }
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

    wasm_bindgen_futures::spawn_local(async {
        futures_timer::Delay::new(std::time::Duration::from_millis(1500)).await;
        let _ = crate::components::app::freenet_api::board_synchronizer::send_upgrade_pointers()
            .await;
    });
    Ok(count)
}

/// Check the delegate copy really contains these boards after an import.
pub async fn stored_boards_contain(
    keys: &[ed25519_dalek::VerifyingKey],
) -> Result<bool, String> {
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
    let boards_data = {
        let mut boards_clone = BOARDS.read().clone();
        boards_clone.current_board_key = CURRENT_BOARD.read().owner_key;
        let unsynced = crate::components::app::NEEDS_SYNC.read().clone();
        boards_clone.compact_for_delegate_storage(&unsynced);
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

pub async fn save_boards_to_delegate() -> Result<(), String> {
    if SAVE_RUNNING.swap(true, Ordering::SeqCst) {
        SAVE_AGAIN.store(true, Ordering::SeqCst);
        return Ok(());
    }
    let mut result;
    loop {
        result = save_boards_once().await;
        SAVE_RUNNING.store(false, Ordering::SeqCst);
        // No await between these atomics, so no other task can interleave.
        if !SAVE_AGAIN.swap(false, Ordering::SeqCst) {
            return result;
        }
        SAVE_RUNNING.store(true, Ordering::SeqCst);
    }
}

async fn save_boards_once() -> Result<(), String> {
    // A reset is deleting the stores; a save now would put them back.
    if LOCAL_RESET.load(Ordering::SeqCst) {
        info!("Skipping delegate save during reset");
        return Ok(());
    }
    {
        let boards = BOARDS.read();
        if boards.map.is_empty() && boards.removed.is_empty() {
            // An empty map with no removal tombstones is never a valid
            // incremental state: it is either the result of a load race or a
            // reset. Writing it would wipe the board store (seen after a
            // profile switch).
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
    if !*crate::components::app::BOARDS_LOADED.read() {
        info!("Skipping delegate save: boards not loaded yet");
        return Ok(());
    }

    // Never replace real stored boards with an empty map unless explicit
    // removal tombstones explain why the map is empty (e.g. deleting the last
    // board). Otherwise something rejected them and overwriting would destroy
    // the user's data for good.
    if *crate::components::app::DELEGATE_HAD_BOARDS.read() {
        let boards = BOARDS.read();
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

    // Get the current boards data - clone the data to avoid holding the read lock
    let boards_data = {
        let mut boards_clone = BOARDS.read().clone();
        // Include the current board selection
        boards_clone.current_board_key = CURRENT_BOARD.read().owner_key;
        let unsynced = crate::components::app::NEEDS_SYNC.read().clone();
        boards_clone.compact_for_delegate_storage(&unsynced);
        let mut buffer = Vec::new();
        ciborium::ser::into_writer(&boards_clone, &mut buffer)
            .map_err(|e| format!("Failed to serialize boards: {}", e))?;
        buffer
    };

    // Create a store request for the boards data
    let request = ChatDelegateRequestMsg::StoreRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
        value: boards_data,
    };

    // Send the request to the delegate
    match send_delegate_request(request).await {
        Ok(ChatDelegateResponseMsg::StoreResponse { result, .. }) => result,
        Ok(other) => Err(format!("Unexpected response: {:?}", other)),
        Err(e) => Err(e),
    }
}

/// Add boards that another tab stored but this one never loaded. Local entries
/// win: they may hold changes this tab has not saved yet.
async fn merge_stored_boards() {
    BOARDS_READ_FOR_MERGE.store(true, Ordering::SeqCst);
    let stored = match send_delegate_request(ChatDelegateRequestMsg::GetRequest {
        key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
    })
    .await
    {
        Ok(ChatDelegateResponseMsg::GetResponse {
            value: Some(bytes), ..
        }) => crate::board_data::Boards::decode(bytes.as_slice()),
        _ => None,
    };
    BOARDS_READ_FOR_MERGE.store(false, Ordering::SeqCst);

    let Some(stored) = stored else {
        return;
    };
    let mut added = 0usize;
    BOARDS.with_mut(|boards| {
        for key in stored.removed {
            // A board re-added in this session (import or rejoin) must not be
            // tombstoned again by the copy another tab stored; the next load
            // would drop it.
            if boards.map.contains_key(&key) || boards.removed.contains(&key) {
                continue;
            }
            boards.removed.push(key);
        }
        for (key, board) in stored.map {
            // A board another tab left must not come back through this save.
            if boards.removed.contains(&key) {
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

fn create_chat_delegate_container() -> DelegateContainer {
    let delegate_code = DelegateCode::from(CHAT_DELEGATE_WASM.to_vec());
    let params = Parameters::from(Vec::<u8>::new());
    let delegate = Delegate::from((&delegate_code, &params));
    DelegateContainer::Wasm(DelegateWasmAPIVersion::V1(delegate))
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
            Ok(resp) => {
                info!("Received delegate response: {}", describe_response(&resp));
                Ok(resp)
            }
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

/// localStorage key to track whether legacy migration has been attempted
#[allow(dead_code)]
const LEGACY_MIGRATION_FLAG: &str = "freetalk_legacy_migration_done";

/// Check if legacy migration has already been done (via localStorage)
fn is_legacy_migration_done() -> bool {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                return storage
                    .get_item(LEGACY_MIGRATION_FLAG)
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

/// Mark legacy migration as done in localStorage
pub fn mark_legacy_migration_done() {
    #[cfg(target_arch = "wasm32")]
    {
        if let Some(window) = web_sys::window() {
            if let Ok(Some(storage)) = window.local_storage() {
                if let Err(e) = storage.set_item(LEGACY_MIGRATION_FLAG, "true") {
                    warn!("Failed to set legacy migration flag: {:?}", e);
                } else {
                    info!("Legacy migration marked as done");
                }
            }
        }
    }
}

/// Guard to prevent repeated legacy migration attempts within the same session.
/// The migration is fire-and-forget: if the legacy delegates don't exist on the node,
/// the node returns "delegate not found" errors that never reach the response handler's
/// success path, so `mark_legacy_migration_done()` is never called. Without this guard,
/// every WebSocket reconnect would re-fire all legacy delegate requests, creating a
/// tight error spam loop.
static LEGACY_MIGRATION_ATTEMPTED: AtomicBool = AtomicBool::new(false);
static LEGACY_MIGRATION_PENDING: AtomicUsize = AtomicUsize::new(0);

/// Record that one legacy delegate request returned empty or not-found.
/// Marks legacy migration done only once all queried legacy delegates have responded.
pub fn note_legacy_migration_response_empty() {
    let prev = LEGACY_MIGRATION_PENDING
        .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |v| v.checked_sub(1));
    if prev == Ok(1) {
        mark_legacy_migration_done();
    }
}

/// Fire requests to load boards from all known legacy delegates (fire and forget).
/// If any legacy delegate has board data, the response handler will migrate it.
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
                    .get_item("plaza-skip-legacy")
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
    // Check if migration has already been done (persistent across sessions)
    if is_legacy_migration_done() {
        info!("Legacy migration already done, skipping");
        return;
    }

    // Only attempt migration once per session to avoid error spam on reconnect.
    // If the legacy delegates aren't installed, retrying won't help.
    if LEGACY_MIGRATION_ATTEMPTED.swap(true, Ordering::Relaxed) {
        info!("Legacy migration already attempted this session, skipping");
        return;
    }

    let legacy_targets: Vec<_> = LEGACY_DELEGATES
        .iter()
        .enumerate()
        .filter(|(_, (key_bytes, _))| chat_delegate_key().bytes() != key_bytes.as_slice())
        .collect();

    if legacy_targets.is_empty() {
        mark_legacy_migration_done();
        return;
    }

    info!(
        "Attempting to migrate data from {} legacy delegate(s)",
        legacy_targets.len()
    );
    LEGACY_MIGRATION_PENDING.store(legacy_targets.len(), Ordering::SeqCst);

    for (i, (key_bytes, code_hash_bytes)) in legacy_targets {
        let legacy_code_hash = CodeHash::new(*code_hash_bytes);
        let legacy_delegate_key = DelegateKey::new(*key_bytes, legacy_code_hash);

        let request = ChatDelegateRequestMsg::GetRequest {
            key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
        };

        let mut payload = Vec::new();
        if let Err(e) = ciborium::ser::into_writer(&request, &mut payload) {
            error!("Failed to serialize legacy migration request #{}: {}", i, e);
            note_legacy_migration_response_empty();
            continue;
        }

        let app_msg = freenet_stdlib::prelude::ApplicationMessage::new(payload);

        let delegate_request = DelegateOp(DelegateRequest::ApplicationMessages {
            key: legacy_delegate_key,
            params: Parameters::from(Vec::<u8>::new()),
            inbound: vec![freenet_stdlib::prelude::InboundDelegateMsg::ApplicationMessage(app_msg)],
        });

        let api_result = crate::components::app::send_client_request(delegate_request).await;

        match api_result {
            Ok(_) => info!("Legacy migration request #{} sent", i),
            Err(e) => {
                info!(
                    "Could not send legacy migration request #{} (expected if delegate not present): {}",
                    i, e
                );
                note_legacy_migration_response_empty();
            }
        }
    }
}

/// Compact `b"boards"` on legacy delegate generations older than the single
/// newest rollback generation (`index >= 1`) after data has been verified in
/// the current delegate. Keeps all keys and unrecoverable fields intact while
/// stripping bulky re-fetchable contract caches so hosted-node secret quotas
/// are never exhausted across upgrades.
pub async fn compact_older_legacy_delegates() {
    let legacy_targets: Vec<_> = LEGACY_DELEGATES
        .iter()
        .filter(|(key_bytes, _)| chat_delegate_key().bytes() != key_bytes.as_slice())
        .collect();
    // Keep the newest legacy generation intact as the rollback fallback.
    if legacy_targets.len() <= 1 {
        return;
    }
    let compact_bytes = {
        let mut boards_clone = BOARDS.read().clone();
        if boards_clone.map.is_empty() {
            return;
        }
        boards_clone.compact_for_legacy_archive();
        let mut buffer = Vec::new();
        if ciborium::ser::into_writer(&boards_clone, &mut buffer).is_err() {
            return;
        }
        buffer
    };

    for (idx, (key_bytes, code_hash_bytes)) in legacy_targets.into_iter().skip(1).enumerate() {
        let legacy_delegate_key = DelegateKey::new(*key_bytes, CodeHash::new(*code_hash_bytes));
        let request = ChatDelegateRequestMsg::StoreRequest {
            key: ChatDelegateKey::new(BOARDS_STORAGE_KEY.to_vec()),
            value: compact_bytes.clone(),
        };
        let mut payload = Vec::new();
        if ciborium::ser::into_writer(&request, &mut payload).is_err() {
            continue;
        }
        let app_msg = freenet_stdlib::prelude::ApplicationMessage::new(payload);
        let delegate_request = DelegateOp(DelegateRequest::ApplicationMessages {
            key: legacy_delegate_key,
            params: Parameters::from(Vec::<u8>::new()),
            inbound: vec![freenet_stdlib::prelude::InboundDelegateMsg::ApplicationMessage(app_msg)],
        });
        if let Err(e) = crate::components::app::send_client_request(delegate_request).await {
            debug!("Skipping legacy delegate compaction #{idx}: {e}");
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
