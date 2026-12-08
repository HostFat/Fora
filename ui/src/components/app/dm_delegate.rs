//! Client for the `fora-dm` delegate.
//!
//! The delegate owns the DM identity seed, device seeds and conversation keys.
//! This module registers it, correlates request/response envelopes and exposes
//! the operations the DM UI will use.

use crate::components::app::{BOARDS, CURRENT_BOARD};
use dioxus::logger::tracing::{debug, error, info, warn};
use dioxus::prelude::{Global, GlobalSignal, ReadableExt};
use freenet_stdlib::client_api::ClientRequest::DelegateOp;
use freenet_stdlib::client_api::DelegateRequest;
use freenet_stdlib::prelude::{
    ApplicationMessage, CodeHash, DelegateContainer, DelegateKey, DelegateWasmAPIVersion,
    InboundDelegateMsg, Parameters,
};
use futures::channel::oneshot;
use futures::future::{select, Either};
use fora_dm_core::delegate::{
    DmDelegateEnvelope, DmDelegateRequestMsg, DmDelegateResponseMsg,
};
use fora_dm_core::{
    derive_identity_seed, identity_id_from_seed, AuthorizedDmMessage, DmDevice, DmIdentityId,
    VerifyingKeySet,
};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{LazyLock, Mutex};

// The cipher material is wire-visible and must stay stable across builds so
// the delegate's secret store stays readable. This is the same pair used by
// the board delegate; the delegate key namespaces the storage.
const DEFAULT_CIPHER: [u8; 32] = [
    0, 24, 22, 150, 112, 207, 24, 65, 182, 161, 169, 227, 66, 182, 237, 215, 206, 164, 58, 161, 64,
    108, 157, 195, 0, 0, 0, 0, 0, 0, 0, 0,
];
const DEFAULT_NONCE: [u8; 24] = [
    57, 18, 79, 116, 63, 134, 93, 39, 208, 161, 156, 229, 222, 247, 111, 79, 210, 126, 127, 55,
    224, 150, 139, 80,
];

static REQUEST_ID: AtomicU64 = AtomicU64::new(1);
static ENSURE_RUNNING: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static ENSURE_DIRTY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static DELEGATE_READY: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);
static LEGACY_DM_MIGRATION_ATTEMPTED: std::sync::atomic::AtomicBool =
    std::sync::atomic::AtomicBool::new(false);

type PendingDmDelegateWaiter = (
    [u8; 32],
    oneshot::Sender<Result<DmDelegateResponseMsg, String>>,
);
static PENDING: LazyLock<Mutex<HashMap<u64, PendingDmDelegateWaiter>>> =
    LazyLock::new(|| Mutex::new(HashMap::new()));
static LAST_ENSURED_PROFILE: LazyLock<Mutex<Option<[u8; 32]>>> =
    LazyLock::new(|| Mutex::new(None));

static DELEGATE_KEY: LazyLock<DelegateKey> = LazyLock::new(|| {
    crate::constants::delegate_key_for(
        crate::constants::WasmAsset::DmDelegate,
        Parameters::from(Vec::<u8>::new()),
    )
});

const ACTIVE_IDENTITY_STORAGE_KEY: &str = "fora_dm_active_identity_v1";

/// The active DM identity survives a reload even when the app opens directly
/// on a join route, where no board is selected. Only the public identity id is
/// stored, never a signing seed.
pub static ACTIVE_IDENTITY_OVERRIDE: GlobalSignal<Option<DmIdentityId>> = Global::new(|| {
    let value = web_sys::window()
        .and_then(|window| window.local_storage().ok().flatten())
        .and_then(|storage| storage.get_item(ACTIVE_IDENTITY_STORAGE_KEY).ok().flatten())?;
    let bytes = bs58::decode(value).into_vec().ok()?;
    <[u8; 32]>::try_from(bytes.as_slice()).ok()
});

pub fn active_identity_for_ops() -> Option<DmIdentityId> {
    identity_id_for_active_profile().or(*ACTIVE_IDENTITY_OVERRIDE.read())
}

fn remember_active_identity(identity: DmIdentityId) {
    *ACTIVE_IDENTITY_OVERRIDE.write() = Some(identity);
    if let Some(storage) = web_sys::window()
        .and_then(|window| window.local_storage().ok().flatten())
    {
        let _ = storage.set_item(
            ACTIVE_IDENTITY_STORAGE_KEY,
            &bs58::encode(identity).into_string(),
        );
    }
}

async fn delegate_container() -> Result<DelegateContainer, String> {
    let code =
        crate::constants::load_delegate_code(crate::constants::WasmAsset::DmDelegate).await?;
    let params = Parameters::from(Vec::<u8>::new());
    let delegate = freenet_stdlib::prelude::Delegate::from((&code, &params));
    Ok(DelegateContainer::Wasm(DelegateWasmAPIVersion::V1(delegate)))
}

pub fn is_dm_delegate_key(bytes: &[u8]) -> bool {
    DELEGATE_KEY.bytes() == bytes
}

include!(concat!(env!("OUT_DIR"), "/legacy_dm_delegates.rs"));

/// True for a DM delegate generation recorded before the one in this build.
pub fn is_legacy_dm_delegate_key(bytes: &[u8]) -> bool {
    LEGACY_DM_DELEGATES
        .iter()
        .any(|(key, _)| key.as_slice() == bytes && !is_dm_delegate_key(bytes))
}

/// Fail any pending request aimed at a legacy DM delegate named in `error_msg`
/// so migration moves on immediately instead of waiting for the 30s timeout.
pub fn fail_pending_for_legacy_dm_error(error_msg: &str) -> bool {
    let current = bs58::encode(DELEGATE_KEY.bytes()).into_string();
    let matched_keys: Vec<[u8; 32]> = LEGACY_DM_DELEGATES
        .iter()
        .filter_map(|(key, _)| {
            let encoded = bs58::encode(key).into_string();
            (encoded != current && error_msg.contains(&encoded)).then_some(*key)
        })
        .collect();
    if matched_keys.is_empty() {
        return false;
    }
    if let Ok(mut pending) = PENDING.lock() {
        let ids: Vec<u64> = pending
            .iter()
            .filter_map(|(id, (target_key, _))| {
                matched_keys.contains(target_key).then_some(*id)
            })
            .collect();
        for id in ids {
            if let Some((_, sender)) = pending.remove(&id) {
                let _ = sender.send(Ok(DmDelegateResponseMsg::Error {
                    message: "legacy DM delegate not found".to_string(),
                }));
            }
        }
    }
    true
}

/// Fail all in-flight DM delegate requests immediately (e.g. when the
/// WebSocket connection drops) so callers do not hang until timeout.
pub fn fail_all_pending(reason: &str) {
    let waiters: Vec<oneshot::Sender<Result<DmDelegateResponseMsg, String>>> = {
        let mut pending = PENDING.lock().unwrap_or_else(|e| e.into_inner());
        pending.drain().map(|(_, (_, tx))| tx).collect()
    };
    for tx in waiters {
        let _ = tx.send(Err(reason.to_string()));
    }
}

pub fn complete_dm_pending(request_id: u64, response: DmDelegateResponseMsg) -> bool {
    if let DmDelegateResponseMsg::Error { ref message } = response {
        crate::components::app::report_if_kek_degraded(message);
    }
    let Ok(mut pending) = PENDING.lock() else {
        return false;
    };
    let Some((_, sender)) = pending.remove(&request_id) else {
        return false;
    };
    sender.send(Ok(response)).is_ok()
}

/// Register the delegate. Safe to call on every reconnect; the node treats an
/// existing registration idempotently.
pub async fn set_up_dm_delegate() -> Result<(), String> {
    let delegate = delegate_container().await?;
    let result = crate::components::app::send_client_request(DelegateOp(
        DelegateRequest::RegisterDelegate {
            delegate,
            cipher: DEFAULT_CIPHER,
            nonce: DEFAULT_NONCE,
        },
    ))
    .await;
    result.map_err(|error| format!("register DM delegate: {error}"))?;
    DELEGATE_READY.store(true, Ordering::SeqCst);
    info!("DM delegate registered");

    // Migrate any older DM delegate before creating a fresh identity/device so
    // imported keys win without racing initialization. Both run in the
    // background because they need the response loop to be free.
    wasm_bindgen_futures::spawn_local(async {
        fire_legacy_dm_migration().await;
        for attempt in 0..6 {
            if attempt > 0 {
                crate::util::sleep(std::time::Duration::from_millis(400)).await;
            }
            match ensure_identity_and_device().await {
                Ok(()) => {
                    if active_identity_for_ops().is_some() {
                        let _ = crate::components::app::dm_contract::load_conversations().await;
                        crate::components::app::dm_inbox_contract::ensure_own_inbox_loaded().await;
                    }
                    return;
                }
                Err(error) => warn!("DM delegate not ready (attempt {attempt}): {error}"),
            }
        }
        error!("DM delegate did not become ready");
    });
    Ok(())
}

/// Initialize the identity for the active profile and create one device when
/// the delegate has none.
pub async fn ensure_identity_and_device() -> Result<(), String> {
    let Some(profile_seed) = active_profile_seed() else {
        info!("DM identity: no active profile yet");
        return Ok(());
    };
    if LAST_ENSURED_PROFILE
        .lock()
        .map(|ensured| *ensured == Some(profile_seed))
        .unwrap_or(false)
    {
        return Ok(());
    }
    info!("DM identity: initializing for the active profile");
    let identity_seed = derive_identity_seed(&profile_seed);
    let identity = identity_id_from_seed(&identity_seed);
    remember_active_identity(identity);
    match send_request(DmDelegateRequestMsg::InitIdentity { identity_seed }).await? {
        DmDelegateResponseMsg::Ok => {}
        DmDelegateResponseMsg::Error { message } => {
            return Err(format!("init DM identity: {message}"));
        }
        other => return Err(format!("unexpected InitIdentity response: {other:?}")),
    }

    ensure_device_for_identity(identity).await?;
    if let Ok(mut ensured) = LAST_ENSURED_PROFILE.lock() {
        *ensured = Some(profile_seed);
    }
    Ok(())
}

/// Ensure a specific board/profile signing seed's DM identity and an active
/// device exist in `dm-delegate` **without** touching `ACTIVE_IDENTITY_OVERRIDE`
/// or `LAST_ENSURED_PROFILE` (which belong to the currently viewed active
/// board/profile).
pub async fn ensure_identity_and_device_for_seed(
    profile_seed: [u8; 32],
) -> Result<DmIdentityId, String> {
    let identity_seed = derive_identity_seed(&profile_seed);
    let identity = identity_id_from_seed(&identity_seed);
    if let Ok(devices) = list_devices(identity).await {
        if devices.iter().any(|d| d.revoked_at.is_none()) {
            return Ok(identity);
        }
    }
    match send_request(DmDelegateRequestMsg::InitIdentity { identity_seed }).await? {
        DmDelegateResponseMsg::Ok => {}
        DmDelegateResponseMsg::Error { message } => {
            return Err(format!("init DM identity: {message}"));
        }
        other => return Err(format!("unexpected InitIdentity response: {other:?}")),
    }
    let device_result = ensure_device_for_identity(identity).await;
    // Always restore the delegate's `active_identity` to the currently viewed active
    // profile if it differs — even when `ensure_device_for_identity` fails — so
    // standalone `GetActiveIdentity` lookups are never left pointing at a background board.
    if let Some(active_seed) = active_profile_seed_peek() {
        if active_seed != profile_seed {
            let active_identity_seed = derive_identity_seed(&active_seed);
            let _ = send_request(DmDelegateRequestMsg::InitIdentity {
                identity_seed: active_identity_seed,
            })
            .await;
        }
    }
    device_result?;
    Ok(identity)
}

/// Ensure the delegate has an active device for an identity. Useful on a join
/// route where only the identity id is available.
pub async fn ensure_device_for_identity(identity: DmIdentityId) -> Result<(), String> {
    let devices = match send_request(DmDelegateRequestMsg::ListDevices { identity }).await? {
        DmDelegateResponseMsg::Devices { devices } => devices,
        DmDelegateResponseMsg::Error { message } => {
            return Err(format!("list DM devices: {message}"));
        }
        other => return Err(format!("unexpected ListDevices response: {other:?}")),
    };
    info!("DM identity: {} device(s) registered", devices.len());
    if devices
        .iter()
        .any(|device| device.device.revoked_at.is_none())
    {
        info!("DM device already present");
        return Ok(());
    }

    let mut signing_seed = [0u8; 32];
    OsRng.fill_bytes(&mut signing_seed);
    let mut kem_seed = [0u8; 32];
    OsRng.fill_bytes(&mut kem_seed);
    let created_at = chrono::Utc::now().timestamp_millis();
    match send_request(DmDelegateRequestMsg::CreateDevice {
        identity,
        label: "This browser".to_string(),
        signing_seed,
        kem_seed,
        created_at,
    })
    .await?
    {
        DmDelegateResponseMsg::DeviceCreated { .. } => {
            info!("DM device created");
            Ok(())
        }
        DmDelegateResponseMsg::Error { message } => Err(format!("create DM device: {message}")),
        other => Err(format!("unexpected CreateDevice response: {other:?}")),
    }
}

fn active_profile_seed() -> Option<[u8; 32]> {
    let boards = BOARDS.read();
    let current = CURRENT_BOARD
        .read()
        .owner_key
        .or(boards.current_board_key);
    let board = current
        .and_then(|key| boards.map.get(&key))
        .filter(|board| !board.spectator)
        .or_else(|| boards.map.values().find(|board| !board.spectator));
    let profile = board.and_then(|board| boards.profile_for_board(board)).cloned();
    if let Some(profile) = &profile {
        debug!("DM active profile: {}", profile.name);
    }
    profile
        .map(|profile| profile.signing_key.to_bytes())
        .or_else(|| board.map(|board| board.self_sk.to_bytes()))
}

fn active_profile_seed_peek() -> Option<[u8; 32]> {
    let boards = BOARDS.peek();
    let current = CURRENT_BOARD
        .peek()
        .owner_key
        .or(boards.current_board_key);
    let board = current
        .and_then(|key| boards.map.get(&key))
        .filter(|board| !board.spectator)
        .or_else(|| boards.map.values().find(|board| !board.spectator));
    let profile = board.and_then(|board| boards.profile_for_board(board)).cloned();
    profile
        .map(|profile| profile.signing_key.to_bytes())
        .or_else(|| board.map(|board| board.self_sk.to_bytes()))
}

/// Send one request and wait for its correlated response.
pub async fn send_request(
    request: DmDelegateRequestMsg,
) -> Result<DmDelegateResponseMsg, String> {
    send_request_to(DELEGATE_KEY.clone(), request).await
}

async fn send_request_to(
    key: DelegateKey,
    request: DmDelegateRequestMsg,
) -> Result<DmDelegateResponseMsg, String> {
    let request_id = REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let envelope = DmDelegateEnvelope {
        request_id,
        request,
    };
    let mut payload = Vec::new();
    ciborium::ser::into_writer(&envelope, &mut payload)
        .map_err(|error| format!("serialize DM request: {error}"))?;

    let (sender, receiver) = oneshot::channel();
    let target_key: [u8; 32] = key.bytes().try_into().unwrap_or_default();
    {
        let mut pending = PENDING
            .lock()
            .map_err(|error| format!("lock DM pending: {error}"))?;
        pending.insert(request_id, (target_key, sender));
    }

    let app_msg = ApplicationMessage::new(payload);
    let request = DelegateOp(DelegateRequest::ApplicationMessages {
        key,
        params: Parameters::from(Vec::<u8>::new()),
        inbound: vec![InboundDelegateMsg::ApplicationMessage(app_msg)],
    });
    let send_result = crate::components::app::send_client_request(request).await;
    if let Err(error) = send_result {
        if let Ok(mut pending) = PENDING.lock() {
            pending.remove(&request_id);
        }
        return Err(format!("send DM request: {error}"));
    }

    let timeout = Box::pin(crate::util::sleep(std::time::Duration::from_secs(30)));
    match select(receiver, timeout).await {
        Either::Left((Ok(response), _)) => response,
        Either::Left((Err(_), _)) => Err("DM response channel cancelled".to_string()),
        Either::Right(_) => {
            if let Ok(mut pending) = PENDING.lock() {
                pending.remove(&request_id);
            }
            Err("DM delegate request timed out".to_string())
        }
    }
}

/// Ask each previous DM delegate (newest generation first) for its backup and
/// import what it returns using never-clobber merge semantics.
/// The current generation is skipped. Runs at most once per session so
/// reconnects do not re-probe absent generations.
async fn fire_legacy_dm_migration() {
    if LEGACY_DM_MIGRATION_ATTEMPTED.swap(true, Ordering::SeqCst) {
        return;
    }
    // Wait briefly for `fora-delegate` to report `SKIP_LEGACY_STORAGE_KEY` so a
    // deliberate device reset is never undone by legacy DM re-migration.
    for _ in 0..20 {
        if crate::components::app::chat_delegate::is_skip_legacy_loaded() {
            break;
        }
        crate::util::sleep(std::time::Duration::from_millis(100)).await;
    }
    if crate::components::app::chat_delegate::skip_legacy_cached() {
        info!("Legacy DM migration disabled by stored reset choice");
        return;
    }
    for (key_bytes, code_hash_bytes) in LEGACY_DM_DELEGATES.iter().rev() {
        if is_dm_delegate_key(key_bytes) {
            continue;
        }
        let code_hash = CodeHash::new(*code_hash_bytes);
        let key = DelegateKey::new(*key_bytes, code_hash);
        match send_request_to(key, DmDelegateRequestMsg::ExportBackup).await {
            Ok(DmDelegateResponseMsg::Backup { bytes }) if !bytes.is_empty() => {
                match send_request(DmDelegateRequestMsg::ImportBackup { bytes }).await {
                    Ok(DmDelegateResponseMsg::Ok) => info!("Imported a legacy DM backup"),
                    Ok(DmDelegateResponseMsg::Error { message }) => {
                        warn!("Legacy DM import failed: {message}")
                    }
                    Ok(other) => warn!("Unexpected legacy DM import response: {other:?}"),
                    Err(error) => warn!("Legacy DM import failed: {error}"),
                }
            }
            Ok(DmDelegateResponseMsg::Error { message }) => {
                info!("Legacy DM delegate had nothing to export: {message}")
            }
            Ok(_) => {}
            Err(error) => info!("Legacy DM delegate not available: {error}"),
        }
    }
}

pub async fn get_active_identity() -> Result<Option<DmIdentityId>, String> {
    match send_request(DmDelegateRequestMsg::GetActiveIdentity).await? {
        DmDelegateResponseMsg::ActiveIdentity { identity } => Ok(identity),
        DmDelegateResponseMsg::Error { message } => Err(message),
        other => Err(format!("unexpected GetActiveIdentity response: {other:?}")),
    }
}

/// Wait for registration and return the last initialized identity. On a
/// standalone join route this can run before the connection sets up the
/// delegate.
pub async fn wait_for_active_identity() -> Option<DmIdentityId> {
    for _ in 0..40 {
        if DELEGATE_READY.load(Ordering::SeqCst) {
            if let Ok(Some(identity)) = get_active_identity().await {
                return Some(identity);
            }
        }
        crate::util::sleep(std::time::Duration::from_millis(250)).await;
    }
    None
}

/// Fire a best-effort `Reset { identity: None }` to a legacy DM delegate without
/// blocking for a 30s timeout if that older generation is not registered on this node.
async fn fire_legacy_dm_reset(key: DelegateKey) {
    let request_id = REQUEST_ID.fetch_add(1, Ordering::Relaxed);
    let envelope = DmDelegateEnvelope {
        request_id,
        request: DmDelegateRequestMsg::Reset { identity: None },
    };
    let mut payload = Vec::new();
    if ciborium::ser::into_writer(&envelope, &mut payload).is_err() {
        return;
    }
    let app_msg = ApplicationMessage::new(payload);
    let request = DelegateOp(DelegateRequest::ApplicationMessages {
        key,
        params: Parameters::from(Vec::<u8>::new()),
        inbound: vec![InboundDelegateMsg::ApplicationMessage(app_msg)],
    });
    let _ = crate::components::app::send_client_request(request).await;
}

/// Clear all DM delegate material (current and legacy generations). Used by the
/// local reset flow.
pub async fn reset() -> Result<(), String> {
    let result = match send_request(DmDelegateRequestMsg::Reset { identity: None }).await? {
        DmDelegateResponseMsg::Ok => {
            if let Ok(mut ensured) = LAST_ENSURED_PROFILE.lock() {
                *ensured = None;
            }
            crate::util::with_runtime(|| {
                *ACTIVE_IDENTITY_OVERRIDE.write() = None;
            });
            if let Some(storage) = web_sys::window()
                .and_then(|window| window.local_storage().ok().flatten())
            {
                let _ = storage.remove_item(ACTIVE_IDENTITY_STORAGE_KEY);
            }
            Ok(())
        }
        DmDelegateResponseMsg::Error { message } => Err(message),
        other => Err(format!("unexpected Reset response: {other:?}")),
    };
    // Also send best-effort resets to every previous DM delegate generation so
    // older DM identities and conversation keys on this node are wiped too.
    for (key_bytes, code_hash_bytes) in LEGACY_DM_DELEGATES.iter() {
        if is_dm_delegate_key(key_bytes) {
            continue;
        }
        let legacy_key = DelegateKey::new(*key_bytes, CodeHash::new(*code_hash_bytes));
        fire_legacy_dm_reset(legacy_key).await;
    }
    result
}

pub async fn list_devices(identity: DmIdentityId) -> Result<Vec<DmDevice>, String> {
    match send_request(DmDelegateRequestMsg::ListDevices { identity }).await? {
        DmDelegateResponseMsg::Devices { devices } => {
            Ok(devices.into_iter().map(|device| device.device).collect())
        }
        DmDelegateResponseMsg::Error { message } => Err(message),
        other => Err(format!("unexpected ListDevices response: {other:?}")),
    }
}

pub fn identity_id_for_active_profile() -> Option<DmIdentityId> {
    active_profile_seed().map(|seed| identity_id_from_seed(&derive_identity_seed(&seed)))
}

pub async fn decrypt_message(
    identity: DmIdentityId,
    contract_key: [u8; 32],
    conversation_id: [u8; 32],
    part: u32,
    device_vks: VerifyingKeySet,
    message: AuthorizedDmMessage,
) -> Result<Vec<u8>, String> {
    match send_request(DmDelegateRequestMsg::DecryptMessage {
        identity,
        contract_key,
        conversation_id,
        part,
        device_vks,
        message,
    })
    .await?
    {
        DmDelegateResponseMsg::Plaintext { bytes } => Ok(bytes),
        DmDelegateResponseMsg::Error { message } => Err(message),
        other => Err(format!("unexpected DecryptMessage response: {other:?}")),
    }
}

/// Called when a board becomes active, so the DM identity follows the visible
/// profile even if the delegate was registered while no board was selected.
pub fn ensure_identity_for_active_board() {
    // Fast-path: if the active profile's DM identity was already ensured and
    // no setup is currently running, avoid spawning redundant delegate RPCs on
    // every sub-route navigation within the same forum.
    if !ENSURE_RUNNING.load(Ordering::SeqCst) {
        if let Some(seed) = active_profile_seed_peek() {
            if LAST_ENSURED_PROFILE
                .lock()
                .map(|ensured| *ensured == Some(seed))
                .unwrap_or(false)
            {
                return;
            }
        }
    }
    if ENSURE_RUNNING.swap(true, Ordering::SeqCst) {
        ENSURE_DIRTY.store(true, Ordering::SeqCst);
        return;
    }
    debug!("DM identity: board became active");
    wasm_bindgen_futures::spawn_local(async {
        struct EnsureRunningGuard;
        impl Drop for EnsureRunningGuard {
            fn drop(&mut self) {
                ENSURE_RUNNING.store(false, Ordering::SeqCst);
            }
        }
        let mut _guard = Some(EnsureRunningGuard);
        loop {
            ENSURE_DIRTY.store(false, Ordering::SeqCst);
            for attempt in 0..6 {
                if attempt > 0 {
                    crate::util::sleep(std::time::Duration::from_millis(400)).await;
                }
                match ensure_identity_and_device().await {
                    Ok(()) => {
                        let _ = crate::components::app::dm_contract::load_conversations().await;
                        break;
                    }
                    Err(error) => {
                        warn!("DM identity setup after board selection (attempt {attempt}): {error}")
                    }
                }
            }
            if !ENSURE_DIRTY.swap(false, Ordering::SeqCst) {
                drop(_guard.take());
                if !ENSURE_DIRTY.load(Ordering::SeqCst) {
                    return;
                }
                if ENSURE_RUNNING.swap(true, Ordering::SeqCst) {
                    return;
                }
                _guard = Some(EnsureRunningGuard);
            }
        }
    });
}

/// Called after an in-place profile switch. Wait for any in-flight identity
/// setup, then initialize the DM identity of the newly active profile before
/// the switch toast/navigation lets the user leave the page.
pub async fn ensure_identity_after_profile_switch() -> Result<(), String> {
    for _ in 0..40 {
        if !ENSURE_RUNNING.load(Ordering::SeqCst) {
            break;
        }
        crate::util::sleep(std::time::Duration::from_millis(250)).await;
    }
    ensure_identity_and_device().await?;
    let _ = crate::components::app::dm_contract::load_conversations().await;
    Ok(())
}

#[cfg(test)]
mod legacy_registry_tests {
    use super::{fail_pending_for_legacy_dm_error, is_legacy_dm_delegate_key, DELEGATE_KEY};

    #[test]
    fn the_day1_dm_delegate_is_not_treated_as_legacy() {
        assert!(!is_legacy_dm_delegate_key(DELEGATE_KEY.bytes()));
        let encoded = bs58::encode(DELEGATE_KEY.bytes()).into_string();
        assert!(!fail_pending_for_legacy_dm_error(&format!(
            "delegate {encoded} not found in store"
        )));
    }
}
