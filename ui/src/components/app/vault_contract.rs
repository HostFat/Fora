//! Client synchronization for the isolated Personal Encrypted Vault contract
//! (`fora-vault-contract`), plus 24-word BIP-39 restore & gap-limit discovery.

use crate::components::app::sync_info::SYNC_INFO;
use crate::components::app::{send_client_request, BOARDS};
use crate::constants::{contract_key_for, load_contract_code, WasmAsset};
use crate::util::hd_wallet::{
    apply_vault_payload_to_local, build_vault_payload, cache_active_master_seed,
    cached_active_master_seed, decode_seed_24_words, merge_vault_payloads, open_vault_payload,
    seal_vault_payload, update_last_vault_revision, MasterSeedStoreV1, RestoreStats,
    VaultSyncStatus, HD_STORE, HD_STORE_LOADED, VAULT_SYNC_STATUS,
};
use crate::util::to_cbor_vec;
use dioxus::logger::tracing::{debug, info, warn};
use dioxus::prelude::*;
use fora_core::crypto::{ForaSigningKey, KeySetId};
use fora_vault_core::{
    hd::{derive_board_owner_seed, derive_profile_seed},
    vault_signing_key_set, VaultContractStateV1, VaultDeltaV1, VaultParametersV1, VaultStateV1,
};
use freenet_stdlib::client_api::{ClientRequest, ContractRequest, ContractResponse};
use freenet_stdlib::prelude::{
    ContractContainer, ContractInstanceId, ContractKey, ContractWasmAPIVersion, Parameters,
    UpdateData, WrappedContract, WrappedState,
};
use futures::channel::oneshot;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{LazyLock, Mutex};
use zeroize::Zeroize;

/// Number of consecutive empty HD board-owner indices to probe during fallback
/// gap-limit discovery when restoring from 24 words without a remote vault.
const GAP_LIMIT_OWNED_BOARDS: u32 = 5;

static LATEST_REMOTE_SNAPSHOT: LazyLock<Mutex<Option<VaultStateV1>>> =
    LazyLock::new(|| Mutex::new(None));
static PUBLISHED_ON_NETWORK: AtomicBool = AtomicBool::new(false);
static PUBLISH_SCHEDULED: AtomicBool = AtomicBool::new(false);
static SYNC_IN_FLIGHT: AtomicBool = AtomicBool::new(false);
static RESTORE_WAITER: LazyLock<Mutex<Option<oneshot::Sender<Option<VaultContractStateV1>>>>> =
    LazyLock::new(|| Mutex::new(None));
static PENDING_GAP_PROBES: LazyLock<
    Mutex<HashMap<ContractInstanceId, (KeySetId, ForaSigningKey, u32)>>,
> = LazyLock::new(|| Mutex::new(HashMap::new()));

struct SyncInFlightGuard;

impl Drop for SyncInFlightGuard {
    fn drop(&mut self) {
        SYNC_IN_FLIGHT.store(false, Ordering::SeqCst);
    }
}

fn now_ms() -> i64 {
    fora_core::board_state::rate_limit::system_time_ms(crate::util::get_current_system_time())
}

fn set_vault_sync_status(status: VaultSyncStatus) {
    crate::util::defer(move || {
        *VAULT_SYNC_STATUS.write() = status;
    });
}

pub fn vault_params(master_seed: &[u8; 32]) -> VaultParametersV1 {
    VaultParametersV1::from_master_seed(master_seed)
}

pub fn vault_contract_key(master_seed: &[u8; 32]) -> ContractKey {
    let params = vault_params(master_seed);
    let encoded = Parameters::from(to_cbor_vec(&params));
    contract_key_for(WasmAsset::VaultContract, encoded)
}

pub fn active_vault_contract_id() -> Option<ContractInstanceId> {
    cached_active_master_seed()
        .or_else(|| {
            crate::util::with_runtime(|| HD_STORE.peek().as_ref().map(|s| s.master_seed))
        })
        .map(|seed| *vault_contract_key(&seed).id())
}

pub fn is_vault_contract_response(response: &ContractResponse) -> bool {
    if let ContractResponse::GetResponse { key, .. } = response {
        if PENDING_GAP_PROBES
            .lock()
            .map(|m| m.contains_key(key.id()))
            .unwrap_or(false)
        {
            return true;
        }
    }
    let Some(expected) = active_vault_contract_id() else {
        return false;
    };
    match response {
        ContractResponse::GetResponse { key, .. }
        | ContractResponse::PutResponse { key }
        | ContractResponse::UpdateResponse { key, .. }
        | ContractResponse::UpdateNotification { key, .. }
        | ContractResponse::SubscribeResponse { key, .. } => *key.id() == expected,
        _ => false,
    }
}

/// Notify any pending `restore_from_24_words` waiter when a vault `Get` fails
/// (e.g., contract not yet published on the network).
#[allow(dead_code)]
pub fn notify_vault_get_not_found() {
    if let Ok(mut slot) = RESTORE_WAITER.lock() {
        if let Some(tx) = slot.take() {
            let _ = tx.send(None);
        }
    }
}

/// Fetch and subscribe to the active HD Master Seed's Personal Encrypted Vault.
pub async fn load_and_subscribe_vault() -> Result<(), String> {
    #[cfg(feature = "no-sync")]
    {
        return Ok(());
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let Some(store) = crate::util::with_runtime(|| HD_STORE.peek().clone()) else {
            return Ok(());
        };
        cache_active_master_seed(Some(store.master_seed));
        if !store.vault_sync_enabled {
            set_vault_sync_status(VaultSyncStatus::Disabled);
            return Ok(());
        }
        let contract_id = *vault_contract_key(&store.master_seed).id();
        let res = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
            key: contract_id,
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        }))
        .await;
        if let Err(err) = res {
            debug!("Personal vault Get request failed (will publish on demand): {err}");
        }
        Ok(())
    }
}

/// Handle incoming Freenet `ContractResponse` frames for the active Personal Vault.
///
/// IMPORTANT: This runs inline inside the single Freenet WebSocket API response
/// loop (`freenet_synchronizer.rs`). It MUST NEVER `.await` any delegate or
/// network request inline (which would deadlock the response loop!), and MUST
/// defer all Dioxus `GlobalSignal` mutations via `crate::util::defer(...)`.
pub async fn handle_contract_response(response: ContractResponse) -> Result<(), String> {
    let Some(master_seed) = cached_active_master_seed()
        .or_else(|| crate::util::with_runtime(|| HD_STORE.peek().as_ref().map(|s| s.master_seed)))
    else {
        return Ok(());
    };
    let params = vault_params(&master_seed);
    match response {
        ContractResponse::GetResponse { key, state, .. } => {
            // Check if this GetResponse answers a fallback HD gap-limit owned-board probe
            let gap_hit = PENDING_GAP_PROBES
                .lock()
                .ok()
                .and_then(|mut m| m.remove(key.id()));
            if let Some((owner_vk, owner_sk, hd_idx)) = gap_hit {
                if !state.as_ref().is_empty() {
                    if let Ok(board_state) =
                        ciborium::de::from_reader::<fora_core::ChatBoardStateV1, _>(state.as_ref())
                    {
                        restore_gap_discovered_owned_board_nonblocking(
                            owner_vk,
                            owner_sk,
                            hd_idx,
                            key,
                            board_state,
                            master_seed,
                        );
                    }
                }
                return Ok(());
            }

            PUBLISHED_ON_NETWORK.store(true, Ordering::SeqCst);
            let parsed = decode_and_verify_vault_state(state.as_ref(), &params);
            let consumed_by_restore = RESTORE_WAITER
                .lock()
                .ok()
                .and_then(|mut slot| slot.take())
                .is_some_and(|tx| tx.send(parsed.clone()).is_ok());
            if !consumed_by_restore {
                if let Some(vault_state) = parsed {
                    apply_remote_vault_state_nonblocking(&vault_state, master_seed);
                }
            }
        }
        ContractResponse::UpdateNotification { update, .. } => {
            PUBLISHED_ON_NETWORK.store(true, Ordering::SeqCst);
            if let Some(vault_state) = decode_update_data(&update, &params) {
                apply_remote_vault_state_nonblocking(&vault_state, master_seed);
            }
        }
        ContractResponse::PutResponse { .. } => {
            PUBLISHED_ON_NETWORK.store(true, Ordering::SeqCst);
            let rev = LATEST_REMOTE_SNAPSHOT
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|s| s.revision))
                .unwrap_or(1);
            set_vault_sync_status(VaultSyncStatus::Synced {
                revision: rev,
                at_ms: now_ms(),
            });
            info!("Personal encrypted vault published on Freenet (rev {rev})");
        }
        ContractResponse::UpdateResponse { .. } => {
            PUBLISHED_ON_NETWORK.store(true, Ordering::SeqCst);
            let rev = LATEST_REMOTE_SNAPSHOT
                .lock()
                .ok()
                .and_then(|g| g.as_ref().map(|s| s.revision))
                .unwrap_or(1);
            set_vault_sync_status(VaultSyncStatus::Synced {
                revision: rev,
                at_ms: now_ms(),
            });
            info!("Personal encrypted vault updated on Freenet (rev {rev})");
        }
        ContractResponse::SubscribeResponse { subscribed, .. } => {
            debug!("Personal vault subscribed={subscribed}");
        }
        _ => {}
    }
    Ok(())
}

fn decode_and_verify_vault_state(
    bytes: &[u8],
    params: &VaultParametersV1,
) -> Option<VaultContractStateV1> {
    if bytes.is_empty() {
        return None;
    }
    let state: VaultContractStateV1 = ciborium::de::from_reader(bytes).ok()?;
    if state.verify(params).is_err() {
        warn!("Ignoring remote vault state that failed PQ signature verification");
        return None;
    }
    Some(state)
}

fn decode_update_data(
    update: &UpdateData<'_>,
    params: &VaultParametersV1,
) -> Option<VaultContractStateV1> {
    match update {
        UpdateData::State(bytes) => decode_and_verify_vault_state(bytes.as_ref(), params),
        UpdateData::Delta(bytes) => {
            let delta: VaultDeltaV1 = ciborium::de::from_reader(bytes.as_ref()).ok()?;
            delta.snapshot.verify(params).ok()?;
            Some(VaultContractStateV1 {
                snapshot: Some(delta.snapshot),
            })
        }
        UpdateData::StateAndDelta { state, delta } => {
            decode_and_verify_vault_state(state.as_ref(), params).or_else(|| {
                let d: VaultDeltaV1 = ciborium::de::from_reader(delta.as_ref()).ok()?;
                d.snapshot.verify(params).ok()?;
                Some(VaultContractStateV1 {
                    snapshot: Some(d.snapshot),
                })
            })
        }
        _ => None,
    }
}

/// Apply a verified remote vault snapshot without blocking the Freenet response loop.
/// All signal updates run inside `crate::util::defer(...)`, and follow-up delegate
/// persistence runs asynchronously in `crate::util::safe_spawn_local(...)`.
fn apply_remote_vault_state_nonblocking(
    vault_state: &VaultContractStateV1,
    master_seed: [u8; 32],
) {
    let Some(ref snap) = vault_state.snapshot else {
        return;
    };
    if let Ok(mut guard) = LATEST_REMOTE_SNAPSHOT.lock() {
        let should_store = match guard.as_ref() {
            None => true,
            Some(cur) => snap.supersedes(cur),
        };
        if should_store {
            *guard = Some(snap.clone());
        }
    }
    let revision = snap.revision;
    match open_vault_payload(&master_seed, &snap.nonce, &snap.ciphertext) {
        Ok(mut payload) => {
            let dm_backup = payload.dm_backup.take();
            crate::util::defer(move || {
                let stats = apply_vault_payload_to_local(&payload, &master_seed);
                update_last_vault_revision(revision);
                *VAULT_SYNC_STATUS.write() = VaultSyncStatus::Synced {
                    revision,
                    at_ms: now_ms(),
                };
                if stats.profiles_restored > 0 || stats.boards_restored > 0 {
                    info!(
                        "Personal vault sync merged {} profile(s) and {} forum(s) (rev {revision})",
                        stats.profiles_restored, stats.boards_restored
                    );
                    crate::util::safe_spawn_local(async {
                        let _ =
                            crate::components::app::chat_delegate::save_boards_to_delegate().await;
                    });
                }
            });
            if let Some(dm_bytes) = dm_backup {
                crate::util::safe_spawn_local(async move {
                    let _ = crate::components::app::dm_delegate::send_request(
                        fora_dm_core::delegate::DmDelegateRequestMsg::ImportBackup {
                            bytes: dm_bytes,
                        },
                    )
                    .await;
                });
            }
        }
        Err(err) => {
            warn!("Could not open remote personal vault snapshot: {err}");
        }
    }
}

/// Schedule a debounced (~2.5s) encrypted publish of the Personal Vault.
pub fn schedule_vault_publish() {
    #[cfg(feature = "no-sync")]
    {
        return;
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let Some(store) = crate::util::with_runtime(|| HD_STORE.peek().clone()) else {
            return;
        };
        if !store.vault_sync_enabled {
            return;
        }
        if PUBLISH_SCHEDULED.swap(true, Ordering::SeqCst) {
            return;
        }
        crate::util::safe_spawn_local(async {
            crate::util::sleep(std::time::Duration::from_millis(2500)).await;
            PUBLISH_SCHEDULED.store(false, Ordering::SeqCst);
            if let Err(err) = sync_vault_now().await {
                debug!("Background personal vault publish skipped/failed: {err}");
            }
        });
    }
}

/// Immediately encrypt, PQ-sign, and publish (or update) the Personal Vault on Freenet.
pub async fn sync_vault_now() -> Result<u64, String> {
    #[cfg(feature = "no-sync")]
    {
        return Ok(0);
    }
    #[cfg(not(feature = "no-sync"))]
    {
        let Some(store) = crate::util::with_runtime(|| HD_STORE.peek().clone()) else {
            return Err("No HD Master Seed configured on this device.".to_string());
        };
        cache_active_master_seed(Some(store.master_seed));
        if !store.vault_sync_enabled {
            set_vault_sync_status(VaultSyncStatus::Disabled);
            return Err("Encrypted vault sync is disabled.".to_string());
        }
        if SYNC_IN_FLIGHT.swap(true, Ordering::SeqCst) {
            return Ok(store.last_vault_revision);
        }
        let _guard = SyncInFlightGuard;

        set_vault_sync_status(VaultSyncStatus::Syncing);
        match sync_vault_now_inner(&store).await {
            Ok(rev) => {
                update_last_vault_revision(rev);
                set_vault_sync_status(VaultSyncStatus::Synced {
                    revision: rev,
                    at_ms: now_ms(),
                });
                Ok(rev)
            }
            Err(msg) => {
                set_vault_sync_status(VaultSyncStatus::Error(msg.clone()));
                Err(msg)
            }
        }
    }
}

#[cfg(not(feature = "no-sync"))]
async fn sync_vault_now_inner(store: &MasterSeedStoreV1) -> Result<u64, String> {
    // Optionally export compact DM keys for HD profiles, bounded by a short
    // timeout so vault sync never blocks for 30s if the DM delegate is still starting.
    let dm_backup = match futures::future::select(
        Box::pin(crate::components::app::dm_delegate::send_request(
            fora_dm_core::delegate::DmDelegateRequestMsg::ExportBackup,
        )),
        Box::pin(crate::util::sleep(std::time::Duration::from_millis(1500))),
    )
    .await
    {
        futures::future::Either::Left((
            Ok(fora_dm_core::delegate::DmDelegateResponseMsg::Backup { bytes }),
            _,
        )) => Some(bytes),
        _ => None,
    };

    let local_payload = crate::util::with_runtime(|| {
        let boards = BOARDS.peek();
        build_vault_payload(&boards, store, dm_backup, None)
    });

    // Merge with latest known remote payload so another device's updates are never lost
    let latest_remote = LATEST_REMOTE_SNAPSHOT
        .lock()
        .ok()
        .and_then(|g| g.clone());
    let (merged_payload, prev_rev) = if let Some(ref snap) = latest_remote {
        let merged = match open_vault_payload(&store.master_seed, &snap.nonce, &snap.ciphertext) {
            Ok(remote_payload) => merge_vault_payloads(&local_payload, &remote_payload),
            Err(_) => local_payload,
        };
        (merged, snap.revision)
    } else {
        (local_payload, store.last_vault_revision)
    };

    let next_rev = prev_rev.max(store.last_vault_revision).saturating_add(1);
    let (nonce, ciphertext) = seal_vault_payload(&store.master_seed, &merged_payload)?;
    let signing_keys = vault_signing_key_set(&store.master_seed);
    let snapshot = VaultStateV1::new_signed(&signing_keys, next_rev, now_ms(), nonce, ciphertext)?;
    let params = vault_params(&store.master_seed);
    let params_bytes = Parameters::from(to_cbor_vec(&params));

    let send_res = if PUBLISHED_ON_NETWORK.load(Ordering::SeqCst) {
        let delta = VaultDeltaV1 {
            snapshot: snapshot.clone(),
        };
        let key = vault_contract_key(&store.master_seed);
        send_client_request(ClientRequest::ContractOp(ContractRequest::Update {
            key,
            data: UpdateData::Delta(to_cbor_vec(&delta).into()),
        }))
        .await
    } else {
        let code = load_contract_code(WasmAsset::VaultContract).await?;
        let container = ContractContainer::from(ContractWasmAPIVersion::V1(WrappedContract::new(
            code.into(),
            params_bytes,
        )));
        let state = VaultContractStateV1 {
            snapshot: Some(snapshot.clone()),
        };
        send_client_request(ClientRequest::ContractOp(ContractRequest::Put {
            contract: container,
            state: WrappedState::new(to_cbor_vec(&state)),
            related_contracts: Default::default(),
            subscribe: true,
            blocking_subscribe: false,
        }))
        .await
    };

    match send_res {
        Ok(()) => {
            if let Ok(mut guard) = LATEST_REMOTE_SNAPSHOT.lock() {
                *guard = Some(snapshot);
            }
            Ok(next_rev)
        }
        Err(err) => Err(format!("Could not publish personal vault: {err}")),
    }
}

/// Restore HD identities, forums, secrets, and DMs from a 24-word BIP-39 phrase.
///
/// 1. Decodes & validates the 24-word BIP-39 checksum.
/// 2. Installs the Master Seed in the local chat delegate store.
/// 3. Fetches & decrypts the Personal Encrypted Vault from Freenet (if present).
/// 4. Ensures at least HD Identity `#0` exists and runs gap-limit registration
///    for any owned HD boards not already listed in the vault.
pub async fn restore_from_24_words(phrase: &str) -> Result<RestoreStats, String> {
    let master_seed = decode_seed_24_words(phrase)?;

    let mut store = MasterSeedStoreV1::from_seed(master_seed);
    store.backup_confirmed_at = Some(now_ms());
    cache_active_master_seed(Some(master_seed));
    crate::util::with_runtime(|| {
        *HD_STORE.write() = Some(store.clone());
        *HD_STORE_LOADED.write() = true;
    });
    PUBLISHED_ON_NETWORK.store(false, Ordering::SeqCst);
    if let Ok(mut guard) = LATEST_REMOTE_SNAPSHOT.lock() {
        *guard = None;
    }
    let _ = crate::components::app::chat_delegate::store_master_seed_to_delegate(&store).await;

    let mut stats = RestoreStats::default();

    #[cfg(not(feature = "no-sync"))]
    {
        set_vault_sync_status(VaultSyncStatus::Syncing);
        let (tx, rx) = oneshot::channel();
        if let Ok(mut slot) = RESTORE_WAITER.lock() {
            *slot = Some(tx);
        }
        let contract_id = *vault_contract_key(&master_seed).id();
        let _ = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
            key: contract_id,
            return_contract_code: false,
            subscribe: true,
            blocking_subscribe: false,
        }))
        .await;

        let remote_state = futures::future::select(
            rx,
            Box::pin(crate::util::sleep(std::time::Duration::from_secs(6))),
        )
        .await;

        let loaded_vault = match remote_state {
            futures::future::Either::Left((Ok(Some(vs)), _)) => Some(vs),
            _ => {
                if let Ok(mut slot) = RESTORE_WAITER.lock() {
                    *slot = None;
                }
                None
            }
        };

        if let Some(vault_state) = loaded_vault {
            if let Some(ref snap) = vault_state.snapshot {
                if let Ok(mut guard) = LATEST_REMOTE_SNAPSHOT.lock() {
                    *guard = Some(snap.clone());
                }
                if let Ok(payload) = open_vault_payload(&master_seed, &snap.nonce, &snap.ciphertext)
                {
                    stats = apply_vault_payload_to_local(&payload, &master_seed);
                    if let Some(dm_bytes) = payload.dm_backup {
                        crate::util::safe_spawn_local(async move {
                            let _ = crate::components::app::dm_delegate::send_request(
                                fora_dm_core::delegate::DmDelegateRequestMsg::ImportBackup {
                                    bytes: dm_bytes,
                                },
                            )
                            .await;
                        });
                    }
                    update_last_vault_revision(snap.revision);
                    set_vault_sync_status(VaultSyncStatus::Synced {
                        revision: snap.revision,
                        at_ms: now_ms(),
                    });
                }
            }
        } else {
            set_vault_sync_status(VaultSyncStatus::Idle);
        }
    }

    // Always guarantee HD Identity #0 is present so the user immediately has
    // their primary recovered identity (and matching DM Inbox) even if the vault
    // had never been published yet.
    let mut p0_seed = derive_profile_seed(&master_seed, 0);
    let p0_sk = ForaSigningKey::from_bytes(&p0_seed);
    p0_seed.zeroize();
    let p0_id = p0_sk.key_set_id().to_base58();
    let has_p0 = crate::util::with_runtime(|| BOARDS.peek().profiles.iter().any(|p| p.id == p0_id));
    if !has_p0 {
        let prof = crate::board_data::IdentityProfile::new_hd(
            "Recovered Identity".to_string(),
            p0_sk,
            0,
        );
        let mut updated_store = None;
        crate::util::with_runtime(|| {
            BOARDS.with_mut(|b| b.remember_profile(prof));
            HD_STORE.with_mut(|slot| {
                if let Some(s) = slot.as_mut() {
                    s.next_profile_index = s.next_profile_index.max(1);
                    updated_store = Some(s.clone());
                }
            });
        });
        if let Some(store) = updated_store {
            crate::util::hd_wallet::persist_hd_store_snapshot(store);
        }
        stats.profiles_restored += 1;
    }

    // Fallback gap-limit probe for owned HD boards when no remote vault was found.
    #[cfg(not(feature = "no-sync"))]
    if !stats.vault_found {
        for j in 0..GAP_LIMIT_OWNED_BOARDS {
            let mut b_seed = derive_board_owner_seed(&master_seed, j);
            let owner_sk = ForaSigningKey::from_bytes(&b_seed);
            b_seed.zeroize();
            let owner_vk = owner_sk.key_set_id();
            let already_present =
                crate::util::with_runtime(|| BOARDS.peek().map.contains_key(&owner_vk));
            if already_present {
                continue;
            }
            let contract_key = crate::util::owner_vk_to_contract_key(&owner_vk);
            let contract_id = *contract_key.id();
            if let Ok(mut probes) = PENDING_GAP_PROBES.lock() {
                probes.insert(contract_id, (owner_vk, owner_sk, j));
            }
            if let Err(err) = send_client_request(ClientRequest::ContractOp(ContractRequest::Get {
                key: contract_id,
                return_contract_code: false,
                subscribe: true,
                blocking_subscribe: false,
            }))
            .await
            {
                if let Ok(mut probes) = PENDING_GAP_PROBES.lock() {
                    probes.remove(&contract_id);
                }
                debug!("Gap-limit probe Get failed for index {j}: {err}");
            }
        }
    }

    if stats.boards_restored > 0 {
        crate::util::with_runtime(|| {
            *crate::components::app::DELEGATE_HAD_BOARDS.write() = true;
        });
    }
    let _ = crate::components::app::chat_delegate::save_boards_direct().await;
    let _ = crate::components::app::dm_delegate::ensure_identity_and_device().await;
    // Sync newly restored boards on Freenet
    crate::util::with_runtime(|| {
        let restored_vks: Vec<KeySetId> = BOARDS.peek().map.keys().copied().collect();
        for vk in restored_vks {
            SYNC_INFO.with_mut(|si| si.register_new_board(vk));
        }
    });

    Ok(stats)
}

fn restore_gap_discovered_owned_board_nonblocking(
    owner_vk: KeySetId,
    owner_sk: ForaSigningKey,
    hd_idx: u32,
    contract_key: ContractKey,
    board_state: fora_core::ChatBoardStateV1,
    master_seed: [u8; 32],
) {
    crate::util::defer(move || {
        let mut p0_seed = derive_profile_seed(&master_seed, 0);
        let p0_sk = ForaSigningKey::from_bytes(&p0_seed);
        p0_seed.zeroize();
        let p0_id = p0_sk.key_set_id().to_base58();

        let mut inserted = false;
        BOARDS.with_mut(|boards| {
            if boards.map.contains_key(&owner_vk) {
                return;
            }
            let bd = crate::board_data::BoardData {
                owner_vk,
                board_state,
                self_sk: p0_sk,
                owner_sk: Some(owner_sk),
                owner_profile_id: Some(p0_id.clone()),
                profile_id: Some(p0_id),
                contract_key,
                secrets: HashMap::new(),
                category_secrets: HashMap::new(),
                old_category_secrets: HashMap::new(),
                collapsed_groups: Vec::new(),
                last_visit: 0,
                topic_read: HashMap::new(),
                topic_drafts: HashMap::new(),
                pending_uploads: Vec::new(),
                subscribed_categories: Vec::new(),
                notification_mode: crate::board_data::NotificationMode::MentionsAndReplies,
                mail_visibility: crate::util::mail::MailVisibility::Hidden,
                nickname_requests: Vec::new(),
                current_secret_version: None,
                last_secret_rotation: None,
                key_migrated_to_delegate: false,
                self_authorized_member: None,
                invite_chain: Vec::new(),
                self_member_info: None,
                spectator: false,
                owner_hd_index: Some(hd_idx),
                standalone: false,
            };
            boards.removed.retain(|k| *k != owner_vk);
            boards.map.insert(owner_vk, bd);
            inserted = true;
        });
        if inserted {
            let mut updated_store = None;
            HD_STORE.with_mut(|slot| {
                if let Some(s) = slot.as_mut() {
                    s.next_board_owner_index =
                        s.next_board_owner_index.max(hd_idx.saturating_add(1));
                    updated_store = Some(s.clone());
                }
            });
            if let Some(store) = updated_store {
                crate::util::hd_wallet::persist_hd_store_snapshot(store);
            }
            *crate::components::app::DELEGATE_HAD_BOARDS.write() = true;
            SYNC_INFO.with_mut(|si| si.register_new_board(owner_vk));
            crate::util::safe_spawn_local(async {
                let _ = crate::components::app::chat_delegate::save_boards_to_delegate().await;
            });
            info!("Gap-limit discovery recovered HD-owned forum #{hd_idx}");
        }
    });
}
